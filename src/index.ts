import initializeWasm from './helper';
import {
  FilesData,
  FilesDataWithMetadata,
  FileType,
  IFileMetadata,
  IUnpackJSAPI
} from './types';

/**
 * Offsets of the fields of the FileData struct from unpack.c
 */
const FILE_DATA_OFFSETS = {
  filename: 0,
  linkname: 4,
  mode: 8,
  fileType: 12,
  mtime: 16,
  size: 24,
  uid: 32,
  gid: 36,
  dataSource: 40
};

/**
 * Mapping of the FileType enum from unpack.c
 */
const FILE_TYPES: FileType[] = [
  'file',
  'directory',
  'symlink',
  'hardlink',
  'other'
];

export const fetchByteArray = async (url: string): Promise<Uint8Array> => {
  const response = await fetch(url);
  if (!response.ok) {
    throw new Error(`HTTP error! status: ${response.status}`);
  }
  const arrayBuffer = await response.arrayBuffer();
  return new Uint8Array(arrayBuffer);
};

export const initUntarJS = async (
  locateWasm?: (file: string) => string
): Promise<IUnpackJSAPI> => {
  const wasmModule = await initializeWasm(locateWasm);

  /**
   * Reads the archive entries one by one, calling `onFile` for each of them.
   *
   * The archive is read in a streaming way by unpack.c: the data of the entries is decompressed chunk by chunk
   * into a fixed size buffer of the WebAssembly memory, and copied into JavaScript memory.
   * This way the WebAssembly memory (which never shrinks) only needs to hold the archive itself.
   */
  const extractEntries = (
    data: Uint8Array,
    decompressionOnly: boolean,
    onFile: (filename: string, data: Uint8Array, filePtr: number) => void
  ): void => {
    /**Since WebAssembly, memory is accessed using pointers
      and the first parameter of reader_open from unpack.c, which is Uint8Array of file data, should be a pointer
      so we have to allocate memory for file data
    **/
    const inputPtr = wasmModule._malloc(data.length);
    if (!inputPtr && data.length) {
      throw new Error('Memory allocation error for the archive data.');
    }
    let readerPtr = 0;

    const throwReaderError = (): never => {
      const errorMessage = wasmModule.UTF8ToString(
        wasmModule._reader_error(readerPtr)
      );
      console.error('Extraction failed with status: 0 Error:', errorMessage);
      throw new Error(errorMessage);
    };

    try {
      new Uint8Array(wasmModule.wasmMemory.buffer).set(data, inputPtr);
      readerPtr = wasmModule._reader_open(
        inputPtr,
        data.length,
        decompressionOnly
      );
      if (!readerPtr) {
        throw new Error('Memory allocation error for the archive reader.');
      }
      if (wasmModule._reader_status(readerPtr) !== 1) {
        throwReaderError();
      }
      const chunkPtr = wasmModule._reader_chunk(readerPtr);

      /**
       * Reads the data of the current entry, `size` is the announced size (-1 if unknown)
       */
      const readData = (size: number): Uint8Array => {
        // Data is copied into `buffer` when the size is known, into `chunks` otherwise
        let buffer: Uint8Array | null = size >= 0 ? new Uint8Array(size) : null;
        const chunks: Uint8Array[] = [];
        let length = 0;

        while (true) {
          const chunkLength = wasmModule._reader_read(readerPtr);
          if (chunkLength < 0) {
            throwReaderError();
          }
          if (chunkLength === 0) {
            break;
          }
          // Note: the memory buffer must be accessed after the call, as the memory may have grown
          const chunk = new Uint8Array(
            wasmModule.wasmMemory.buffer,
            chunkPtr,
            chunkLength
          );
          if (buffer && length + chunkLength <= buffer.length) {
            buffer.set(chunk, length);
          } else {
            if (buffer) {
              // More data than announced
              chunks.push(buffer.subarray(0, length));
              buffer = null;
            }
            chunks.push(chunk.slice());
          }
          length += chunkLength;
        }

        if (buffer) {
          return length === buffer.length ? buffer : buffer.slice(0, length);
        }
        if (chunks.length === 1 && chunks[0].length === length) {
          return chunks[0];
        }
        const result = new Uint8Array(length);
        let offset = 0;
        for (const chunk of chunks) {
          result.set(chunk, offset);
          offset += chunk.length;
        }
        return result;
      };

      // Data of the entries in the order they were returned, symlinks share the data of their target
      const entriesData: Uint8Array[] = [];

      while (true) {
        /**
         * reader_next returns a pointer to a FileData struct from unpack.c (or 0 when there is no entry left)
            typedef struct {
              char* filename;
              char* linkname;
              uint32_t mode;
              uint32_t file_type;
              double mtime;
              double size;
              int32_t uid;
              int32_t gid;
              int32_t data_source;
            } FileData;

          its fields are laid out in memory sequentially (see FILE_DATA_OFFSETS):

            4 bytes    4 bytes    4 bytes  4 bytes     8 bytes  8 bytes  4 bytes  4 bytes  4 bytes
          -----------|----------|--------|-----------|--------|--------|--------|--------|------------
          filename     linkname   mode     file_type   mtime    size     uid      gid      data_source

          The struct is owned by the reader and is only valid until the next call to reader_next.
        */
        const filePtr = wasmModule._reader_next(readerPtr);
        if (!filePtr) {
          break;
        }

        const filename = wasmModule.UTF8ToString(
          wasmModule.getValue(filePtr + FILE_DATA_OFFSETS.filename, 'i32')
        );
        const dataSource = wasmModule.getValue(
          filePtr + FILE_DATA_OFFSETS.dataSource,
          'i32'
        );

        // Resolved symlinks share the data of the entry they point to
        const fileData =
          dataSource >= 0
            ? entriesData[dataSource]
            : readData(
                wasmModule.getValue(filePtr + FILE_DATA_OFFSETS.size, 'double')
              );
        entriesData.push(fileData);

        onFile(filename, fileData, filePtr);
      }

      if (wasmModule._reader_status(readerPtr) !== 1) {
        throwReaderError();
      }
    } finally {
      if (readerPtr) {
        wasmModule._reader_close(readerPtr);
      }
      wasmModule._free(inputPtr);
    }
  };

  const readMetadata = (fileDataPtr: number, size: number): IFileMetadata => {
    const linknamePtr = wasmModule.getValue(
      fileDataPtr + FILE_DATA_OFFSETS.linkname,
      'i32'
    );
    const fileType = wasmModule.getValue(
      fileDataPtr + FILE_DATA_OFFSETS.fileType,
      'i32'
    );
    const metadata: IFileMetadata = {
      mode:
        wasmModule.getValue(fileDataPtr + FILE_DATA_OFFSETS.mode, 'i32') >>> 0,
      type: FILE_TYPES[fileType] ?? 'other',
      size,
      mtime: wasmModule.getValue(
        fileDataPtr + FILE_DATA_OFFSETS.mtime,
        'double'
      ),
      uid: wasmModule.getValue(fileDataPtr + FILE_DATA_OFFSETS.uid, 'i32'),
      gid: wasmModule.getValue(fileDataPtr + FILE_DATA_OFFSETS.gid, 'i32')
    };
    if (linknamePtr) {
      metadata.linkTarget = wasmModule.UTF8ToString(linknamePtr);
    }
    return metadata;
  };

  const extractData = async (
    data: Uint8Array,
    decompressionOnly: boolean = false
  ): Promise<FilesData> => {
    const files: FilesData = {};
    extractEntries(data, decompressionOnly, (filename, fileData) => {
      files[filename] = fileData;
    });
    return files;
  };

  const extractDataWithMetadata = async (
    data: Uint8Array,
    decompressionOnly: boolean = false
  ): Promise<FilesDataWithMetadata> => {
    const files: FilesDataWithMetadata = {};
    extractEntries(data, decompressionOnly, (filename, fileData, filePtr) => {
      files[filename] = {
        data: fileData,
        metadata: readMetadata(filePtr, fileData.length)
      };
    });
    return files;
  };

  const extract = async (url: string): Promise<FilesData> => {
    let isArchive: boolean = checkIsArchive(url);
    const data = await fetchByteArray(url);
    return extractData(data, !isArchive);
  };

  const extractWithMetadata = async (
    url: string
  ): Promise<FilesDataWithMetadata> => {
    const isArchive: boolean = checkIsArchive(url);
    const data = await fetchByteArray(url);
    return extractDataWithMetadata(data, !isArchive);
  };

  const checkIsArchive = (url: string): boolean => {
    let isArchive: boolean = false;
    let archiveExtArr = ['.conda', 'tar.bz2', 'tar.gz', '.zip'];
    archiveExtArr.forEach(type => {
      if (url.toLowerCase().endsWith(type)) {
        isArchive = true;
      }
    });
    return isArchive;
  };

  return {
    extract,
    extractData,
    extractWithMetadata,
    extractDataWithMetadata
  };
};

export * from './types';
