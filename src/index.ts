import initializeWasm from './helper';
import {
  FilesData,
  FilesDataWithMetadata,
  FileType,
  IFileMetadata,
  IUnpackJSAPI
} from './types';

/**
 * Size in bytes of the FileData struct from unpack.c, and the offsets of its fields
 */
const FILE_DATA_SIZE = 40;
const FILE_DATA_OFFSETS = {
  filename: 0,
  data: 4,
  dataSize: 8,
  mode: 12,
  fileType: 16,
  linkname: 20,
  mtime: 24,
  uid: 32,
  gid: 36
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

  const extractEntries = (
    data: Uint8Array,
    decompressionOnly: boolean,
    onFile: (filename: string, data: Uint8Array, filePtr: number) => void
  ): void => {
    /**Since WebAssembly, memory is accessed using pointers
      and the first parameter of extract method from unpack.c, which is Uint8Array of file data, should be a pointer
      so we have to allocate memory for file data
    **/
    let inputPtr: number | null = wasmModule._malloc(data.length);
    new Uint8Array(wasmModule.wasmMemory.buffer).set(data, inputPtr);

    let resultPtr: number | null = wasmModule._extract(
      inputPtr,
      data.length,
      decompressionOnly
    );
    /**
     * Since extract returns a pointer that refers to an instance of the ExtractedArchive in unpack.c
        typedef struct {
          FileData* files;
          size_t fileCount;
          int status;
          char* error_message;
        } ExtractedArchive;

      its fields are laid out in memory sequentially. Based on this and types each field will take 4 bytes:

          4 bytes        4 bytes         4 bytes         4 bytes
      ---------------|---------------|---------------|---------------
    files            fileCount         status        error_message

      `resultPtr` points to the beginning of the ExtractedArchive structure in WebAssembly memory
      and in order to get pointer of statusPtr we need to calculate it as: 0(offset of file pointer) + 4 (offset of fileCount) + 4 (offset for status)
      'status' field and pointer of `error_message` are 32-bit signed integer
    */
    let statusPtr: number | null = wasmModule.getValue(resultPtr + 8, 'i32');
    let errorMessagePtr: number | null = resultPtr + 12;
    if (statusPtr !== 1) {
      const errorMessage = wasmModule.UTF8ToString(errorMessagePtr);
      console.error(
        'Extraction failed with status:',
        statusPtr,
        'Error:',
        errorMessage
      );
      wasmModule._free(inputPtr);
      wasmModule._free_extracted_archive(resultPtr);
      inputPtr = null;
      resultPtr = null;
      errorMessagePtr = null;
      throw new Error(errorMessage);
    }
    const filesPtr = wasmModule.getValue(resultPtr, 'i32');
    const fileCount = wasmModule.getValue(resultPtr + 4, 'i32');

    /**
     * FilesPtr is a pointer that refers to an array of FileData in unpack.c
        typedef struct {
          char* filename;
          uint8_t* data;
          size_t data_size;
          uint32_t mode;
          uint32_t file_type;
          char* linkname;
          double mtime;
          int32_t uid;
          int32_t gid;
        } FileData;

      its fields are laid out in memory sequentially (see FILE_DATA_OFFSETS):

        4 bytes    4 bytes   4 bytes     4 bytes  4 bytes     4 bytes    8 bytes  4 bytes  4 bytes
      -----------|---------|-----------|--------|-----------|----------|--------|--------|--------
      filename     data      data_size   mode     file_type   linkname   mtime    uid      gid

    `filesPtr + i * FILE_DATA_SIZE` calculates the memory address of the i-th FileData element in the array
      where `FILE_DATA_SIZE` is the size of each FileData structure in memory in bytes (40)
    */

    for (let i = 0; i < fileCount; i++) {
      const fileDataPtr = filesPtr + i * FILE_DATA_SIZE;
      const filenamePtr = wasmModule.getValue(
        fileDataPtr + FILE_DATA_OFFSETS.filename,
        'i32'
      );
      const dataSize = wasmModule.getValue(
        fileDataPtr + FILE_DATA_OFFSETS.dataSize,
        'i32'
      );
      const dataPtr = wasmModule.getValue(
        fileDataPtr + FILE_DATA_OFFSETS.data,
        'i32'
      );
      const filename = wasmModule.UTF8ToString(filenamePtr);
      const fileData = new Uint8Array(
        wasmModule.wasmMemory.buffer,
        dataPtr,
        dataSize
      );
      const fileDataCopy = fileData.slice(0);
      onFile(filename, fileDataCopy, fileDataPtr);
    }

    wasmModule._free(inputPtr);
    wasmModule._free_extracted_archive(resultPtr);
    inputPtr = null;
    resultPtr = null;
    errorMessagePtr = null;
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
