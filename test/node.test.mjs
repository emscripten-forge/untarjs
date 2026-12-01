import { before, describe, it } from 'node:test';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { expect } from 'earl';
import unpack from '../lib/unpack.js';

const wasmPath = fileURLToPath(new URL('../lib/unpack.wasm', import.meta.url));
const condaPackageUrl =
  'https://conda.anaconda.org/conda-forge/linux-64/_libgcc_mutex-0.1-conda_forge.tar.bz2';

const octal = (value, length) =>
  `${value.toString(8).padStart(length - 1, '0')}\0`;

const createTarEntry = ({
  name,
  contents = '',
  mode = 0o644,
  uid = 0,
  gid = 0,
  mtime = 0,
  typeflag = '0',
  linkname = ''
}) => {
  const content = Buffer.isBuffer(contents) ? contents : Buffer.from(contents);
  const header = Buffer.alloc(512);
  header.write(name, 0, 100, 'utf8');
  header.write(octal(mode, 8), 100, 8, 'ascii');
  header.write(octal(uid, 8), 108, 8, 'ascii');
  header.write(octal(gid, 8), 116, 8, 'ascii');
  header.write(octal(content.length, 12), 124, 12, 'ascii');
  header.write(octal(mtime, 12), 136, 12, 'ascii');
  header.fill(0x20, 148, 156);
  header.write(typeflag, 156, 1, 'ascii');
  header.write(linkname, 157, 100, 'utf8');
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');

  const checksum = header.reduce((sum, byte) => sum + byte, 0);
  header.write(`${checksum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');

  const paddedContent = Buffer.alloc(Math.ceil(content.length / 512) * 512);
  content.copy(paddedContent);
  return Buffer.concat([header, paddedContent]);
};

const createTarArchive = entries =>
  Buffer.concat([...entries.map(createTarEntry), Buffer.alloc(1024)]);

const createTar = (name, contents) => createTarArchive([{ name, contents }]);

// Must match the FileData struct layout in unpack.c
const FILE_DATA_SIZE = 40;
const FILE_TYPES = ['file', 'directory', 'symlink', 'hardlink', 'other'];

const extractFiles = (wasmModule, archive, decompressionOnly = false) => {
  const inputPointer = wasmModule._malloc(archive.length);
  let resultPointer = 0;

  try {
    new Uint8Array(wasmModule.wasmMemory.buffer).set(archive, inputPointer);
    resultPointer = wasmModule._extract(
      inputPointer,
      archive.length,
      decompressionOnly
    );

    const status = wasmModule.getValue(resultPointer + 8, 'i32');
    if (status !== 1) {
      throw new Error(wasmModule.UTF8ToString(resultPointer + 12));
    }

    const filesPointer = wasmModule.getValue(resultPointer, 'i32');
    const fileCount = wasmModule.getValue(resultPointer + 4, 'i32');
    const files = {};

    for (let index = 0; index < fileCount; index++) {
      const filePointer = filesPointer + index * FILE_DATA_SIZE;
      const filenamePointer = wasmModule.getValue(filePointer, 'i32');
      const dataPointer = wasmModule.getValue(filePointer + 4, 'i32');
      const dataSize = wasmModule.getValue(filePointer + 8, 'i32');
      const linknamePointer = wasmModule.getValue(filePointer + 20, 'i32');
      const filename = wasmModule.UTF8ToString(filenamePointer);
      files[filename] = {
        data: new Uint8Array(wasmModule.wasmMemory.buffer).slice(
          dataPointer,
          dataPointer + dataSize
        ),
        metadata: {
          mode: wasmModule.getValue(filePointer + 12, 'i32') >>> 0,
          type: FILE_TYPES[wasmModule.getValue(filePointer + 16, 'i32')],
          linkTarget: linknamePointer
            ? wasmModule.UTF8ToString(linknamePointer)
            : undefined,
          mtime: wasmModule.getValue(filePointer + 24, 'double'),
          uid: wasmModule.getValue(filePointer + 32, 'i32'),
          gid: wasmModule.getValue(filePointer + 36, 'i32')
        }
      };
    }

    return files;
  } finally {
    if (resultPointer) {
      wasmModule._free_extracted_archive(resultPointer);
    }
    wasmModule._free(inputPointer);
  }
};

describe('Node WASM support', () => {
  let wasmModule;

  before(async () => {
    wasmModule = await unpack({
      wasmBinary: await readFile(wasmPath)
    });
  });

  it('loads the WASM file from disk and extracts an archive', () => {
    const archive = createTar('hello.txt', 'Hello from Node');
    const files = extractFiles(wasmModule, archive);

    expect(Object.keys(files)).toEqual(['hello.txt']);
    expect(Buffer.from(files['hello.txt'].data).toString()).toEqual(
      'Hello from Node'
    );
  });

  it('extracts a large file and grows WASM memory', () => {
    const fileSize = 24 * 1024 * 1024;
    const content = Buffer.alloc(fileSize, 0xa5);
    const archive = createTar('large.bin', content);
    const files = extractFiles(wasmModule, archive);
    const extracted = files['large.bin'].data;
    const extractedBuffer = Buffer.from(
      extracted.buffer,
      extracted.byteOffset,
      extracted.byteLength
    );

    expect(extracted.length).toEqual(fileSize);
    expect(Buffer.compare(extractedBuffer, content)).toEqual(0);
    expect(wasmModule.wasmMemory.buffer.byteLength > 16 * 1024 * 1024).toEqual(
      true
    );
  });

  it('extracts the conda package from the README example', async () => {
    const response = await fetch(condaPackageUrl, {
      signal: AbortSignal.timeout(30_000)
    });
    if (!response.ok) {
      throw new Error(
        `Failed to download conda package: HTTP ${response.status}`
      );
    }

    const archive = new Uint8Array(await response.arrayBuffer());
    const files = extractFiles(wasmModule, archive);
    const packageMetadata = JSON.parse(
      new TextDecoder().decode(files['info/index.json'].data)
    );

    expect(packageMetadata.name).toEqual('_libgcc_mutex');
    expect(packageMetadata.version).toEqual('0.1');
  });

  it('loads the files metadata', () => {
    const mtime = 1700000000;
    const archive = createTarArchive([
      { name: 'pkg/', typeflag: '5', mode: 0o755, mtime },
      {
        name: 'pkg/run.sh',
        contents: '#!/bin/sh\necho hi\n',
        mode: 0o755,
        uid: 1000,
        gid: 100,
        mtime
      },
      { name: 'pkg/readme.txt', contents: 'readme', mode: 0o600, mtime },
      {
        name: 'pkg/run-link',
        typeflag: '2',
        linkname: 'run.sh',
        mode: 0o777,
        mtime
      }
    ]);
    const files = extractFiles(wasmModule, archive);

    expect(files['pkg/'].metadata).toEqual({
      mode: 0o755,
      type: 'directory',
      linkTarget: undefined,
      mtime,
      uid: 0,
      gid: 0
    });
    expect(files['pkg/run.sh'].metadata).toEqual({
      mode: 0o755,
      type: 'file',
      linkTarget: undefined,
      mtime,
      uid: 1000,
      gid: 100
    });
    expect(files['pkg/readme.txt'].metadata.mode).toEqual(0o600);
    expect(files['pkg/readme.txt'].metadata.type).toEqual('file');

    // Symlinks are resolved: they get the target data and their own metadata
    expect(Buffer.from(files['pkg/run-link'].data).toString()).toEqual(
      '#!/bin/sh\necho hi\n'
    );
    expect(files['pkg/run-link'].metadata).toEqual({
      mode: 0o777,
      type: 'symlink',
      linkTarget: 'run.sh',
      mtime,
      uid: 0,
      gid: 0
    });
  });

  it('loads the conda package files metadata', async () => {
    const response = await fetch(condaPackageUrl, {
      signal: AbortSignal.timeout(30_000)
    });
    if (!response.ok) {
      throw new Error(
        `Failed to download conda package: HTTP ${response.status}`
      );
    }

    const archive = new Uint8Array(await response.arrayBuffer());
    const files = extractFiles(wasmModule, archive);
    const metadata = files['info/index.json'].metadata;

    expect(metadata.type).toEqual('file');
    expect(metadata.mode & 0o400).toEqual(0o400);
    expect(metadata.mtime > 0).toEqual(true);
  });
});
