# untarjs

Fetch and unpack archives in the browser and in Node.js, using [libarchive](https://www.libarchive.org/) compiled to WebAssembly.

- **Archive formats:** tar (ustar, pax, v7, GNU tar), zip, cpio, mtree
- **Compression:** gzip (zlib), bzip2, zstd
- **Conda packages:** `.tar.bz2` and `.conda`

## Installation

```sh
npm install @emscripten-forge/untarjs
```

## Usage

```js
import { initUntarJS } from '@emscripten-forge/untarjs';

const untarjs = await initUntarJS();

const files = await untarjs.extract(
  'https://conda.anaconda.org/conda-forge/linux-64/_libgcc_mutex-0.1-conda_forge.tar.bz2'
);

console.log(Object.keys(files)); // ['info/paths.json', 'info/index.json', ...]
```

Archives are read in a single streaming pass: the WebAssembly memory only needs to hold the archive itself, not its extracted content.

## API

### `initUntarJS(locateWasm?)`

Loads the WebAssembly module and returns the API below. The optional `locateWasm(file)` callback returns the URL (or path) of `unpack.wasm`, if your setup serves it from a custom location.

### `extract(url)` / `extractData(data, decompressionOnly = false)`

`extract` downloads the archive at `url`, `extractData` takes the archive content as a `Uint8Array`. Both resolve to an object mapping each file path to its content:

```js
{
  'info/index.json': Uint8Array,
  'lib/libfoo.so': Uint8Array,
  ...
}
```

With `decompressionOnly`, the data is only decompressed (e.g. a single `.gz` file), and the result has a single `data` entry. `extract` uses this mode for URLs which do not end with `.conda`, `.tar.bz2`, `.tar.gz` or `.zip`.

### `extractWithMetadata(url)` / `extractDataWithMetadata(data, decompressionOnly = false)`

Same as above, but every file also comes with its metadata:

```js
{
  'bin/run.sh': {
    data: Uint8Array,
    metadata: {
      mode: 0o755,           // permission bits
      type: 'file',          // 'file' | 'directory' | 'symlink' | 'hardlink' | 'other'
      size: 18,              // size of the extracted data, in bytes
      mtime: 1700000000,     // modification time, in seconds since the Unix epoch
      uid: 1000,
      gid: 100,
      linkTarget: undefined  // target of the link, for symlinks and hardlinks
    }
  },
  ...
}
```

### Symlinks

Symlinks are resolved to the data of their target, and share the same `Uint8Array` with it: mutating one also mutates the other. Symlinks which cannot be resolved are skipped.

## Development

```sh
micromamba create -f environment.yml
micromamba activate untarjs
yarn install

yarn run build  # compiles the TypeScript sources and unpack.c to WebAssembly
yarn run test
```

The build installs emsdk (in `libs/emsdk`), then `build_deps.sh` downloads and builds `libarchive` and its compression libraries (zlib-ng, bzip2, zstd) from source into `libs/prefix`, for speed (`-O3`, WebAssembly SIMD). Delete `libs/prefix` to rebuild them, e.g. after changing their versions or options. Supporting another format or compression requires enabling it in `build_deps.sh`.

### How it works

- The archive stays in JavaScript memory: libarchive pulls it into the WebAssembly memory piece by piece, through read, seek and skip callbacks. The data of the entries is copied out block by block, straight from the buffers of libarchive. So the WebAssembly memory, which never shrinks, only holds fixed size buffers and the decompressor state: a few MB, whatever the size of the archive.
- bzip2 is decompressed by `fastbz2.c` rather than libbzip2, before libarchive sees the data. libbzip2 decodes Huffman codes one bit at a time, from a resumable state machine. `fastbz2.c` pulls its input instead, so it decodes whole blocks with table-driven Huffman decoding, and walks the inverse BWT from both ends at once. It is about 1.5x faster.
