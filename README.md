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

The build downloads `libarchive` and its compression libraries from [emscripten-forge](https://github.com/emscripten-forge/recipes). Supporting another format or compression requires building `libarchive` with it (see the [libarchive recipe](https://github.com/emscripten-forge/recipes/blob/main/recipes/recipes_emscripten/libarchive/build.sh)) before running `yarn run build` again.
