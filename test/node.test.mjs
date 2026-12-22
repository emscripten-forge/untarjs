import { before, describe, it } from 'node:test';
import { register } from 'node:module';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { spawnSync } from 'node:child_process';
import { expect } from 'earl';

// Makes lib/ (bundler-oriented ESM) loadable by Node, see lib-loader-hooks.mjs
register('./lib-loader-hooks.mjs', import.meta.url);
const { initUntarJS } = await import('../lib/index.js');

const wasmPath = fileURLToPath(new URL('../lib/unpack.wasm', import.meta.url));
const condaPackageUrl =
  'https://conda.anaconda.org/conda-forge/linux-64/_libgcc_mutex-0.1-conda_forge.tar.bz2';

const MB = 1024 * 1024;

/**
 * Creates a new untarjs instance (with its own WebAssembly module), and gives access to its WebAssembly memory
 */
const createUntarJS = async () => {
  let memory;
  const instantiate = WebAssembly.instantiate;
  WebAssembly.instantiate = async (...args) => {
    const result = await instantiate(...args);
    const instance = result.instance ?? result;
    memory = Object.values(instance.exports).find(
      value => value instanceof WebAssembly.Memory
    );
    return result;
  };
  try {
    const untarjs = await initUntarJS(() => wasmPath);
    return { untarjs, memory };
  } finally {
    WebAssembly.instantiate = instantiate;
  }
};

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

const createTar = entries =>
  Buffer.concat([...entries.map(createTarEntry), Buffer.alloc(1024)]);

const file = (name, contents, extra = {}) => ({ name, contents, ...extra });
const symlink = (name, target, extra = {}) => ({
  name,
  typeflag: '2',
  linkname: target,
  ...extra
});

const text = data => Buffer.from(data).toString();

/** Compresses with the bzip2 command, null if it is not available */
const bzip2 = (data, level = 9) => {
  const result = spawnSync('bzip2', ['-c', `-${level}`], {
    input: data,
    maxBuffer: 1 << 30
  });
  return result.error || result.status !== 0 ? null : result.stdout;
};
const noBzip2 = bzip2(Buffer.from('x')) === null && 'the bzip2 command is not available';

/** Data that compresses moderately, deterministic */
const pseudoText = size => {
  const words = ['alpha', 'beta', 'gamma', 'delta', 'epsilon', 'zeta', 'eta', 'theta'];
  const data = Buffer.alloc(size);
  let seed = 1;
  let offset = 0;
  while (offset < size) {
    seed = (seed * 1103515245 + 12345) >>> 0;
    offset += data.write(`${words[seed >>> 29]}${seed % 1000} `, offset);
  }
  return data;
};

// `printf 'Hello from bzip2\n' | bzip2 -9 | base64`
const BZIP2_FIXTURE = Buffer.from(
  'QlpoOTFBWSZTWaYNvysAAAJdgAAQQAAQAABAEybQECAAIpkxMJ+qEAABavGeEK91AD4u5IpwoSFMG35W',
  'base64'
);
// `printf 'Hello from zstd\n' | zstd -19 | base64`
const ZSTD_FIXTURE = Buffer.from('KLUv/QRogQAASGVsbG8gZnJvbSB6c3RkCn6L+GQ=', 'base64');
// Zip archive with the `docs/readme.md` and `info/index.json` files, created with Python's zipfile
const ZIP_FIXTURE = Buffer.from(
  'UEsDBBQAAAAAAIMYIlhYgLP+GAEAABgBAAAOAAAAZG9jcy9yZWFkbWUubWQjIFppcCBhcmNoaXZlCiMgWmlwIGFyY2hpdmUKIyBaaXAgYXJjaGl2ZQojIFppcCBhcmNoaXZlCiMgWmlwIGFyY2hpdmUKIyBaaXAgYXJjaGl2ZQojIFppcCBhcmNoaXZlCiMgWmlwIGFyY2hpdmUKIyBaaXAgYXJjaGl2ZQojIFppcCBhcmNoaXZlCiMgWmlwIGFyY2hpdmUKIyBaaXAgYXJjaGl2ZQojIFppcCBhcmNoaXZlCiMgWmlwIGFyY2hpdmUKIyBaaXAgYXJjaGl2ZQojIFppcCBhcmNoaXZlCiMgWmlwIGFyY2hpdmUKIyBaaXAgYXJjaGl2ZQojIFppcCBhcmNoaXZlCiMgWmlwIGFyY2hpdmUKUEsDBBQAAAAAAIMYIlhIQD2lEgAAABIAAAAPAAAAaW5mby9pbmRleC5qc29ueyJuYW1lIjogInppcHBlZCJ9UEsBAhQDFAAAAAAAgxgiWFiAs/4YAQAAGAEAAA4AAAAAAAAAAAAAAIABAAAAAGRvY3MvcmVhZG1lLm1kUEsBAhQDFAAAAAAAgxgiWEhAPaUSAAAAEgAAAA8AAAAAAAAAAAAAAIABRAEAAGluZm8vaW5kZXguanNvblBLBQYAAAAAAgACAHkAAACDAQAAAAA=',
  'base64'
);

describe('untarjs', () => {
  let untarjs;

  before(async () => {
    ({ untarjs } = await createUntarJS());
  });

  describe('extraction', () => {
    it('extracts a tar archive', async () => {
      const files = await untarjs.extractData(
        createTar([file('hello.txt', 'Hello from Node')])
      );

      expect(Object.keys(files)).toEqual(['hello.txt']);
      expect(text(files['hello.txt'])).toEqual('Hello from Node');
    });

    it('extracts a compressed tar archive with several entries, in order', async () => {
      const files = await untarjs.extractData(
        gzipSync(
          createTar([
            { name: 'pkg/', typeflag: '5', mode: 0o755 },
            file('pkg/a.txt', 'A'),
            file('pkg/empty.txt', ''),
            file('pkg/sub/b.txt', 'B'.repeat(5000))
          ])
        )
      );

      expect(Object.keys(files)).toEqual([
        'pkg/',
        'pkg/a.txt',
        'pkg/empty.txt',
        'pkg/sub/b.txt'
      ]);
      expect(files['pkg/'].length).toEqual(0);
      expect(text(files['pkg/a.txt'])).toEqual('A');
      expect(files['pkg/empty.txt'].length).toEqual(0);
      expect(text(files['pkg/sub/b.txt'])).toEqual('B'.repeat(5000));
    });

    it('extracts entries larger than the internal read buffer', async () => {
      // Not a multiple of the 1MB read chunk, with a pattern to detect misplaced chunks
      const size = 24 * MB + 12345;
      const content = Buffer.alloc(size);
      for (let i = 0; i + 4 <= size; i += 4) {
        content.writeUInt32LE(i, i);
      }
      const files = await untarjs.extractData(
        createTar([file('large.bin', content), file('after.txt', 'after')])
      );

      expect(files['large.bin'].length).toEqual(size);
      expect(Buffer.compare(Buffer.from(files['large.bin']), content)).toEqual(0);
      expect(text(files['after.txt'])).toEqual('after');
    });

    it('extracts a zip archive', async () => {
      const files = await untarjs.extractData(ZIP_FIXTURE);

      expect(Object.keys(files)).toEqual(['docs/readme.md', 'info/index.json']);
      expect(text(files['docs/readme.md'])).toEqual('# Zip archive\n'.repeat(20));
      expect(JSON.parse(text(files['info/index.json']))).toEqual({
        name: 'zipped'
      });
    });

    it('returns entries which do not share memory with each other', async () => {
      const files = await untarjs.extractData(
        createTar([file('a.txt', 'aaaa'), file('b.txt', 'bbbb')])
      );

      expect(files['a.txt'].buffer === files['b.txt'].buffer).toEqual(false);
      files['a.txt'][0] = 0x7a;
      expect(text(files['b.txt'])).toEqual('bbbb');
    });

    it('keeps the last entry when a path appears twice', async () => {
      const files = await untarjs.extractData(
        createTar([file('dup.txt', 'first'), file('dup.txt', 'second')])
      );

      expect(Object.keys(files)).toEqual(['dup.txt']);
      expect(text(files['dup.txt'])).toEqual('second');
    });

    it('returns an empty object for empty data', async () => {
      expect(await untarjs.extractData(new Uint8Array(0))).toEqual({});
    });
  });

  describe('symlinks', () => {
    it('resolves symlinks to the data of their target', async () => {
      const files = await untarjs.extractData(
        createTar([
          // The symlink comes before its target in the archive
          symlink('lib/libfoo.so', 'libfoo.so.1'),
          file('lib/libfoo.so.1', 'libfoo'),
          file('lib/sub/data.txt', 'data'),
          symlink('lib/data-link', 'sub/data.txt')
        ])
      );

      // Symlinks are returned after the other entries
      expect(Object.keys(files)).toEqual([
        'lib/libfoo.so.1',
        'lib/sub/data.txt',
        'lib/libfoo.so',
        'lib/data-link'
      ]);
      expect(text(files['lib/libfoo.so'])).toEqual('libfoo');
      expect(text(files['lib/data-link'])).toEqual('data');
    });

    it('shares the data of the symlink target instead of copying it', async () => {
      const files = await untarjs.extractData(
        createTar([
          file('dir/target.txt', 'shared'),
          symlink('dir/link', 'target.txt')
        ])
      );

      expect(text(files['dir/link'])).toEqual('shared');
      expect(files['dir/link'] === files['dir/target.txt']).toEqual(true);
    });

    it('resolves chains of symlinks', async () => {
      const files = await untarjs.extractData(
        createTar([
          symlink('bin/python', 'python3'),
          symlink('bin/python3', 'python3.13'),
          file('bin/python3.13', 'interpreter'),
          symlink('bin/py', 'python')
        ])
      );

      expect(text(files['bin/python'])).toEqual('interpreter');
      expect(text(files['bin/python3'])).toEqual('interpreter');
      expect(text(files['bin/py'])).toEqual('interpreter');
    });

    it('skips symlinks which cannot be resolved', async () => {
      const files = await untarjs.extractData(
        createTar([
          file('dir/file.txt', 'content'),
          file('dir/empty.txt', ''),
          symlink('dir/dangling', 'missing.txt'),
          symlink('dir/to-empty', 'empty.txt'),
          symlink('dir/loop-a', 'loop-b'),
          symlink('dir/loop-b', 'loop-a'),
          // Paths are not normalized: `..`, absolute targets and symlinks at the root
          // of the archive (resolved as `./target`) are not supported
          symlink('dir/sub/parent', '../file.txt'),
          symlink('dir/absolute', '/dir/file.txt'),
          file('root.txt', 'root'),
          symlink('root-link', 'root.txt'),
          symlink('dir/ok', 'file.txt')
        ])
      );

      expect(Object.keys(files)).toEqual([
        'dir/file.txt',
        'dir/empty.txt',
        'root.txt',
        'dir/ok'
      ]);
    });

    it('resolves many symlinks', async () => {
      const count = 5000;
      const entries = [];
      for (let i = 0; i < count; i++) {
        entries.push(file(`lib/libpkg${i}.so.1.2.3`, `library ${i}`));
      }
      for (let i = 0; i < count; i++) {
        entries.push(symlink(`lib/libpkg${i}.so.1`, `libpkg${i}.so.1.2.3`));
        entries.push(symlink(`lib/libpkg${i}.so`, `libpkg${i}.so.1`));
      }
      const files = await untarjs.extractData(gzipSync(createTar(entries)));

      expect(Object.keys(files).length).toEqual(3 * count);
      for (let i = 0; i < count; i++) {
        expect(text(files[`lib/libpkg${i}.so`])).toEqual(`library ${i}`);
        expect(text(files[`lib/libpkg${i}.so.1`])).toEqual(`library ${i}`);
      }
    });
  });

  describe('decompression only', () => {
    it('decompresses gzip data', async () => {
      const files = await untarjs.extractData(gzipSync('Hello from gzip\n'), true);

      expect(Object.keys(files)).toEqual(['data']);
      expect(text(files['data'])).toEqual('Hello from gzip\n');
    });

    it('decompresses bzip2 data', async () => {
      const files = await untarjs.extractData(BZIP2_FIXTURE, true);

      expect(text(files['data'])).toEqual('Hello from bzip2\n');
    });

    it('decompresses zstd data', async () => {
      const files = await untarjs.extractData(ZSTD_FIXTURE, true);

      expect(text(files['data'])).toEqual('Hello from zstd\n');
    });

    it('decompresses large data', async () => {
      // Text content (binary patterns may be detected as nested compressed data by libarchive)
      const lines = [];
      for (let i = 0; i < 200000; i++) {
        lines.push(`line ${i}\n`);
      }
      const content = Buffer.from(lines.join(''));
      const size = 40 * MB + 7;
      const large = Buffer.alloc(size);
      for (let offset = 0; offset < size; offset += content.length) {
        content.copy(large, offset);
      }
      const files = await untarjs.extractData(gzipSync(large), true);

      expect(files['data'].length).toEqual(size);
      expect(Buffer.compare(Buffer.from(files['data']), large)).toEqual(0);
    });

    it('returns uncompressed data as is', async () => {
      const files = await untarjs.extractData(Buffer.from('plain text'), true);

      expect(text(files['data'])).toEqual('plain text');
    });
  });

  describe('metadata', () => {
    it('loads the files metadata', async () => {
      const mtime = 1700000000;
      const files = await untarjs.extractDataWithMetadata(
        createTar([
          { name: 'pkg/', typeflag: '5', mode: 0o755, mtime },
          file('pkg/run.sh', '#!/bin/sh\necho hi\n', {
            mode: 0o755,
            uid: 1000,
            gid: 100,
            mtime
          }),
          file('pkg/readme.txt', 'readme', { mode: 0o600, mtime }),
          symlink('pkg/run-link', 'run.sh', { mode: 0o777, mtime }),
          {
            name: 'pkg/hard.txt',
            typeflag: '1',
            linkname: 'pkg/readme.txt',
            mtime
          }
        ])
      );

      expect(files['pkg/'].metadata).toEqual({
        mode: 0o755,
        type: 'directory',
        size: 0,
        mtime,
        uid: 0,
        gid: 0
      });
      expect(files['pkg/run.sh'].metadata).toEqual({
        mode: 0o755,
        type: 'file',
        size: 18,
        mtime,
        uid: 1000,
        gid: 100
      });
      expect(files['pkg/readme.txt'].metadata.mode).toEqual(0o600);
      expect(files['pkg/readme.txt'].metadata.type).toEqual('file');

      // Symlinks are resolved: they get the target data and their own metadata
      expect(text(files['pkg/run-link'].data)).toEqual('#!/bin/sh\necho hi\n');
      expect(files['pkg/run-link'].metadata).toEqual({
        mode: 0o777,
        type: 'symlink',
        size: 18,
        mtime,
        uid: 0,
        gid: 0,
        linkTarget: 'run.sh'
      });

      // Hardlinks are not resolved
      expect(files['pkg/hard.txt'].data.length).toEqual(0);
      expect(files['pkg/hard.txt'].metadata.type).toEqual('hardlink');
      expect(files['pkg/hard.txt'].metadata.linkTarget).toEqual('pkg/readme.txt');
    });

    it('returns the same files as extractData', async () => {
      const archive = createTar([
        file('a.txt', 'A'),
        symlink('link', 'a.txt'),
        file('b.txt', 'B')
      ]);
      const files = await untarjs.extractData(archive);
      const filesWithMetadata = await untarjs.extractDataWithMetadata(archive);

      expect(Object.keys(filesWithMetadata)).toEqual(Object.keys(files));
      for (const [name, data] of Object.entries(files)) {
        expect(text(filesWithMetadata[name].data)).toEqual(text(data));
      }
    });
  });

  describe('errors', () => {
    const silenceConsoleError = async callback => {
      const consoleError = console.error;
      console.error = () => {};
      try {
        return await callback();
      } finally {
        console.error = consoleError;
      }
    };

    it('throws on unrecognized archives', async () => {
      await silenceConsoleError(async () => {
        await expect(
          untarjs.extractData(Buffer.from('this is not an archive'))
        ).toBeRejectedWith('Unrecognized archive format');
      });
    });

    it('throws on truncated archives', async () => {
      const archive = gzipSync(
        createTar([file('random.bin', Buffer.alloc(300000, 'x')), file('b', 'b')])
      );
      const random = Buffer.alloc(300000);
      for (let i = 0; i < random.length; i++) {
        random[i] = (i * 2654435761) >>> 24;
      }
      const incompressible = createTar([file('random.bin', random)]);

      await silenceConsoleError(async () => {
        await expect(
          untarjs.extractData(incompressible.subarray(0, 150000))
        ).toBeRejectedWith('Truncated tar archive');
        await expect(
          untarjs.extractData(archive.subarray(0, archive.length - 100))
        ).toBeRejected();
      });

      // The instance is still usable
      const files = await untarjs.extractData(createTar([file('ok.txt', 'ok')]));
      expect(text(files['ok.txt'])).toEqual('ok');
    });
  });

  describe('bzip2', { skip: noBzip2 }, () => {
    it('extracts archives of several blocks', async () => {
      // About 3 bzip2 blocks of 900k, with entries spanning block boundaries
      const contents = [pseudoText(1500000), pseudoText(5), pseudoText(1200000)];
      const entries = contents.map((contents, i) => file(`file${i}.txt`, contents));
      const files = await untarjs.extractData(bzip2(createTar(entries)));

      expect(Object.keys(files)).toEqual(['file0.txt', 'file1.txt', 'file2.txt']);
      contents.forEach((contents, i) => {
        expect(Buffer.compare(Buffer.from(files[`file${i}.txt`]), contents)).toEqual(0);
      });
    });

    it('decompresses all the streams of concatenated bzip2 data', async () => {
      const parts = [pseudoText(1000), pseudoText(300000), Buffer.from('end\n')];
      const data = Buffer.concat(parts.map((part, i) => bzip2(part, i + 1)));
      const files = await untarjs.extractData(data, true);

      expect(Buffer.compare(Buffer.from(files['data']), Buffer.concat(parts))).toEqual(0);
    });

    it('rejects corrupted and truncated data', async () => {
      const archive = bzip2(createTar([file('a.txt', pseudoText(200000))]));
      const corrupted = Buffer.from(archive);
      corrupted[archive.length >> 1] ^= 0x10;
      const consoleError = console.error;
      console.error = () => {};
      try {
        await expect(untarjs.extractData(corrupted)).toBeRejected();
        await expect(
          untarjs.extractData(archive.subarray(0, archive.length - 1000))
        ).toBeRejectedWith('truncated');
      } finally {
        console.error = consoleError;
      }
    });
  });

  describe('memory', () => {
    it('does not copy the archive into the WebAssembly memory', async () => {
      const { untarjs, memory } = await createUntarJS();
      const initialMemory = memory.buffer.byteLength;

      // An uncompressed archive of 40MB
      const archive = createTar([file('big.bin', pseudoText(40 * MB))]);
      const files = await untarjs.extractData(archive);

      expect(files['big.bin'].length).toEqual(40 * MB);
      expect(memory.buffer.byteLength - initialMemory < 4 * MB).toEqual(true);
    });

    it('decompresses bzip2 with a bounded memory', { skip: noBzip2 }, async () => {
      const { untarjs, memory } = await createUntarJS();
      const content = pseudoText(8 * MB);
      const files = await untarjs.extractData(bzip2(content), true);

      expect(Buffer.compare(Buffer.from(files['data']), content)).toEqual(0);
      // The decoder state of a 900k block: about 8MB
      expect(memory.buffer.byteLength < 16 * MB).toEqual(true);
    });

    it('does not hold the extracted data in the WebAssembly memory', async () => {
      const { untarjs, memory } = await createUntarJS();
      const initialMemory = memory.buffer.byteLength;

      // 4 x 16MB of highly compressible data, the archive itself is small
      const entries = [];
      for (let i = 0; i < 4; i++) {
        entries.push(file(`blob${i}.bin`, Buffer.alloc(16 * MB, i)));
      }
      const archive = gzipSync(createTar(entries));
      expect(archive.length < MB).toEqual(true);

      const files = await untarjs.extractData(archive);
      for (let i = 0; i < 4; i++) {
        expect(files[`blob${i}.bin`].length).toEqual(16 * MB);
        expect(files[`blob${i}.bin`].every(byte => byte === i)).toEqual(true);
      }
      expect(memory.buffer.byteLength).toEqual(initialMemory);

      // Same for decompression only
      const decompressed = await untarjs.extractData(
        gzipSync(Buffer.alloc(48 * MB, 7)),
        true
      );
      expect(decompressed['data'].length).toEqual(48 * MB);
      expect(memory.buffer.byteLength).toEqual(initialMemory);
    });

    it('does not leak memory', async () => {
      const { untarjs, memory } = await createUntarJS();
      const entries = [];
      for (let i = 0; i < 2000; i++) {
        const dir = `some/quite/long/directory/name/to/use/memory/${i}`;
        entries.push(file(`${dir}/file.txt`, `content ${i}`.repeat(50)));
        entries.push(symlink(`${dir}/link`, 'file.txt'));
        entries.push(symlink(`${dir}/dangling`, 'missing'));
      }
      const archive = gzipSync(createTar(entries));
      // Truncated in the middle of the data of the last entry
      const tar = createTar([...entries, file('big.bin', Buffer.alloc(100000, 1))]);
      const truncated = tar.subarray(0, tar.length - 60000);

      const run = async () => {
        const files = await untarjs.extractDataWithMetadata(archive);
        expect(Object.keys(files).length).toEqual(4000);
        const consoleError = console.error;
        console.error = () => {};
        try {
          await expect(untarjs.extractData(truncated)).toBeRejected();
        } finally {
          console.error = consoleError;
        }
      };

      await run();
      const memoryAfterFirstRun = memory.buffer.byteLength;
      for (let i = 0; i < 40; i++) {
        await run();
      }
      expect(memory.buffer.byteLength).toEqual(memoryAfterFirstRun);
    });
  });

  describe('conda package', () => {
    let archive;

    before(async () => {
      const response = await fetch(condaPackageUrl, {
        signal: AbortSignal.timeout(30_000)
      });
      if (!response.ok) {
        throw new Error(`Failed to download conda package: HTTP ${response.status}`);
      }
      archive = new Uint8Array(await response.arrayBuffer());
    });

    it('extracts the conda package from the README example', async () => {
      const files = await untarjs.extract(condaPackageUrl);
      const packageMetadata = JSON.parse(text(files['info/index.json']));

      expect(packageMetadata.name).toEqual('_libgcc_mutex');
      expect(packageMetadata.version).toEqual('0.1');
    });

    it('loads the conda package files metadata', async () => {
      const files = await untarjs.extractDataWithMetadata(archive);
      const { data, metadata } = files['info/index.json'];

      expect(JSON.parse(text(data)).name).toEqual('_libgcc_mutex');
      expect(metadata.type).toEqual('file');
      expect(metadata.size).toEqual(data.length);
      expect(metadata.mode & 0o400).toEqual(0o400);
      expect(metadata.mtime > 0).toEqual(true);
    });
  });
});
