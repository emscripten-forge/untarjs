/**
 * Node module loader hooks making the bundler-oriented ESM of lib/ loadable by Node in the tests:
 * - extensionless relative imports (`import ... from './helper'`) are resolved to `.js` files
 * - `.js` files of lib/ are loaded as ES modules (package.json has no `"type": "module"`), except
 *   the Emscripten generated `unpack.js` which is CommonJS
 * - the `.wasm` import is replaced by a stub, the tests pass the WASM file location to `initUntarJS`
 */
import { readFile } from 'node:fs/promises';

export async function resolve(specifier, context, nextResolve) {
  if (specifier.startsWith('.') && !/\.(m?js|cjs|wasm|json)$/.test(specifier)) {
    specifier += '.js';
  }
  return nextResolve(specifier, context);
}

export async function load(url, context, nextLoad) {
  if (url.endsWith('.wasm')) {
    return {
      format: 'module',
      source: 'export default "unpack.wasm";',
      shortCircuit: true
    };
  }
  if (
    url.startsWith('file:') &&
    url.includes('/lib/') &&
    url.endsWith('.js') &&
    !url.endsWith('/unpack.js') &&
    !url.includes('/node_modules/')
  ) {
    return {
      format: 'module',
      source: await readFile(new URL(url)),
      shortCircuit: true
    };
  }
  return nextLoad(url, context);
}
