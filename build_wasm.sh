#!/bin/bash

set -e

THIS_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null 2>&1 && pwd )"
LIBS_FOLDER="libs"
WASM_LIB="lib"
EMSDK_VERSION="7.0.5"

EMSDK_DIR=$THIS_DIR/libs/emsdk
PREFIX=$THIS_DIR/libs/prefix

cd $THIS_DIR
mkdir -p "$LIBS_FOLDER" "$WASM_LIB"

if [ ! -d "$EMSDK_DIR" ]; then
    echo "Cloning emsdk repository..."
    git clone https://github.com/emscripten-core/emsdk.git "$EMSDK_DIR"
fi
"$EMSDK_DIR/emsdk" install "$EMSDK_VERSION"
"$EMSDK_DIR/emsdk" activate "$EMSDK_VERSION"
source "$EMSDK_DIR/emsdk_env.sh"

# Flags of the host toolchain (e.g. from an active conda environment) would break the wasm build
unset CFLAGS CPPFLAGS CXXFLAGS LDFLAGS LDLIBS CC CXX AR

# zlib, bzip2, zstd and libarchive, built from source with the same emsdk
if [ ! -f "$PREFIX/lib/libarchive.a" ]; then
    ./build_deps.sh
fi

echo "Start of compiling unpack.c"

# The memory starts small and grows as needed: the archive is never copied into it, so it only
# holds fixed size buffers and the decompressor state (a WebAssembly memory never shrinks)
emcc unpack.c fastbz2.c -o $WASM_LIB/unpack.js \
    -I$PREFIX/include -O3 -msimd128 \
    ${PREFIX}/lib/libarchive.a \
    ${PREFIX}/lib/libz.a ${PREFIX}/lib/libbz2.a ${PREFIX}/lib/libzstd.a \
    -s MODULARIZE=1 -s WASM=1 -s ALLOW_MEMORY_GROWTH=1 \
    -s INITIAL_MEMORY=1MB \
    -s ENVIRONMENT=web,node \
    -s EXPORTED_RUNTIME_METHODS='["ccall", "cwrap", "getValue", "UTF8ToString", "wasmMemory"]' \
    -s EXPORTED_FUNCTIONS="['_reader_open', '_reader_next', '_reader_read', '_reader_chunk', '_reader_chunk_offset', '_reader_status', '_reader_error', '_reader_close']"

echo "Build completed successfully!"
