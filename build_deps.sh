#!/bin/bash
# Builds the C dependencies of unpack.c (zlib-ng, bzip2, zstd, libarchive) from source with emsdk,
# into libs/prefix. They are built for speed (-O3, WebAssembly SIMD) and libarchive is
# configured with only what untarjs needs. zlib-ng (in zlib compatible mode) inflates about 1.4x
# faster than zlib in WebAssembly.
#
# Usage: ./build_deps.sh   (emsdk must be activated, cmake must be on the PATH)
set -euo pipefail

THIS_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null 2>&1 && pwd )"
SRC=$THIS_DIR/libs/src
BUILD=$THIS_DIR/libs/build
PREFIX=$THIS_DIR/libs/prefix

ZLIB_NG_VERSION=2.3.3
BZIP2_VERSION=1.0.8
ZSTD_VERSION=1.5.7
LIBARCHIVE_VERSION=3.8.1

# Flags of the host toolchain (e.g. from an active conda environment) would break the wasm build
unset CPPFLAGS CXXFLAGS LDFLAGS LDLIBS CC CXX AR
export CFLAGS="-O3 -msimd128 -DNDEBUG"

mkdir -p "$SRC" "$BUILD" "$PREFIX/include" "$PREFIX/lib"

fetch() {
    local url=$1 file=$2 sha256=$3
    if [ ! -f "$SRC/$file" ]; then
        curl -sSfL -o "$SRC/$file" "$url"
    fi
    echo "$sha256  $SRC/$file" | sha256sum -c --quiet
    rm -rf "$BUILD/${file%.tar.gz}"
    tar -xzf "$SRC/$file" -C "$BUILD"
}

fetch https://github.com/zlib-ng/zlib-ng/archive/refs/tags/$ZLIB_NG_VERSION.tar.gz \
    zlib-ng-$ZLIB_NG_VERSION.tar.gz f9c65aa9c852eb8255b636fd9f07ce1c406f061ec19a2e7d508b318ca0c907d1
fetch https://sourceware.org/pub/bzip2/bzip2-$BZIP2_VERSION.tar.gz \
    bzip2-$BZIP2_VERSION.tar.gz ab5a03176ee106d3f0fa90e381da478ddae405918153cca248e682cd0c4a2269
fetch https://github.com/facebook/zstd/releases/download/v$ZSTD_VERSION/zstd-$ZSTD_VERSION.tar.gz \
    zstd-$ZSTD_VERSION.tar.gz eb33e51f49a15e023950cd7825ca74a4a2b43db8354825ac24fc1b7ee09e6fa3
fetch https://github.com/libarchive/libarchive/releases/download/v$LIBARCHIVE_VERSION/libarchive-$LIBARCHIVE_VERSION.tar.gz \
    libarchive-$LIBARCHIVE_VERSION.tar.gz bde832a5e3344dc723cfe9cc37f8e54bde04565bfe6f136bc1bd31ab352e9fab

# zlib-ng, with the zlib API
cd "$BUILD/zlib-ng-$ZLIB_NG_VERSION"
emcmake cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS="$CFLAGS" \
    -DZLIB_COMPAT=ON -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF -DZLIB_ENABLE_TESTS=OFF \
    -DZLIBNG_ENABLE_TESTS=OFF -DWITH_GTEST=OFF -DWITH_GZFILEOP=OFF -DWITH_RUNTIME_CPU_DETECTION=OFF \
    > cmake.log
emmake make -C build -j"$(nproc)" zlib-ng > make.log
cp build/libz.a "$PREFIX/lib/libz.a"
cp build/zlib.h build/zconf.h build/zlib_name_mangling.h "$PREFIX/include/"

# bzip2 (decompression only)
cd "$BUILD/bzip2-$BZIP2_VERSION"
emcc $CFLAGS -D_FILE_OFFSET_BITS=64 -c blocksort.c huffman.c crctable.c randtable.c compress.c decompress.c bzlib.c
emar rcs "$PREFIX/lib/libbz2.a" blocksort.o huffman.o crctable.o randtable.o compress.o decompress.o bzlib.o
cp bzlib.h "$PREFIX/include/"

# zstd (decompression only)
cd "$BUILD/zstd-$ZSTD_VERSION/lib"
emcc $CFLAGS -DZSTD_DISABLE_ASM -DZSTD_MULTITHREAD=0 -DZSTD_LEGACY_SUPPORT=0 -c \
    common/*.c decompress/*.c
emar rcs "$PREFIX/lib/libzstd.a" *.o
cp zstd.h zstd_errors.h zdict.h "$PREFIX/include/"

# libarchive: read support only, with zlib, bzip2 and zstd
cd "$BUILD/libarchive-$LIBARCHIVE_VERSION"
emcmake cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS="$CFLAGS" \
    -DCMAKE_INSTALL_PREFIX="$PREFIX" \
    -DBUILD_SHARED_LIBS=OFF -DENABLE_TEST=OFF -DENABLE_WERROR=OFF \
    -DENABLE_TAR=OFF -DENABLE_CPIO=OFF -DENABLE_CAT=OFF -DENABLE_UNZIP=OFF \
    -DENABLE_ZLIB=ON -DENABLE_BZip2=ON -DENABLE_ZSTD=ON \
    -DENABLE_LZMA=OFF -DENABLE_LZ4=OFF -DENABLE_LZO=OFF -DENABLE_LIBB2=OFF \
    -DENABLE_OPENSSL=OFF -DENABLE_MBEDTLS=OFF -DENABLE_NETTLE=OFF -DENABLE_CNG=OFF \
    -DENABLE_LIBXML2=OFF -DENABLE_EXPAT=OFF -DENABLE_PCREPOSIX=OFF -DENABLE_PCRE2POSIX=OFF \
    -DENABLE_LIBGCC=OFF -DPOSIX_REGEX_LIB=NONE -DENABLE_ICONV=OFF -DENABLE_ACL=OFF -DENABLE_XATTR=OFF \
    -DZLIB_INCLUDE_DIR="$PREFIX/include" -DZLIB_LIBRARY="$PREFIX/lib/libz.a" \
    -DBZIP2_INCLUDE_DIR="$PREFIX/include" -DBZIP2_LIBRARIES="$PREFIX/lib/libbz2.a" \
    -DZSTD_INCLUDE_DIR="$PREFIX/include" -DZSTD_LIBRARY="$PREFIX/lib/libzstd.a" \
    > cmake.log
emmake make -C build -j"$(nproc)" archive_static > make.log
cp build/libarchive/libarchive.a "$PREFIX/lib/"
cp libarchive/archive.h libarchive/archive_entry.h "$PREFIX/include/"
grep -E "HAVE_(ZLIB_H|BZLIB_H|ZSTD_H|LIBZ|LIBBZ2|LIBZSTD)\b" build/config.h

echo "Dependencies built in $PREFIX"
