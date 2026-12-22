#ifndef FASTBZ2_H
#define FASTBZ2_H

#include <stdint.h>

/*
 * A fast bzip2 decoder.
 *
 * libbzip2 decodes Huffman codes one bit at a time, from a resumable state machine. This decoder
 * pulls its input from a callback instead, so that it can decode a whole block at once, with a
 * 64-bit bit buffer and table-driven Huffman decoding. The inverse BWT is walked from both ends
 * at once (two independent chains of cache misses). It handles concatenated streams and legacy
 * randomized blocks, and verifies all the checksums.
 */

/* Reads up to `len` bytes of compressed input into `buf`: returns the number of bytes read,
 * 0 at the end of the input, a negative value on error */
typedef int32_t (*fastbz2_source)(void* ctx, uint8_t* buf, int32_t len);

typedef struct fastbz2 fastbz2;

fastbz2* fastbz2_new(fastbz2_source source, void* ctx);

/* Decompresses up to `len` bytes into `out`: returns the number of bytes written (0 once all the
 * streams are decompressed), or -1 on error (see fastbz2_error) */
int32_t fastbz2_read(fastbz2* decoder, uint8_t* out, int32_t len);

const char* fastbz2_error(const fastbz2* decoder);

void fastbz2_free(fastbz2* decoder);

#endif
