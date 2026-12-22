#include "fastbz2.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#define BLOCK_MAGIC 0x314159265359ULL
#define END_MAGIC 0x177245385090ULL
#define MAX_GROUPS 6
#define MAX_ALPHA 258
#define MAX_CODE_LEN 20
#define GROUP_SIZE 50
#define MAX_SELECTORS 18002
/* Codes up to this length are decoded with a single table lookup */
#define TABLE_BITS 10
#define READ_BUFFER_SIZE (32 * 1024)

#define LIKELY(x) __builtin_expect(!!(x), 1)
#define UNLIKELY(x) __builtin_expect(!!(x), 0)

static const uint16_t RAND_NUMS[512];

/* ------------------------------------------------------------------------------------------- */
/* MSB-first bit reader with a 64-bit buffer (the next bit is the most significant one) */

typedef struct {
    fastbz2_source source;
    void* ctx;
    size_t pos;
    size_t end;
    uint64_t bitbuf;
    uint32_t bitcount;    /* number of valid bits in bitbuf */
    uint64_t discarded;   /* bytes dropped from the front of buf so far */
    bool exhausted;       /* the source returned its last byte */
    uint64_t real_end;    /* offset, in the whole input, of the end of the real data */
    uint8_t buf[READ_BUFFER_SIZE + 16];
} BitReader;

static inline uint64_t load_be64(const uint8_t* p) {
    uint64_t v;
    memcpy(&v, p, 8);
    return __builtin_bswap64(v);
}

static void refill_slow(BitReader* b);

/* Fills the bit buffer with at least 56 bits */
static inline void refill(BitReader* b) {
    if (LIKELY(b->pos + 8 <= b->end)) {
        b->bitbuf |= load_be64(b->buf + b->pos) >> b->bitcount;
        b->pos += (63 - b->bitcount) >> 3;
        b->bitcount |= 56;
    } else {
        refill_slow(b);
    }
}

static void mark_end(BitReader* b) {
    /* Past the end, zeros are read: check_overrun tells if they were used */
    b->exhausted = true;
    b->real_end = b->discarded + b->end;
    memset(b->buf + b->end, 0, 16);
    b->end += 16;
}

__attribute__((noinline)) static void refill_slow(BitReader* b) {
    if (!b->exhausted) {
        /* Move the remaining bytes to the front and read more */
        memmove(b->buf, b->buf + b->pos, b->end - b->pos);
        b->discarded += b->pos;
        b->end -= b->pos;
        b->pos = 0;
        while (b->end < READ_BUFFER_SIZE) {
            int32_t n = b->source(b->ctx, b->buf + b->end, (int32_t)(READ_BUFFER_SIZE - b->end));
            if (n <= 0) {
                /* A read error is reported as a truncation by check_overrun */
                mark_end(b);
                break;
            }
            b->end += (size_t)n;
        }
        if (b->pos + 8 <= b->end) {
            refill(b);
            return;
        }
    } else if (b->pos + 8 > b->end) {
        /* Endless zeros past the end of the input */
        b->discarded += b->pos;
        memset(b->buf, 0, 16);
        b->pos = 0;
        b->end = 16;
    }
    while (b->bitcount <= 56 && b->pos < b->end) {
        b->bitbuf |= (uint64_t)b->buf[b->pos] << (56 - b->bitcount);
        b->pos++;
        b->bitcount += 8;
    }
}

static inline uint32_t peek(const BitReader* b, uint32_t n) {
    return (uint32_t)(b->bitbuf >> (64 - n));
}

static inline void consume(BitReader* b, uint32_t n) {
    b->bitbuf <<= n;
    b->bitcount -= n;
}

/* Reads n bits (1 to 32) */
static inline uint32_t getbits(BitReader* b, uint32_t n) {
    if (b->bitcount < n) {
        refill(b);
    }
    uint32_t v = peek(b, n);
    consume(b, n);
    return v;
}

/* Position, in bits, of the next bit to read */
static uint64_t position(const BitReader* b) {
    return (b->discarded + b->pos) * 8 - b->bitcount;
}

/* True if bits past the end of the input were consumed */
static bool overrun(const BitReader* b) {
    return b->exhausted && position(b) > b->real_end * 8;
}

/* True if all the input was consumed (ignoring the bits up to the next byte boundary) */
static bool at_end(BitReader* b) {
    if (!b->exhausted && b->end - b->pos < 8) {
        refill_slow(b);
    }
    return b->exhausted && (position(b) + 7) / 8 >= b->real_end;
}

static void align_to_byte(BitReader* b) {
    consume(b, b->bitcount % 8);
}

/* ------------------------------------------------------------------------------------------- */
/* Huffman decoding table of one group */

typedef struct {
    /* symbol << 5 | length for codes of at most TABLE_BITS bits, 0 for longer codes */
    uint16_t lookup[1 << TABLE_BITS];
    /* Largest code of each length (-1 if none), for the slow path */
    int32_t limit[MAX_CODE_LEN + 2];
    /* Index in perm of the first code of each length, minus that code */
    int32_t base[MAX_CODE_LEN + 2];
    /* Symbols sorted by code */
    uint16_t perm[MAX_ALPHA];
    uint32_t max_len;
} Table;

/* Builds the canonical code: codes are assigned by increasing length, then symbol */
static bool build_table(Table* t, const uint8_t* lengths, int alpha_size) {
    uint32_t count[MAX_CODE_LEN + 2] = {0};
    for (int i = 0; i < alpha_size; i++) {
        count[lengths[i]]++;
    }
    /* Over-subscribed codes are invalid (a complete code has a Kraft sum of exactly 1) */
    uint64_t kraft = 0;
    for (uint32_t len = 1; len <= MAX_CODE_LEN; len++) {
        kraft += (uint64_t)count[len] << (MAX_CODE_LEN - len);
    }
    if (kraft > (1u << MAX_CODE_LEN)) {
        return false;
    }

    int p = 0;
    for (int len = 1; len <= MAX_CODE_LEN; len++) {
        for (int sym = 0; sym < alpha_size; sym++) {
            if (lengths[sym] == len) {
                t->perm[p++] = (uint16_t)sym;
            }
        }
    }

    memset(t->lookup, 0, sizeof(t->lookup));
    for (int i = 0; i < MAX_CODE_LEN + 2; i++) {
        t->limit[i] = -1;
    }
    t->max_len = 0;
    int32_t code = 0;
    int32_t index = 0;
    for (uint32_t len = 1; len <= MAX_CODE_LEN; len++) {
        int32_t n = (int32_t)count[len];
        if (n > 0) {
            t->max_len = len;
            t->base[len] = index - code;
            t->limit[len] = code + n - 1;
            if (len <= TABLE_BITS) {
                uint32_t shift = TABLE_BITS - len;
                for (int32_t k = 0; k < n; k++) {
                    uint16_t entry = (uint16_t)((t->perm[index + k] << 5) | len);
                    size_t first = (size_t)(code + k) << shift;
                    for (size_t e = 0; e < ((size_t)1 << shift); e++) {
                        t->lookup[first + e] = entry;
                    }
                }
            }
        }
        index += n;
        code = (code + n) << 1;
    }
    return true;
}

/* Returns the decoded symbol, or -1 for an invalid code. The bit buffer must hold 56 bits. */
__attribute__((noinline)) static int32_t decode_long(const Table* t, BitReader* b) {
    for (uint32_t len = TABLE_BITS + 1; len <= t->max_len; len++) {
        int32_t code = (int32_t)peek(b, len);
        if (code <= t->limit[len]) {
            consume(b, len);
            return t->perm[t->base[len] + code];
        }
    }
    return -1;
}

static inline int32_t decode_symbol(const Table* t, BitReader* b) {
    uint16_t entry = t->lookup[peek(b, TABLE_BITS)];
    if (LIKELY(entry != 0)) {
        consume(b, entry & 31);
        return entry >> 5;
    }
    return decode_long(t, b);
}

/* ------------------------------------------------------------------------------------------- */
/* CRC-32 with the MSB-first bit order of bzip2, sliced by 8 */

static uint32_t crc_tables[8][256];
static bool crc_ready = false;

static void init_crc_tables(void) {
    if (crc_ready) {
        return;
    }
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i << 24;
        for (int k = 0; k < 8; k++) {
            c = (c & 0x80000000u) ? (c << 1) ^ 0x04c11db7u : c << 1;
        }
        crc_tables[0][i] = c;
    }
    for (int t = 1; t < 8; t++) {
        for (int i = 0; i < 256; i++) {
            uint32_t prev = crc_tables[t - 1][i];
            crc_tables[t][i] = (prev << 8) ^ crc_tables[0][prev >> 24];
        }
    }
    crc_ready = true;
}

static uint32_t crc_update(uint32_t crc, const uint8_t* data, size_t len) {
    const uint32_t (*t)[256] = crc_tables;
    size_t i = 0;
    for (; i + 8 <= len; i += 8) {
        const uint8_t* c = data + i;
        uint32_t hi = crc ^ ((uint32_t)c[0] << 24 | (uint32_t)c[1] << 16 | (uint32_t)c[2] << 8 | c[3]);
        crc = t[7][hi >> 24] ^ t[6][(hi >> 16) & 0xff] ^ t[5][(hi >> 8) & 0xff] ^ t[4][hi & 0xff] ^
              t[3][c[4]] ^ t[2][c[5]] ^ t[1][c[6]] ^ t[0][c[7]];
    }
    for (; i < len; i++) {
        crc = (crc << 8) ^ t[0][(crc >> 24) ^ data[i]];
    }
    return crc;
}

/* ------------------------------------------------------------------------------------------- */

enum State { STREAM_HEADER, BLOCK_HEADER, OUTPUT, DONE, FAILED };

struct fastbz2 {
    enum State state;
    bool first_stream;
    size_t block_size_max;
    const char* error;

    /* Inverse BWT vector: byte in the low 8 bits, index of the next entry in the high 24 bits */
    uint32_t* tt;
    size_t tt_len;
    /* Inverse of tt: byte in the low 8 bits, index of the previous entry in the high 24 bits */
    uint32_t* inv;
    size_t inv_len;
    /* Symbols of the block, in order, before the final run-length decoding */
    uint8_t* symbols;
    size_t symbols_len;

    /* Output of the current block */
    size_t next;       /* index of the next symbol in symbols */
    size_t block_len;  /* number of symbols of the block */
    int32_t last;
    uint32_t run;
    uint32_t pending;  /* copies of last still to output */
    bool randomised;
    uint32_t block_crc;
    uint32_t expected_block_crc;
    uint32_t stream_crc;

    Table tables[MAX_GROUPS];
    uint8_t selectors[MAX_SELECTORS];
    size_t selector_count;
    BitReader bits;
};

static int32_t fail(fastbz2* d, const char* message) {
    /* Decoding the zeros read past the end of a truncated input fails in various ways: report the
     * truncation */
    d->error = overrun(&d->bits) ? "bzip2 decompression failed: truncated input" : message;
    d->state = FAILED;
    return -1;
}

/*
 * Grows a work buffer to hold at least `needed` elements of `size` bytes.
 *
 * Small blocks grow in powers of two. Past 64 K elements, the buffer goes straight to the maximum
 * block size of the stream: growing step by step would leave freed buffers of every size behind,
 * which the allocator cannot reuse for the larger ones, and the WebAssembly memory (which never
 * shrinks) would grow to twice what is needed.
 */
static bool grow(void** buffer, size_t* len, size_t size, size_t needed, size_t max) {
    size_t target = max;
    if (needed <= 1 << 16) {
        target = 4096;
        while (target < needed) {
            target <<= 1;
        }
        if (target > max) {
            target = max;
        }
    }
    if (target <= *len) {
        return true;
    }
    void* grown = malloc(target * size);
    if (!grown) {
        return false;
    }
    if (*len) {
        memcpy(grown, *buffer, *len * size);
    }
    free(*buffer);
    *buffer = grown;
    *len = target;
    return true;
}

fastbz2* fastbz2_new(fastbz2_source source, void* ctx) {
    init_crc_tables();
    fastbz2* d = calloc(1, sizeof(fastbz2));
    if (!d) {
        return NULL;
    }
    d->state = STREAM_HEADER;
    d->first_stream = true;
    d->last = -1;
    d->bits.source = source;
    d->bits.ctx = ctx;
    return d;
}

void fastbz2_free(fastbz2* d) {
    if (d) {
        free(d->tt);
        free(d->inv);
        free(d->symbols);
        free(d);
    }
}

const char* fastbz2_error(const fastbz2* d) {
    return d->error ? d->error : "bzip2 decompression failed";
}

/* Returns 1 if a stream starts, 0 at the end of the input, -1 on error */
static int read_stream_header(fastbz2* d) {
    BitReader* bits = &d->bits;
    if (!d->first_stream && at_end(bits)) {
        return 0;
    }
    uint32_t b = getbits(bits, 8);
    uint32_t z = getbits(bits, 8);
    uint32_t h = getbits(bits, 8);
    uint32_t level = getbits(bits, 8);
    if (b != 'B' || z != 'Z' || h != 'h' || level < '1' || level > '9') {
        if (d->first_stream) {
            return fail(d, "bzip2 decompression failed: not a bzip2 stream");
        }
        /* Trailing garbage after a complete stream is ignored, as bzip2 does */
        return 0;
    }
    if (overrun(bits)) {
        return fail(d, "");
    }
    d->first_stream = false;
    d->block_size_max = (level - '0') * 100000;
    d->stream_crc = 0;
    return 1;
}

static uint64_t read_magic(BitReader* bits) {
    uint64_t hi = getbits(bits, 24);
    uint64_t lo = getbits(bits, 24);
    return (hi << 24) | lo;
}

/* Moves mtf[0..index] one position up. Indices are mostly small: for them, a byte loop beats a call
 * to memmove. */
static inline void mtf_shift(uint8_t* mtf, size_t index) {
    if (index < 16) {
        for (size_t k = index; k > 0; k--) {
            mtf[k] = mtf[k - 1];
        }
    } else {
        memmove(mtf + 1, mtf, index);
    }
}

/* Inverts the BWT of the n symbols in tt into symbols */
__attribute__((noinline)) static bool inverse_bwt(fastbz2* d, size_t n, size_t orig_ptr,
                                                  const uint32_t* counts) {
    size_t max = d->block_size_max;
    if (d->inv_len < n && !grow((void**)&d->inv, &d->inv_len, sizeof(uint32_t), n, max)) {
        return false;
    }
    if (d->symbols_len < n && !grow((void**)&d->symbols, &d->symbols_len, 1, n, max)) {
        return false;
    }
    uint32_t* restrict tt = d->tt;
    uint32_t* restrict inv = d->inv;
    uint8_t* restrict symbols = d->symbols;

    uint32_t slots[256];
    uint32_t sum = 0;
    for (int i = 0; i < 256; i++) {
        slots[i] = sum;
        sum += counts[i];
    }
    for (size_t i = 0; i < n; i++) {
        uint32_t byte = tt[i] & 0xff;
        uint32_t slot = slots[byte]++;
        tt[slot] |= (uint32_t)i << 8;
        inv[i] = (slot << 8) | byte;
    }

    /* Forward from the first symbol, backward from the last one (which is at orig_ptr) */
    uint32_t forward = tt[orig_ptr] >> 8;
    uint32_t backward = (uint32_t)orig_ptr;
    size_t half = n / 2;
    for (size_t k = 0; k < half; k++) {
        uint32_t f = tt[forward];
        uint32_t b = inv[backward];
        symbols[k] = (uint8_t)f;
        symbols[n - 1 - k] = (uint8_t)b;
        forward = f >> 8;
        backward = b >> 8;
    }
    if (n % 2 == 1) {
        symbols[half] = (uint8_t)tt[forward];
    }
    if (d->randomised) {
        int32_t to_go = 0;
        size_t t_pos = 0;
        for (size_t i = 0; i < n; i++) {
            if (to_go == 0) {
                to_go = RAND_NUMS[t_pos];
                t_pos = (t_pos + 1) % 512;
            }
            to_go--;
            symbols[i] ^= (to_go == 1);
        }
    }
    return true;
}

__attribute__((noinline)) static int decode_block(fastbz2* d) {
    BitReader* bits = &d->bits;
    d->expected_block_crc = getbits(bits, 32);
    d->randomised = getbits(bits, 1);
    size_t orig_ptr = getbits(bits, 24);

    /* Symbols used in the block */
    uint32_t used_groups = getbits(bits, 16);
    uint8_t seq_to_unseq[256];
    int n_in_use = 0;
    for (int i = 0; i < 16; i++) {
        if (used_groups & (0x8000 >> i)) {
            uint32_t used = getbits(bits, 16);
            for (int j = 0; j < 16; j++) {
                if (used & (0x8000 >> j)) {
                    seq_to_unseq[n_in_use++] = (uint8_t)(i * 16 + j);
                }
            }
        }
    }
    if (n_in_use == 0) {
        return fail(d, "bzip2 decompression failed: no symbols in use");
    }
    int alpha_size = n_in_use + 2;

    int n_groups = (int)getbits(bits, 3);
    if (n_groups < 2 || n_groups > MAX_GROUPS) {
        return fail(d, "bzip2 decompression failed: invalid number of Huffman groups");
    }
    int n_selectors = (int)getbits(bits, 15);
    if (n_selectors == 0) {
        return fail(d, "bzip2 decompression failed: invalid number of selectors");
    }
    /* Selectors, move-to-front coded in unary */
    uint8_t mtf_groups[MAX_GROUPS] = {0, 1, 2, 3, 4, 5};
    d->selector_count = 0;
    for (int s = 0; s < n_selectors; s++) {
        int j = 0;
        while (getbits(bits, 1)) {
            if (++j >= n_groups) {
                return fail(d, "bzip2 decompression failed: invalid selector");
            }
        }
        uint8_t group = mtf_groups[j];
        memmove(mtf_groups + 1, mtf_groups, (size_t)j);
        mtf_groups[0] = group;
        /* Selectors past the limit (written by some encoders) are not used */
        if (d->selector_count < MAX_SELECTORS) {
            d->selectors[d->selector_count++] = group;
        }
    }
    if (overrun(bits)) {
        return fail(d, "");
    }

    /* Code lengths, delta coded */
    uint8_t lengths[MAX_ALPHA];
    for (int t = 0; t < n_groups; t++) {
        int32_t len = (int32_t)getbits(bits, 5);
        for (int k = 0; k < alpha_size; k++) {
            for (;;) {
                if (len < 1 || len > MAX_CODE_LEN) {
                    return fail(d, "bzip2 decompression failed: invalid code length");
                }
                if (!getbits(bits, 1)) {
                    break;
                }
                len += getbits(bits, 1) ? -1 : 1;
            }
            lengths[k] = (uint8_t)len;
        }
        if (!build_table(&d->tables[t], lengths, alpha_size)) {
            return fail(d, "bzip2 decompression failed: invalid Huffman code");
        }
    }
    if (overrun(bits)) {
        return fail(d, "");
    }

    /* Huffman decoding, run-length (RUNA/RUNB) and move-to-front decoding, into tt.
     * tt grows as needed: small archives do not pay for a whole block. */
    size_t max = d->block_size_max;
    uint32_t counts[256] = {0};
    uint8_t mtf[256];
    memcpy(mtf, seq_to_unseq, 256);
    uint32_t eob = (uint32_t)n_in_use + 1;

    uint32_t* tt = d->tt;
    size_t tt_len = d->tt_len;
    size_t n = 0;
    uint32_t run_length = 0;
    uint32_t run_weight = 1;
    size_t selector = 0;
    const Table* table = &d->tables[d->selectors[0]];
    uint32_t group_left = GROUP_SIZE;
    for (;;) {
        if (group_left == 0) {
            if (++selector >= d->selector_count) {
                d->tt = tt;
                d->tt_len = tt_len;
                return fail(d, "bzip2 decompression failed: not enough selectors");
            }
            table = &d->tables[d->selectors[selector]];
            group_left = GROUP_SIZE;
        }
        group_left--;
        refill(bits);
        int32_t sym = decode_symbol(table, bits);
        if (UNLIKELY(sym < 0)) {
            d->tt = tt;
            d->tt_len = tt_len;
            return fail(d, "bzip2 decompression failed: invalid Huffman code");
        }
        if ((uint32_t)sym <= 1) {
            /* RUNA (1) or RUNB (2), weighted by powers of 2 */
            if (run_weight > (1u << 21)) {
                d->tt = tt;
                d->tt_len = tt_len;
                return fail(d, "bzip2 decompression failed: run too long");
            }
            run_length += ((uint32_t)sym + 1) * run_weight;
            run_weight <<= 1;
            continue;
        }
        if (run_length > 0) {
            uint8_t byte = mtf[0];
            size_t end = n + run_length;
            if (end > tt_len) {
                d->tt = tt;
                d->tt_len = tt_len;
                if (end > max) {
                    return fail(d, "bzip2 decompression failed: block too long");
                }
                if (!grow((void**)&d->tt, &d->tt_len, sizeof(uint32_t), end, max)) {
                    return fail(d, "bzip2 decompression failed: out of memory");
                }
                tt = d->tt;
                tt_len = d->tt_len;
            }
            for (size_t k = n; k < end; k++) {
                tt[k] = byte;
            }
            counts[byte] += run_length;
            n = end;
            run_length = 0;
            run_weight = 1;
        }
        if ((uint32_t)sym == eob) {
            break;
        }
        /* Move-to-front */
        size_t index = (size_t)sym - 1;
        uint8_t byte = mtf[index];
        mtf_shift(mtf, index);
        mtf[0] = byte;
        if (n >= tt_len) {
            d->tt = tt;
            d->tt_len = tt_len;
            if (n >= max) {
                return fail(d, "bzip2 decompression failed: block too long");
            }
            if (!grow((void**)&d->tt, &d->tt_len, sizeof(uint32_t), n + 1, max)) {
                return fail(d, "bzip2 decompression failed: out of memory");
            }
            tt = d->tt;
            tt_len = d->tt_len;
        }
        tt[n] = byte;
        counts[byte]++;
        n++;
    }
    d->tt = tt;
    d->tt_len = tt_len;
    if (overrun(bits)) {
        return fail(d, "");
    }
    if (orig_ptr >= n) {
        return fail(d, "bzip2 decompression failed: invalid BWT origin");
    }

    if (!inverse_bwt(d, n, orig_ptr, counts)) {
        return fail(d, "bzip2 decompression failed: out of memory");
    }
    d->next = 0;
    d->block_len = n;
    d->last = -1;
    d->run = 0;
    d->pending = 0;
    d->block_crc = 0xffffffffu;
    return 0;
}

/* Writes the output of the current block: undoes the initial run-length encoding, where a byte
 * repeated 4 times is followed by its additional repeat count */
__attribute__((noinline)) static size_t output(fastbz2* d, uint8_t* out, size_t len) {
    const uint8_t* symbols = d->symbols;
    size_t count = d->block_len;
    size_t o = 0;
    size_t next = d->next;
    int32_t last = d->last;
    uint32_t run = d->run;
    for (;;) {
        if (d->pending > 0) {
            size_t k = d->pending < len - o ? d->pending : len - o;
            memset(out + o, last, k);
            d->pending -= (uint32_t)k;
            o += k;
        }
        if (o == len || next == count) {
            break;
        }
        /* Fast path: no bounds to check while there is room for a whole run */
        size_t limit = len > 256 ? len - 256 : 0;
        while (o < limit && next < count) {
            uint8_t byte = symbols[next++];
            if (run == 4) {
                memset(out + o, last, byte);
                o += byte;
                run = 0;
                continue;
            }
            out[o++] = byte;
            if (byte == last) {
                run++;
            } else {
                last = byte;
                run = 1;
            }
        }
        /* Slow path, near the end of the output buffer */
        if (o >= limit && o < len && next < count) {
            uint8_t byte = symbols[next++];
            if (run == 4) {
                d->pending = byte;
                run = 0;
                continue;
            }
            out[o++] = byte;
            if (byte == last) {
                run++;
            } else {
                last = byte;
                run = 1;
            }
        }
    }
    d->next = next;
    d->last = last;
    d->run = run;
    d->block_crc = crc_update(d->block_crc, out, o);
    return o;
}

int32_t fastbz2_read(fastbz2* d, uint8_t* out, int32_t len) {
    if (len <= 0) {
        return 0;
    }
    for (;;) {
        switch (d->state) {
            case STREAM_HEADER: {
                int r = read_stream_header(d);
                if (r < 0) {
                    return -1;
                }
                d->state = r ? BLOCK_HEADER : DONE;
                break;
            }
            case BLOCK_HEADER: {
                uint64_t magic = read_magic(&d->bits);
                if (magic == BLOCK_MAGIC) {
                    if (decode_block(d) < 0) {
                        return -1;
                    }
                    d->state = OUTPUT;
                } else if (magic == END_MAGIC) {
                    uint32_t expected = getbits(&d->bits, 32);
                    if (overrun(&d->bits)) {
                        return fail(d, "");
                    }
                    if (expected != d->stream_crc) {
                        return fail(d, "bzip2 decompression failed: stream checksum mismatch");
                    }
                    align_to_byte(&d->bits);
                    d->state = STREAM_HEADER;
                } else {
                    return fail(d, "bzip2 decompression failed: invalid block header");
                }
                break;
            }
            case OUTPUT: {
                size_t n = output(d, out, (size_t)len);
                if (d->next == d->block_len && d->pending == 0) {
                    uint32_t crc = ~d->block_crc;
                    if (crc != d->expected_block_crc) {
                        return fail(d, "bzip2 decompression failed: block checksum mismatch");
                    }
                    d->stream_crc = ((d->stream_crc << 1) | (d->stream_crc >> 31)) ^ crc;
                    d->state = BLOCK_HEADER;
                }
                if (n > 0) {
                    return (int32_t)n;
                }
                break;
            }
            case DONE:
                return 0;
            case FAILED:
                return -1;
        }
    }
}

/* Randomization table of bzip2 (for blocks written by bzip2 < 0.9.5) */
static const uint16_t RAND_NUMS[512] = {
    619, 720, 127, 481, 931, 816, 813, 233, 566, 247, 985, 724, 205, 454, 863, 491, 741, 242, 949,
    214, 733, 859, 335, 708, 621, 574, 73, 654, 730, 472, 419, 436, 278, 496, 867, 210, 399, 680,
    480, 51, 878, 465, 811, 169, 869, 675, 611, 697, 867, 561, 862, 687, 507, 283, 482, 129, 807,
    591, 733, 623, 150, 238, 59, 379, 684, 877, 625, 169, 643, 105, 170, 607, 520, 932, 727, 476,
    693, 425, 174, 647, 73, 122, 335, 530, 442, 853, 695, 249, 445, 515, 909, 545, 703, 919, 874,
    474, 882, 500, 594, 612, 641, 801, 220, 162, 819, 984, 589, 513, 495, 799, 161, 604, 958, 533,
    221, 400, 386, 867, 600, 782, 382, 596, 414, 171, 516, 375, 682, 485, 911, 276, 98, 553, 163,
    354, 666, 933, 424, 341, 533, 870, 227, 730, 475, 186, 263, 647, 537, 686, 600, 224, 469, 68,
    770, 919, 190, 373, 294, 822, 808, 206, 184, 943, 795, 384, 383, 461, 404, 758, 839, 887, 715,
    67, 618, 276, 204, 918, 873, 777, 604, 560, 951, 160, 578, 722, 79, 804, 96, 409, 713, 940,
    652, 934, 970, 447, 318, 353, 859, 672, 112, 785, 645, 863, 803, 350, 139, 93, 354, 99, 820,
    908, 609, 772, 154, 274, 580, 184, 79, 626, 630, 742, 653, 282, 762, 623, 680, 81, 927, 626,
    789, 125, 411, 521, 938, 300, 821, 78, 343, 175, 128, 250, 170, 774, 972, 275, 999, 639, 495,
    78, 352, 126, 857, 956, 358, 619, 580, 124, 737, 594, 701, 612, 669, 112, 134, 694, 363, 992,
    809, 743, 168, 974, 944, 375, 748, 52, 600, 747, 642, 182, 862, 81, 344, 805, 988, 739, 511,
    655, 814, 334, 249, 515, 897, 955, 664, 981, 649, 113, 974, 459, 893, 228, 433, 837, 553, 268,
    926, 240, 102, 654, 459, 51, 686, 754, 806, 760, 493, 403, 415, 394, 687, 700, 946, 670, 656,
    610, 738, 392, 760, 799, 887, 653, 978, 321, 576, 617, 626, 502, 894, 679, 243, 440, 680, 879,
    194, 572, 640, 724, 926, 56, 204, 700, 707, 151, 457, 449, 797, 195, 791, 558, 945, 679, 297,
    59, 87, 824, 713, 663, 412, 693, 342, 606, 134, 108, 571, 364, 631, 212, 174, 643, 304, 329,
    343, 97, 430, 751, 497, 314, 983, 374, 822, 928, 140, 206, 73, 263, 980, 736, 876, 478, 430,
    305, 170, 514, 364, 692, 829, 82, 855, 953, 676, 246, 369, 970, 294, 750, 807, 827, 150, 790,
    288, 923, 804, 378, 215, 828, 592, 281, 565, 555, 710, 82, 896, 831, 547, 261, 524, 462, 293,
    465, 502, 56, 661, 821, 976, 991, 658, 869, 905, 758, 745, 193, 768, 550, 608, 933, 378, 286,
    215, 979, 792, 961, 61, 688, 793, 644, 986, 403, 106, 366, 905, 644, 372, 567, 466, 434, 645,
    210, 389, 550, 919, 135, 780, 773, 635, 389, 707, 100, 626, 958, 165, 504, 920, 176, 193, 713,
    857, 265, 203, 50, 668, 108, 645, 990, 626, 197, 510, 357, 358, 850, 858, 364, 936, 638,
};
