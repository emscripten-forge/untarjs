#include <libgen.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <archive.h>
#include <archive_entry.h>
#include <emscripten.h>

#include "fastbz2.h"

/*
 * Streaming archive reader.
 *
 * Usage from JavaScript (see src/index.ts):
 *
 *   Module.untarjsInput = data
 *   reader = reader_open(data.length, decompression_only)
 *   while ((entry = reader_next(reader))) {
 *     while ((n = reader_read(reader)) > 0) {
 *       copy n bytes from reader_chunk(reader), to offset reader_chunk_offset(reader) of the entry
 *     }
 *     if (n < 0) { error }
 *   }
 *   if (reader_status(reader) != 1) { error = reader_error(reader) }
 *   reader_close(reader)
 *
 * The archive stays in JavaScript memory: it is pulled into the WebAssembly memory piece by piece, as
 * libarchive needs it (see js_read_input). The data of the entries is never fully held in the WebAssembly
 * memory either: JavaScript copies it out block by block, straight from the buffers of libarchive.
 * So the WebAssembly memory (which never shrinks) only holds fixed size buffers and the decompressor state.
 *
 * bzip2 is decompressed by fastbz2 (much faster than libbzip2), before libarchive sees the data.
 * The entry returned by reader_next is valid until the next call to reader_next (or reader_close).
 *
 * Symlinks are not returned when they are met in the archive (their target may come later in the archive),
 * they are resolved once all the other entries have been returned. A resolved symlink does not carry any data,
 * instead its `data_source` field is the index (in the order entries were returned) of the entry it shares its data with.
 * Unresolvable symlinks are skipped.
 */

/* Size of the pieces of the archive (or of the bzip2 decompressed data) passed to libarchive */
#define READ_SIZE (256 * 1024)

/* Copies up to `len` bytes of the archive, from `offset`, to `ptr`. Returns the number of bytes copied. */
EM_JS(int32_t, js_read_input, (double offset, uint8_t* ptr, int32_t len), {
    var input = Module["untarjsInput"];
    var n = Math.max(0, Math.min(len, input.length - offset));
    HEAPU8.set(input.subarray(offset, offset + n), ptr);
    return n;
});

enum FileType {
    FILE_TYPE_FILE = 0,
    FILE_TYPE_DIRECTORY = 1,
    FILE_TYPE_SYMLINK = 2,
    FILE_TYPE_HARDLINK = 3,
    FILE_TYPE_OTHER = 4
};

/*
 * The memory layout of this struct is read directly from JavaScript (see src/index.ts),
 * the static asserts below guard it against accidental changes.
 */
typedef struct {
    char* filename;
    char* linkname;      // symlink/hardlink target, NULL if none
    uint32_t mode;       // permission bits (e.g. 0755)
    uint32_t file_type;  // enum FileType
    double mtime;        // modification time in seconds since epoch
    double size;         // announced size of the data in bytes, -1 if unknown
    int32_t uid;
    int32_t gid;
    int32_t data_source; // -1, or index of a previously returned entry whose data this entry shares
} FileData;

_Static_assert(offsetof(FileData, filename) == 0, "FileData layout changed");
_Static_assert(offsetof(FileData, linkname) == 4, "FileData layout changed");
_Static_assert(offsetof(FileData, mode) == 8, "FileData layout changed");
_Static_assert(offsetof(FileData, file_type) == 12, "FileData layout changed");
_Static_assert(offsetof(FileData, mtime) == 16, "FileData layout changed");
_Static_assert(offsetof(FileData, size) == 24, "FileData layout changed");
_Static_assert(offsetof(FileData, uid) == 32, "FileData layout changed");
_Static_assert(offsetof(FileData, gid) == 36, "FileData layout changed");
_Static_assert(offsetof(FileData, data_source) == 40, "FileData layout changed");

typedef struct {
    char *linkname;   // path of the symlink
    char *target;     // target path joined to the symlink directory
    char *raw_target; // target as stored in the archive
    uint32_t mode;
    double mtime;
    int32_t uid;
    int32_t gid;
} SymlinkInfo;

/* Hash map from a path to an index (open addressing, linear probing, keys are owned) */
typedef struct {
    char* key;
    int32_t index;
    size_t size;
} MapSlot;

typedef struct {
    MapSlot* slots;
    size_t capacity; // 0 or a power of two
    size_t count;
} StringMap;

typedef struct {
    struct archive* archive;
    bool decompression_only;
    bool archive_done;
    int status; // 1: ok, 0: error
    char error_message[256];

    FileData current;        // last returned entry
    int32_t returned_count;  // number of entries returned so far
    bool reading_data;       // whether the data of the current entry is being read
    size_t current_size;     // number of bytes of the current entry read so far
    const void* chunk;       // last block of data of the current entry (owned by libarchive)
    double chunk_offset;     // offset of that block in the entry

    double input_size;       // size of the archive
    double input_offset;     // position of the next byte of the archive to read
    uint8_t* read_buffer;    // buffer of READ_SIZE bytes the archive (or bzip2 output) is read into
    fastbz2* bz;             // bzip2 decoder, if the archive is compressed with bzip2

    // Path -> (index, size) of the first returned entry with that path and some data: symlink targets
    StringMap files;
    // Path -> index in `symlinks` of the first symlink with that path
    StringMap symlinks_by_name;
    SymlinkInfo* symlinks;
    size_t symlink_count;
    size_t symlink_capacity;
    size_t symlink_cursor;
} ArchiveReader;

static uint32_t hash_string(const char* str) {
    // FNV-1a
    uint32_t hash = 2166136261u;
    for (const unsigned char* c = (const unsigned char*)str; *c; c++) {
        hash ^= *c;
        hash *= 16777619u;
    }
    return hash;
}

static const MapSlot* map_find(const StringMap* map, const char* key) {
    if (map->capacity == 0) {
        return NULL;
    }
    size_t mask = map->capacity - 1;
    for (size_t i = hash_string(key) & mask; map->slots[i].key; i = (i + 1) & mask) {
        if (strcmp(map->slots[i].key, key) == 0) {
            return &map->slots[i];
        }
    }
    return NULL;
}

static bool map_grow(StringMap* map) {
    size_t new_capacity = map->capacity ? map->capacity * 2 : 64;
    MapSlot* new_slots = calloc(new_capacity, sizeof(MapSlot));
    if (!new_slots) {
        return false;
    }
    size_t mask = new_capacity - 1;
    for (size_t i = 0; i < map->capacity; i++) {
        if (!map->slots[i].key) {
            continue;
        }
        size_t j = hash_string(map->slots[i].key) & mask;
        while (new_slots[j].key) {
            j = (j + 1) & mask;
        }
        new_slots[j] = map->slots[i];
    }
    free(map->slots);
    map->slots = new_slots;
    map->capacity = new_capacity;
    return true;
}

/* Inserts the key if it is not in the map yet (the first inserted value wins). Returns false on allocation failure. */
static bool map_insert_if_absent(StringMap* map, const char* key, int32_t index, size_t size) {
    if ((map->count + 1) * 2 > map->capacity && !map_grow(map)) {
        return false;
    }
    size_t mask = map->capacity - 1;
    size_t i = hash_string(key) & mask;
    for (; map->slots[i].key; i = (i + 1) & mask) {
        if (strcmp(map->slots[i].key, key) == 0) {
            return true;
        }
    }
    char* key_copy = strdup(key);
    if (!key_copy) {
        return false;
    }
    map->slots[i].key = key_copy;
    map->slots[i].index = index;
    map->slots[i].size = size;
    map->count++;
    return true;
}

static void map_free(StringMap* map) {
    for (size_t i = 0; i < map->capacity; i++) {
        free(map->slots[i].key);
    }
    free(map->slots);
    map->slots = NULL;
    map->capacity = 0;
    map->count = 0;
}

static void set_error(ArchiveReader* reader, const char* error_message) {
    reader->status = 0;
    snprintf(reader->error_message, sizeof(reader->error_message), "%s",
             error_message ? error_message : "Unknown error");
}

static char* join_paths(const char *dir, const char *relative) {
    if (!dir || !*dir) return strdup(relative);
    size_t len = strlen(dir) + 1 + strlen(relative) + 1;
    char *buf = malloc(len);
    if (!buf) return NULL;
    snprintf(buf, len, "%s/%s", dir, relative);
    return buf;
}

static uint32_t get_file_type(struct archive_entry* entry) {
    if (archive_entry_hardlink(entry)) {
        return FILE_TYPE_HARDLINK;
    }
    switch (archive_entry_filetype(entry)) {
        case AE_IFREG: return FILE_TYPE_FILE;
        case AE_IFDIR: return FILE_TYPE_DIRECTORY;
        case AE_IFLNK: return FILE_TYPE_SYMLINK;
        default: return FILE_TYPE_OTHER;
    }
}

static double get_mtime(struct archive_entry* entry) {
    return archive_entry_mtime_is_set(entry) ? (double)archive_entry_mtime(entry) : 0;
}

static void clear_current(ArchiveReader* reader) {
    FileData* file = &reader->current;
    free(file->filename);
    free(file->linkname);
    memset(file, 0, sizeof(FileData));
    file->data_source = -1;
    reader->reading_data = false;
    reader->current_size = 0;
}

/*
 * Returns the (index, size) slot of the entry a symlink target resolves to, NULL if it does not resolve.
 * The resolution rules are: a returned entry with this path and some data, otherwise the first symlink
 * with this path is followed (up to 32 levels).
 */
static const MapSlot* resolve_symlink(const ArchiveReader* reader, const char* target, int depth) {
    if (!target || depth > 32) // prevent infinite recursion
        return NULL;

    const MapSlot* file = map_find(&reader->files, target);
    if (file) {
        return file;
    }

    const MapSlot* symlink = map_find(&reader->symlinks_by_name, target);
    if (symlink) {
        return resolve_symlink(reader, reader->symlinks[symlink->index].target, depth + 1);
    }

    return NULL;
}

static bool collect_symlink(ArchiveReader* reader, struct archive_entry* entry) {
    const char* tgt = archive_entry_symlink(entry);
    if (!tgt) {
        return true; // ignored
    }

    if (reader->symlink_count + 1 > reader->symlink_capacity) {
        size_t new_capacity = reader->symlink_capacity ? reader->symlink_capacity * 2 : 16;
        SymlinkInfo* symlinks = realloc(reader->symlinks, sizeof(SymlinkInfo) * new_capacity);
        if (!symlinks) {
            return false;
        }
        reader->symlinks = symlinks;
        reader->symlink_capacity = new_capacity;
    }

    const char* pathname = archive_entry_pathname(entry);
    if (!pathname) {
        return true; // ignored, there is nothing to name it
    }

    // Compute directory of the symlink, `dir` points into `link_dir` (or static storage)
    char* link_dir = strdup(pathname);
    if (!link_dir) {
        return false;
    }
    char* target = join_paths(dirname(link_dir), tgt);
    free(link_dir);

    SymlinkInfo* symlink = &reader->symlinks[reader->symlink_count];
    symlink->linkname = strdup(pathname);
    symlink->target = target;
    symlink->raw_target = strdup(tgt);
    symlink->mode = (uint32_t)archive_entry_perm(entry);
    symlink->mtime = get_mtime(entry);
    symlink->uid = (int32_t)archive_entry_uid(entry);
    symlink->gid = (int32_t)archive_entry_gid(entry);

    if (!symlink->linkname || !symlink->target || !symlink->raw_target ||
        !map_insert_if_absent(&reader->symlinks_by_name, symlink->linkname, (int32_t)reader->symlink_count, 0)) {
        free(symlink->linkname);
        free(symlink->target);
        free(symlink->raw_target);
        return false;
    }
    reader->symlink_count++;
    return true;
}

/* Called once all the data of the current entry has been read */
static bool finish_entry_data(ArchiveReader* reader) {
    reader->reading_data = false;
    // Entries with some data are possible symlink targets
    if (!reader->decompression_only && reader->current_size > 0 &&
        !map_insert_if_absent(&reader->files, reader->current.filename,
                              reader->returned_count - 1, reader->current_size)) {
        set_error(reader, "Memory allocation error for file data.");
        return false;
    }
    return true;
}

/*
 * Reads the next block of data of the current entry, see reader_chunk and reader_chunk_offset.
 * Returns the size of the block, 0 once all the data of the entry was read, -1 on error.
 */
EMSCRIPTEN_KEEPALIVE
int32_t reader_read(ArchiveReader* reader) {
    if (!reader || reader->status != 1) {
        return -1;
    }
    while (reader->reading_data) {
        const void* block;
        size_t size;
        la_int64_t offset;
        int ret = archive_read_data_block(reader->archive, &block, &size, &offset);
        if (ret == ARCHIVE_EOF) {
            return finish_entry_data(reader) ? 0 : -1;
        }
        if (ret != ARCHIVE_OK) {
            reader->reading_data = false;
            set_error(reader, archive_error_string(reader->archive));
            return -1;
        }
        if (size == 0) {
            continue;
        }
        reader->chunk = block;
        reader->chunk_offset = (double)offset;
        if ((size_t)offset + size > reader->current_size) {
            reader->current_size = (size_t)offset + size;
        }
        return (int32_t)size;
    }
    return 0;
}

/* The last block of data returned by reader_read (owned by libarchive, valid until the next call) */
EMSCRIPTEN_KEEPALIVE
const void* reader_chunk(ArchiveReader* reader) {
    return reader ? reader->chunk : NULL;
}

/* Offset of the last block of data in its entry (blocks are contiguous, except in sparse files) */
EMSCRIPTEN_KEEPALIVE
double reader_chunk_offset(ArchiveReader* reader) {
    return reader ? reader->chunk_offset : 0;
}

/* libarchive callbacks pulling the archive from JavaScript */

static la_ssize_t input_read(struct archive* archive, void* data, const void** buffer) {
    (void)archive;
    ArchiveReader* reader = data;
    int32_t n = js_read_input(reader->input_offset, reader->read_buffer, READ_SIZE);
    reader->input_offset += n;
    *buffer = reader->read_buffer;
    return n;
}

static la_int64_t input_skip(struct archive* archive, void* data, la_int64_t request) {
    (void)archive;
    ArchiveReader* reader = data;
    double remaining = reader->input_size - reader->input_offset;
    double skipped = request < remaining ? (double)request : remaining;
    reader->input_offset += skipped;
    return (la_int64_t)skipped;
}

static la_int64_t input_seek(struct archive* archive, void* data, la_int64_t offset, int whence) {
    (void)archive;
    ArchiveReader* reader = data;
    double position = (double)offset;
    if (whence == SEEK_CUR) {
        position += reader->input_offset;
    } else if (whence == SEEK_END) {
        position += reader->input_size;
    }
    if (position < 0 || position > reader->input_size) {
        return ARCHIVE_FATAL;
    }
    reader->input_offset = position;
    return (la_int64_t)position;
}

static int32_t bzip2_source(void* data, uint8_t* buffer, int32_t len) {
    ArchiveReader* reader = data;
    int32_t n = js_read_input(reader->input_offset, buffer, len);
    reader->input_offset += n;
    return n;
}

static la_ssize_t bzip2_read(struct archive* archive, void* data, const void** buffer) {
    ArchiveReader* reader = data;
    int32_t n = fastbz2_read(reader->bz, reader->read_buffer, READ_SIZE);
    if (n < 0) {
        archive_set_error(archive, -1, "%s", fastbz2_error(reader->bz));
        return ARCHIVE_FATAL;
    }
    *buffer = reader->read_buffer;
    return n;
}

/* Whether the archive is a bzip2 stream (same test as libarchive: header, then a block or end marker) */
static bool is_bzip2(void) {
    uint8_t head[10];
    if (js_read_input(0, head, sizeof(head)) != sizeof(head)) {
        return false;
    }
    static const uint8_t block[6] = {0x31, 0x41, 0x59, 0x26, 0x53, 0x59};
    static const uint8_t end[6] = {0x17, 0x72, 0x45, 0x38, 0x50, 0x90};
    return head[0] == 'B' && head[1] == 'Z' && head[2] == 'h' && head[3] >= '1' && head[3] <= '9' &&
           (memcmp(head + 4, block, 6) == 0 || memcmp(head + 4, end, 6) == 0);
}

/* Opens the archive of `inputSize` bytes held by JavaScript in Module.untarjsInput */
EMSCRIPTEN_KEEPALIVE
ArchiveReader* reader_open(double inputSize, bool decompressionOnly) {
    ArchiveReader* reader = calloc(1, sizeof(ArchiveReader));
    if (!reader) {
        return NULL;
    }
    reader->status = 1;
    reader->decompression_only = decompressionOnly;
    reader->current.data_source = -1;
    reader->input_size = inputSize;

    reader->read_buffer = malloc(READ_SIZE);
    if (!reader->read_buffer) {
        set_error(reader, "Memory allocation error for the data buffer.");
        return reader;
    }
    if (is_bzip2()) {
        reader->bz = fastbz2_new(bzip2_source, reader);
        if (!reader->bz) {
            set_error(reader, "Memory allocation error for the bzip2 decoder.");
            return reader;
        }
    }

    reader->archive = archive_read_new();
    if (!reader->archive) {
        set_error(reader, "Failed to allocate the archive reader.");
        return reader;
    }
    archive_read_support_filter_all(reader->archive);
    if (decompressionOnly) {
        archive_read_support_format_raw(reader->archive);
    } else {
        archive_read_support_format_all(reader->archive);
    }

    archive_read_set_callback_data(reader->archive, reader);
    if (reader->bz) {
        archive_read_set_read_callback(reader->archive, bzip2_read);
    } else {
        archive_read_set_read_callback(reader->archive, input_read);
        archive_read_set_skip_callback(reader->archive, input_skip);
        archive_read_set_seek_callback(reader->archive, input_seek);
    }
    if (archive_read_open1(reader->archive) != ARCHIVE_OK) {
        set_error(reader, archive_error_string(reader->archive));
        archive_read_free(reader->archive);
        reader->archive = NULL;
    }
    return reader;
}

EMSCRIPTEN_KEEPALIVE
FileData* reader_next(ArchiveReader* reader) {
    if (!reader) {
        return NULL;
    }
    // Make sure all the data of the previous entry was read, so that its size is known
    while (reader->reading_data) {
        if (reader_read(reader) < 0) {
            break;
        }
    }
    clear_current(reader);
    if (reader->status != 1 || !reader->archive) {
        return NULL;
    }
    FileData* file = &reader->current;

    // Entries of the archive
    while (!reader->archive_done) {
        struct archive_entry* entry;
        if (archive_read_next_header(reader->archive, &entry) != ARCHIVE_OK) {
            reader->archive_done = true;
            break;
        }

        if (!reader->decompression_only && archive_entry_filetype(entry) == AE_IFLNK) {
            if (!collect_symlink(reader, entry)) {
                set_error(reader, "Memory allocation error for symlink data.");
                return NULL;
            }
            continue;
        }

        const char* filename = archive_entry_pathname(entry);
        if (!filename) {
            filename = "decompression";
        }

        file->filename = strdup(filename);
        file->mode = (uint32_t)archive_entry_perm(entry);
        file->file_type = reader->decompression_only
            ? FILE_TYPE_FILE // The raw format reports no file type, the decompressed output is a regular file
            : get_file_type(entry);
        file->mtime = get_mtime(entry);
        file->uid = (int32_t)archive_entry_uid(entry);
        file->gid = (int32_t)archive_entry_gid(entry);
        const char* link = archive_entry_hardlink(entry);
        if (!link) {
            link = archive_entry_symlink(entry);
        }
        file->linkname = link ? strdup(link) : NULL;
        if (!file->filename || (link && !file->linkname)) {
            set_error(reader, "Memory allocation error for file data.");
            return NULL;
        }

        file->size = archive_entry_size_is_set(entry) && archive_entry_size(entry) >= 0
            ? (double)archive_entry_size(entry)
            : -1;
        reader->reading_data = true;
        reader->current_size = 0;
        reader->returned_count++;
        return file;
    }

    // Symlinks, once all the other entries are known
    while (reader->symlink_cursor < reader->symlink_count) {
        const SymlinkInfo* symlink = &reader->symlinks[reader->symlink_cursor++];
        const MapSlot* resolved = resolve_symlink(reader, symlink->target, 0);

        // Ignoring unresolved symlinks, there isn't so much we can do here
        if (!resolved) {
            continue;
        }

        file->filename = strdup(symlink->linkname);
        file->linkname = strdup(symlink->raw_target);
        if (!file->filename || !file->linkname) {
            set_error(reader, "Memory allocation error for symlink data.");
            return NULL;
        }
        file->size = (double)resolved->size;
        file->data_source = resolved->index;
        file->mode = symlink->mode;
        file->file_type = FILE_TYPE_SYMLINK;
        file->mtime = symlink->mtime;
        file->uid = symlink->uid;
        file->gid = symlink->gid;

        // A resolved symlink can be the target of another symlink
        if (!map_insert_if_absent(&reader->files, file->filename, reader->returned_count, resolved->size)) {
            set_error(reader, "Memory allocation error for symlink data.");
            return NULL;
        }
        reader->returned_count++;
        return file;
    }

    return NULL;
}

EMSCRIPTEN_KEEPALIVE
int reader_status(ArchiveReader* reader) {
    return reader ? reader->status : 0;
}

EMSCRIPTEN_KEEPALIVE
const char* reader_error(ArchiveReader* reader) {
    return reader ? reader->error_message : "No reader";
}

EMSCRIPTEN_KEEPALIVE
void reader_close(ArchiveReader* reader) {
    if (!reader) {
        return;
    }
    clear_current(reader);
    if (reader->archive) {
        archive_read_free(reader->archive);
    }
    map_free(&reader->files);
    map_free(&reader->symlinks_by_name);
    free(reader->read_buffer);
    fastbz2_free(reader->bz);
    for (size_t i = 0; i < reader->symlink_count; i++) {
        free(reader->symlinks[i].linkname);
        free(reader->symlinks[i].target);
        free(reader->symlinks[i].raw_target);
    }
    free(reader->symlinks);
    free(reader);
}
