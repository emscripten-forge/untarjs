#include <libgen.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>
#include <archive.h>
#include <archive_entry.h>
#include <emscripten.h>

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
    uint8_t* data;
    size_t data_size;
    uint32_t mode;      // permission bits (e.g. 0755)
    uint32_t file_type; // enum FileType
    char* linkname;     // symlink/hardlink target, NULL if none
    double mtime;       // modification time in seconds since epoch
    int32_t uid;
    int32_t gid;
} FileData;

_Static_assert(offsetof(FileData, filename) == 0, "FileData layout changed");
_Static_assert(offsetof(FileData, data) == 4, "FileData layout changed");
_Static_assert(offsetof(FileData, data_size) == 8, "FileData layout changed");
_Static_assert(offsetof(FileData, mode) == 12, "FileData layout changed");
_Static_assert(offsetof(FileData, file_type) == 16, "FileData layout changed");
_Static_assert(offsetof(FileData, linkname) == 20, "FileData layout changed");
_Static_assert(offsetof(FileData, mtime) == 24, "FileData layout changed");
_Static_assert(offsetof(FileData, uid) == 32, "FileData layout changed");
_Static_assert(offsetof(FileData, gid) == 36, "FileData layout changed");
_Static_assert(sizeof(FileData) == 40, "FileData layout changed");

typedef struct {
    FileData* files;
    size_t fileCount;
    int status;
    char error_message[256];
} ExtractedArchive;

typedef struct {
    char *linkname;
    char *target;     // target path resolved relatively to the archive root
    char *raw_target; // target as stored in the archive
    uint32_t mode;
    double mtime;
    int32_t uid;
    int32_t gid;
} SymlinkInfo;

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

static void set_file_metadata(FileData* file, struct archive_entry* entry) {
    file->mode = (uint32_t)archive_entry_perm(entry);
    file->file_type = get_file_type(entry);
    file->mtime = archive_entry_mtime_is_set(entry) ? (double)archive_entry_mtime(entry) : 0;
    file->uid = (int32_t)archive_entry_uid(entry);
    file->gid = (int32_t)archive_entry_gid(entry);

    const char* link = archive_entry_hardlink(entry);
    if (!link) {
        link = archive_entry_symlink(entry);
    }
    file->linkname = link ? strdup(link) : NULL;
}

static void free_files(FileData* files, size_t count) {
    for (size_t i = 0; i < count; i++) {
        free(files[i].filename);
        free(files[i].data);
        free(files[i].linkname);
    }
    free(files);
}

ExtractedArchive* error_handler(ExtractedArchive* result, const char *error_message, struct archive* archive) {

    if (!result || !archive) {
        fprintf(stderr, "Archive is null\n");
        return NULL;
    }

    result->status = 0;

    snprintf(result->error_message, sizeof(result->error_message), "%s", error_message);
    archive_read_free(archive);
    return result;
}

static char* join_paths(const char *dir, const char *relative) {
    if (!dir || !*dir) return strdup(relative);
    size_t len = strlen(dir) + 1 + strlen(relative) + 1;
    char *buf = malloc(len);
    snprintf(buf, len, "%s/%s", dir, relative);
    return buf;
}

static const FileData *resolve_symlink(
    const FileData *files, size_t file_count,
    const SymlinkInfo *symlinks, size_t symlink_count,
    const char *target, int depth
) {
    if (!target || depth > 32) // prevent infinite recursion
        return NULL;

    // First, check if target is a regular file
    for (size_t i = 0; i < file_count; i++) {
        if (strcmp(files[i].filename, target) == 0) {
            if (files[i].data && files[i].data_size > 0) {
                return &files[i]; // Found real file
            }
        }
    }

    // If not found among files, maybe it's another symlink
    for (size_t i = 0; i < symlink_count; i++) {
        if (strcmp(symlinks[i].linkname, target) == 0) {
            // Recurse into that symlink's target
            return resolve_symlink(files, file_count, symlinks, symlink_count,
                                            symlinks[i].target, depth + 1);
        }
    }

    return NULL; // Not found
}

EMSCRIPTEN_KEEPALIVE
ExtractedArchive* extract_archive(uint8_t* inputData, size_t inputSize ) {
    struct archive* archive;
    struct archive_entry* entry;
    size_t files_struct_length = 100;
    FileData* files = NULL;
    size_t files_count = 0;
    const char* error_message;
    bool hasSymLinks = false;

    ExtractedArchive* result = (ExtractedArchive*)malloc(sizeof(ExtractedArchive));
    if (!result) {
        return NULL;
    }

    result->files = NULL;
    result->fileCount = 0;
    result->status = 1;
    result->error_message[0] = '\0';

    archive = archive_read_new();
    archive_read_support_filter_all(archive);
    archive_read_support_format_all(archive);

    if (archive_read_open_memory(archive, inputData, inputSize) != ARCHIVE_OK) {
        return error_handler(result,archive_error_string(archive), archive);
    }
    files = malloc(sizeof(FileData) * files_struct_length);

    while (archive_read_next_header(archive, &entry) == ARCHIVE_OK) {
        const char* filename = archive_entry_pathname(entry);
        size_t entrySize = archive_entry_size(entry);

        // Ignore symbolic links for now
        if (archive_entry_filetype(entry) == AE_IFLNK) {
            hasSymLinks = true;
            continue;
        }

        if (files_count + 1 > files_struct_length) {
            files_struct_length *= 2; // double the length
            FileData* oldfiles = files;
            files = realloc(files, sizeof(FileData) * files_struct_length);
            if (!files) {
                result->fileCount = files_count;
                result->files = oldfiles; // otherwise memory is lost, alternatively also everything can be freed.
                error_message = "Memory allocation error for file data.";
                return error_handler(result, error_message, archive);
            }
        }

        files[files_count].filename = strdup(filename);
        files[files_count].data = malloc(entrySize);
        files[files_count].data_size = entrySize;
        set_file_metadata(&files[files_count], entry);

        if (!files[files_count].data) {
            free(files[files_count].filename);
            files[files_count].filename = NULL;
            free(files[files_count].linkname);
            files[files_count].linkname = NULL;
            result->fileCount = files_count;
            result->files = files; // otherwise memory is lost, alternatively also everything can be freed.
            error_message = "Memory allocation error for file contents.";
            return error_handler(result, error_message, archive);
        }

        size_t bytesRead = 0;
        while (bytesRead < entrySize) {
            ssize_t ret = archive_read_data(archive, files[files_count].data + bytesRead, entrySize - bytesRead);
            if (ret < 0) {
                free_files(files, files_count + 1);
                result->files = NULL;
                return error_handler(result, archive_error_string(archive), archive);
            }
            bytesRead += ret;
        }
        files_count++;
    }

    // Resolve symlinks
    if (hasSymLinks) {
        // Reopen the archive to iterate over symlinks
        archive_read_free(archive);
        archive = archive_read_new();
        archive_read_support_filter_all(archive);
        archive_read_support_format_all(archive);

        if (archive_read_open_memory(archive, inputData, inputSize) != ARCHIVE_OK) {
            return error_handler(result, archive_error_string(archive), archive);
        }

        struct archive_entry *symlink_entry;

        size_t symlink_count = 0;
        size_t symlink_alloc = 16;
        SymlinkInfo *symlinks = malloc(sizeof(SymlinkInfo) * symlink_alloc);

        // Collect all symlink entries
        while (archive_read_next_header(archive, &symlink_entry) == ARCHIVE_OK) {
            if (archive_entry_filetype(symlink_entry) != AE_IFLNK)
                continue;

            const char *tgt = archive_entry_symlink(symlink_entry);

            if (!tgt) {
                continue;
            }

            if (symlink_count + 1 > symlink_alloc) {
                symlink_alloc *= 2;
                symlinks = realloc(symlinks, sizeof(SymlinkInfo) * symlink_alloc);
            }

            // Compute directory of the symlink
            char *link_dir = strdup(archive_entry_pathname(symlink_entry));
            char *dir = dirname(link_dir);
            char *resolved_target_path = join_paths(dir, tgt);
            // `dir` points into `link_dir` (or static storage), it must not be freed
            free(link_dir);

            symlinks[symlink_count].linkname = strdup(archive_entry_pathname(symlink_entry));
            symlinks[symlink_count].target = resolved_target_path;
            symlinks[symlink_count].raw_target = strdup(tgt);
            symlinks[symlink_count].mode = (uint32_t)archive_entry_perm(symlink_entry);
            symlinks[symlink_count].mtime = archive_entry_mtime_is_set(symlink_entry)
                ? (double)archive_entry_mtime(symlink_entry) : 0;
            symlinks[symlink_count].uid = (int32_t)archive_entry_uid(symlink_entry);
            symlinks[symlink_count].gid = (int32_t)archive_entry_gid(symlink_entry);
            symlink_count++;
        }

        // Resolve and populate symlinks
        for (size_t i = 0; i < symlink_count; i++) {
            const char *linkname = symlinks[i].linkname;
            const char *target = symlinks[i].target;

            const FileData *resolved = resolve_symlink(files, files_count,
                                                                symlinks, symlink_count,
                                                                target, 0);

            // Ignoring unresolved symlinks, there isn't so much we can do here
            if (!resolved) {
                continue;
            }

            if (files_count + 1 > files_struct_length) {
                files_struct_length *= 2;
                FileData *oldfiles = files;
                files = realloc(files, sizeof(FileData) * files_struct_length);
                if (!files) {
                    result->fileCount = files_count;
                    result->files = oldfiles;
                    error_message = "Memory allocation error for symlink data.";
                    return error_handler(result, error_message, archive);
                }
            }

            files[files_count].filename = strdup(linkname);

            files[files_count].data_size = resolved->data_size;
            files[files_count].data = malloc(resolved->data_size);
            memcpy(files[files_count].data, resolved->data, resolved->data_size);
            files[files_count].mode = symlinks[i].mode;
            files[files_count].file_type = FILE_TYPE_SYMLINK;
            files[files_count].linkname = strdup(symlinks[i].raw_target);
            files[files_count].mtime = symlinks[i].mtime;
            files[files_count].uid = symlinks[i].uid;
            files[files_count].gid = symlinks[i].gid;

            files_count++;
        }

        for (size_t i = 0; i < symlink_count; i++) {
            free(symlinks[i].linkname);
            free(symlinks[i].target);
            free(symlinks[i].raw_target);
        }
        free(symlinks);
    }

    archive_read_free(archive);
    result->files = files;
    result->fileCount = files_count;
    result->status = 1;
    return result;
}

char* write_to_temp_file(uint8_t* data, size_t size) {
    char* temp_file_name = strdup("/tmp/decompressionXXXXXX");
    int fd = mkstemp(temp_file_name);
    if (fd == -1) {
        perror("Failed to create temporary file for decompression file");
        free(temp_file_name);
        return NULL;
    }

    FILE* temp_file = fdopen(fd, "wb");
    if (!temp_file) {
        perror("Failed to open temporary file");
        close(fd);
        unlink(temp_file_name);
        free(temp_file_name);
        return NULL;
    }

    if (fwrite(data, 1, size, temp_file) != size) {
        perror("Failed to write to temporary file");
        fclose(temp_file);
        unlink(temp_file_name);
        free(temp_file_name);
        return NULL;
    }

    fclose(temp_file);
    return temp_file_name;
}

EMSCRIPTEN_KEEPALIVE
ExtractedArchive* decompression(uint8_t* inputData, size_t inputSize) {
    struct archive* archive;
    struct archive_entry* entry;
    size_t files_count = 0;

    const size_t buffsize = 64 * 1024;
    char buff[buffsize];
    size_t total_size = 0;
    const char *error_message;

    FileData* files = malloc(sizeof(FileData) * (files_count + 1));

    if (!files) {
        printf("Failed to allocate memory for files array\n");
        return NULL;
    }

    ExtractedArchive* result = (ExtractedArchive*)malloc(sizeof(ExtractedArchive));
    if (!result) {
        free(files);
        return NULL;
    }

    result->files = NULL;
    result->fileCount = 0;
    result->status = 1;
    result->error_message[0] = '\0';

    char* temp_file_name = write_to_temp_file(inputData, inputSize);
    if (!temp_file_name) {
        free(files);
        error_message = "Failed to create temporary file";
        return error_handler(result, error_message, archive);
    }

    archive = archive_read_new();
    archive_read_support_filter_all(archive);
    archive_read_support_format_raw(archive);

    if (archive_read_open_filename(archive, temp_file_name, inputSize) != ARCHIVE_OK) {
        unlink(temp_file_name);
        free(temp_file_name);
        free(files);
        return error_handler(result, archive_error_string(archive), archive);
    }

    while (archive_read_next_header(archive, &entry) == ARCHIVE_OK) {
        const char* filename = archive_entry_pathname(entry);
        if (!filename) filename = "decompression";

        files[files_count].filename = strdup(filename);
        files[files_count].data = NULL;
        files[files_count].data_size = 0;
        set_file_metadata(&files[files_count], entry);
        // The raw format reports no file type, the decompressed output is a regular file
        files[files_count].file_type = FILE_TYPE_FILE;

        ssize_t ret;

        for (;;) {
            ret = archive_read_data(archive, buff, buffsize);
            if (ret < 0) {
                    free_files(files, files_count + 1);
                    result->files = NULL;
                    return error_handler(result, archive_error_string(archive), archive);
            }
            if (ret == 0) {
                break;
            }

            void* new_data = realloc(files[files_count].data, total_size + ret);
            if (!new_data) {
                free(files[files_count].data);
                error_message = "Memory allocation error";
                return error_handler(result, error_message, archive);
            }

            files[files_count].data = new_data;
            memcpy(files[files_count].data + total_size, buff, ret);
            total_size += ret;
        }
        files[files_count].data_size = total_size;
        files_count++;
    }

    archive_read_free(archive);
    unlink(temp_file_name);
    free(temp_file_name);

    result->files = files;
    result->fileCount = files_count;
    result->status =  1;
    return result;
}

EMSCRIPTEN_KEEPALIVE
ExtractedArchive* extract(uint8_t* inputData, size_t inputSize, bool decompressionOnly ) {
    if (!decompressionOnly) {
        return extract_archive(inputData, inputSize);
    } else {
        return decompression(inputData, inputSize);
    }
}

EMSCRIPTEN_KEEPALIVE
void free_extracted_archive(ExtractedArchive* archive) {
    if (!archive) {
        fprintf(stderr, "No archive\n");
        return;
    }
    free_files(archive->files, archive->fileCount);
    free(archive);
}
