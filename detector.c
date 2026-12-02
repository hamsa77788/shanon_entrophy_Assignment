#define _POSIX_C_SOURCE 200809L

#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_READ_BYTES (1024u * 1024u) /* 1 MiB */

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0) {
        return 0.0;
    }

    size_t counts[256] = {0};
    for (size_t i = 0; i < len; i++) {
        counts[buf[i]]++;
    }

    double h = 0.0;
    double dlen = (double)len;
    for (size_t i = 0; i < 256; i++) {
        if (counts[i] > 0) {
            double p = (double)counts[i] / dlen;
            h -= p * log2(p);
        }
    }

    if (h == -0.0) {
        h = 0.0;
    }
    return h;
}

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL) {
        return -1;
    }

    struct stat st;
    if (lstat(path, &st) != 0) {
        return -1;
    }

    if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
        return -1;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        return -1;
    }

    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint8_t *buf = malloc(MAX_READ_BYTES);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t total_read = 0;
    while (total_read < MAX_READ_BYTES) {
        ssize_t n = read(fd, buf + total_read, MAX_READ_BYTES - total_read);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        total_read += (size_t)n;
    }

    close(fd);

    if (total_read == 0) {
        free(buf);
        return 0;
    }

    double entropy = shannon_entropy(buf, total_read);
    free(buf);

    return (entropy >= threshold) ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0) {
        return 0;
    }

    DIR *d = opendir(dir);
    if (d == NULL) {
        return 0;
    }

    size_t count = 0;
    size_t dir_len = strlen(dir);
    int has_trailing_slash = (dir_len > 0 && dir[dir_len - 1] == '/');

    struct dirent *ent;
    while (count < max && (ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }

        size_t name_len = strlen(ent->d_name);
        size_t path_len = dir_len + (has_trailing_slash ? 0 : 1) + name_len + 1;
        char *full_path = malloc(path_len);
        if (full_path == NULL) {
            break;
        }

        if (has_trailing_slash) {
            snprintf(full_path, path_len, "%s%s", dir, ent->d_name);
        } else {
            snprintf(full_path, path_len, "%s/%s", dir, ent->d_name);
        }

        struct stat st;
        if (lstat(full_path, &st) == 0 && !S_ISLNK(st.st_mode) && S_ISREG(st.st_mode)) {
            if (looks_encrypted(full_path, threshold) == 1) {
                flagged[count++] = full_path;
                continue;
            }
        }

        free(full_path);
    }

    closedir(d);
    return count;
}

/* =========================================================================
 * Bonus Task: Directory Entropy Surge Detector
 * Flags a directory when multiple regular files jump from low entropy
 * (< low_threshold) to high entropy (>= high_threshold) within window_sec.
 * ========================================================================= */

#include <time.h>

#define BONUS_READ_BYTES (1024u * 1024u)

typedef struct {
    char *path;
    double last_entropy;
    time_t last_jump;
    int has_jump;
    int initialized;
} bonus_file_entry_t;

typedef struct {
    char *dir;
    bonus_file_entry_t *entries;
    size_t count;
    size_t cap;
} bonus_dir_monitor_t;

static double bonus_file_entropy_now(const char *path)
{
    struct stat st;
    if (path == NULL || lstat(path, &st) != 0) {
        return -1.0;
    }
    if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
        return -1.0;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        return -1.0;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1.0;
    }

    uint8_t *buf = malloc(BONUS_READ_BYTES);
    if (buf == NULL) {
        close(fd);
        return -1.0;
    }

    size_t total = 0;
    while (total < BONUS_READ_BYTES) {
        ssize_t n = read(fd, buf + total, BONUS_READ_BYTES - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            close(fd);
            return -1.0;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);

    double ent = (total == 0) ? 0.0 : shannon_entropy(buf, total);
    free(buf);
    return ent;
}

int bonus_monitor_init(bonus_dir_monitor_t *mon, const char *dir)
{
    if (mon == NULL || dir == NULL) {
        return -1;
    }
    memset(mon, 0, sizeof *mon);

    size_t len = strlen(dir);
    mon->dir = malloc(len + 1);
    if (mon->dir == NULL) {
        return -1;
    }
    memcpy(mon->dir, dir, len + 1);
    return 0;
}

void bonus_monitor_free(bonus_dir_monitor_t *mon)
{
    if (mon == NULL) {
        return;
    }
    for (size_t i = 0; i < mon->count; i++) {
        free(mon->entries[i].path);
    }
    free(mon->entries);
    free(mon->dir);
    memset(mon, 0, sizeof *mon);
}

static bonus_file_entry_t *bonus_find_or_add(bonus_dir_monitor_t *mon, const char *full_path)
{
    for (size_t i = 0; i < mon->count; i++) {
        if (strcmp(mon->entries[i].path, full_path) == 0) {
            return &mon->entries[i];
        }
    }

    if (mon->count == mon->cap) {
        size_t new_cap = (mon->cap == 0) ? 16 : mon->cap * 2;
        bonus_file_entry_t *grown = realloc(mon->entries, new_cap * sizeof *grown);
        if (grown == NULL) {
            return NULL;
        }
        mon->entries = grown;
        mon->cap = new_cap;
    }

    size_t plen = strlen(full_path);
    char *copy = malloc(plen + 1);
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, full_path, plen + 1);

    bonus_file_entry_t *ent = &mon->entries[mon->count++];
    ent->path = copy;
    ent->last_entropy = 0.0;
    ent->last_jump = 0;
    ent->has_jump = 0;
    ent->initialized = 0;
    return ent;
}

int bonus_check_entropy_surge(bonus_dir_monitor_t *mon,
                              double low_threshold,
                              double high_threshold,
                              time_t window_sec,
                              size_t min_jumped_files,
                              size_t *out_jumped_count)
{
    if (out_jumped_count != NULL) {
        *out_jumped_count = 0;
    }
    if (mon == NULL || mon->dir == NULL || window_sec < 0 || min_jumped_files == 0) {
        return 0;
    }

    DIR *d = opendir(mon->dir);
    if (d == NULL) {
        return 0;
    }

    time_t now = time(NULL);
    size_t jumped = 0;
    size_t dir_len = strlen(mon->dir);
    int has_slash = (dir_len > 0 && mon->dir[dir_len - 1] == '/');

    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }

        size_t name_len = strlen(de->d_name);
        size_t path_len = dir_len + (has_slash ? 0 : 1) + name_len + 1;
        char *full_path = malloc(path_len);
        if (full_path == NULL) {
            break;
        }
        if (has_slash) {
            snprintf(full_path, path_len, "%s%s", mon->dir, de->d_name);
        } else {
            snprintf(full_path, path_len, "%s/%s", mon->dir, de->d_name);
        }

        double curr_ent = bonus_file_entropy_now(full_path);
        if (curr_ent >= 0.0) {
            bonus_file_entry_t *fe = bonus_find_or_add(mon, full_path);
            if (fe != NULL) {
                if (!fe->initialized) {
                    fe->last_entropy = curr_ent;
                    fe->initialized = 1;
                } else {
                    if (fe->last_entropy < low_threshold && curr_ent >= high_threshold) {
                        fe->last_jump = now;
                        fe->has_jump = 1;
                    }
                    fe->last_entropy = curr_ent;
                }

                if (fe->has_jump && (now - fe->last_jump) <= window_sec) {
                    jumped++;
                }
            }
        }

        free(full_path);
    }

    closedir(d);

    if (out_jumped_count != NULL) {
        *out_jumped_count = jumped;
    }
    return (jumped >= min_jumped_files) ? 1 : 0;
}
