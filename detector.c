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
