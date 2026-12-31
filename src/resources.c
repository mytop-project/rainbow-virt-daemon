#define _GNU_SOURCE

#include "rvd_hostinfo.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#ifndef CGROUP2_SUPER_MAGIC
#define CGROUP2_SUPER_MAGIC 0x63677270
#endif

/* resource-observations: this daemon's own cgroup v2 aggregate, as the Kotlin ResourceObservation.kt read it. Only the
 * kernel's membership and mountinfo choose the directory; every counter is advisory and read only. */

#define MAX_COUNTER_BYTES (16 * 1024)
#define MAX_MOUNTINFO_BYTES (1024 * 1024)

typedef struct {
    char *buf;
    size_t capacity;
    int used;
} output;

static void put(output *out, const char *format, ...)
{
    if (out->used < 0) {
        return;
    }
    size_t left = out->capacity - (size_t)out->used;
    va_list args;
    va_start(args, format);
    int n = vsnprintf(out->buf + out->used, left, format, args);
    va_end(args);
    out->used = n < 0 || (size_t)n >= left ? -1 : out->used + n;
}

/* Reads at most `cap` bytes without following a final symlink. Returns 0, -ENOENT for a missing file, or -1. */
static int read_bounded(const char *path, size_t cap, char **text)
{
    *text = NULL;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return errno == ENOENT ? -ENOENT : -1;
    }
    char *buf = malloc(cap + 2);
    size_t used = 0;
    ssize_t n = 0;
    while (buf != NULL && used <= cap && (n = read(fd, buf + used, cap + 1 - used)) > 0) {
        used += (size_t)n;
    }
    close(fd);
    if (buf == NULL || n < 0 || used > cap) {
        free(buf);
        return -1;
    }
    buf[used] = '\0';
    *text = buf;
    return 0;
}

typedef struct {
    dev_t dev;
    ino_t ino;
} identity;

/* Kotlin cgroupIdentity: an exact cgroup v2 directory, never an alias out of the mount. */
static int cgroup_identity(const char *directory, identity *id)
{
    char real[PATH_MAX];
    struct statfs fs;
    struct stat st;
    if (directory[0] != '/' || realpath(directory, real) == NULL || strcmp(real, directory) != 0 ||
        statfs(directory, &fs) != 0 || fs.f_type != CGROUP2_SUPER_MAGIC || lstat(directory, &st) != 0 ||
        !S_ISDIR(st.st_mode)) {
        return 0;
    }
    id->dev = st.st_dev;
    id->ino = st.st_ino;
    return 1;
}

static int has_cgroup2_mount(const char *mounts)
{
    for (const char *line = mounts; *line;) {
        size_t length = strcspn(line, "\n");
        const char *separator = strstr(line, " - ");
        if (separator != NULL && separator < line + length && strncmp(separator + 3, "cgroup2", 7) == 0 &&
            (separator[10] == ' ' || separator[10] == '\n' || separator[10] == '\0')) {
            return 1;
        }
        line += length + (line[length] == '\n');
    }
    return 0;
}

typedef struct {
    char *membership;
    char *paths[64];
    size_t count;
    char directory[PATH_MAX];
    identity id;
} bound_cgroup;

static void free_paths(char **paths, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        free(paths[i]);
    }
}

static int still_current(const bound_cgroup *b)
{
    char *membership = NULL, *mounts = NULL;
    int same = read_bounded("/proc/self/cgroup", MAX_COUNTER_BYTES, &membership) == 0 &&
               strcmp(membership, b->membership) == 0 &&
               read_bounded("/proc/self/mountinfo", MAX_MOUNTINFO_BYTES, &mounts) == 0;
    if (same) {
        char *paths[64];
        size_t count = rvd_cgroup2_candidates(membership, mounts, paths, 64);
        same = count == b->count;
        for (size_t i = 0; same && i < count; i++) {
            same = strcmp(paths[i], b->paths[i]) == 0;
        }
        free_paths(paths, count);
        identity now;
        same = same && cgroup_identity(b->directory, &now) && now.dev == b->id.dev && now.ino == b->id.ino;
    }
    free(membership);
    free(mounts);
    return same;
}

/* ----- readings ----- */

typedef enum { OBSERVED, UNAVAILABLE, UNSUPPORTED } reading_state;

static void put_absent(output *out, reading_state state, const char *reason)
{
    put(out, "{\"state\":\"%s\",\"value\":null,\"reason\":\"%s\"}", state == UNSUPPORTED ? "UNSUPPORTED" : "UNAVAILABLE",
        reason);
}

static int nonnegative(const char *text, long long *value)
{
    if (text[0] == '\0' || strspn(text, "0123456789") != strlen(text) || strlen(text) > 19) {
        return 0;
    }
    errno = 0;
    *value = strtoll(text, NULL, 10);
    return errno == 0;
}

/* Splits a trimmed line on runs of whitespace. Returns the word count. */
static size_t words_of(char *line, char **words, size_t max)
{
    size_t n = 0;
    char *p = line;
    while (*p && n < max) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\f' || *p == '\v') {
            p++;
        }
        if (!*p) {
            break;
        }
        words[n++] = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\f' && *p != '\v') {
            p++;
        }
        if (*p) {
            *p++ = '\0';
        }
    }
    return n;
}

/* Kotlin parseCounters: unknown keys ignored; a duplicate or malformed known key refuses the reading. */
static int counters(const char *text, const char *const *keys, size_t key_count, long long *values, int *present)
{
    char *copy = strdup(text);
    int ok = copy != NULL, any = 0;
    for (size_t i = 0; i < key_count; i++) {
        present[i] = 0;
    }
    for (char *line = copy; ok && line && *line;) {
        size_t length = strcspn(line, "\n");
        char saved = line[length];
        line[length] = '\0';
        char *words[8];
        size_t n = words_of(line, words, 8);
        if (n > 0) {
            for (size_t k = 0; k < key_count; k++) {
                if (strcmp(words[0], keys[k]) != 0) {
                    continue;
                }
                if (n != 2 || present[k] || !nonnegative(words[1], &values[k])) {
                    ok = 0;
                }
                present[k] = 1;
                any = 1;
                break;
            }
        }
        line[length] = saved;
        line += length + (saved == '\n');
    }
    free(copy);
    return ok && any;
}

static void put_optional(output *out, const char *name, int present, long long value, int first)
{
    if (present) {
        put(out, "%s\"%s\":%lld", first ? "" : ",", name, value);
    } else {
        put(out, "%s\"%s\":null", first ? "" : ",", name);
    }
}

static int put_cpu(output *out, const char *text)
{
    static const char *const keys[] = {"usage_usec", "user_usec", "system_usec", "nr_periods", "nr_throttled",
                                       "throttled_usec"};
    static const char *const names[] = {"usageUsec", "userUsec", "systemUsec", "periods", "throttledPeriods",
                                        "throttledUsec"};
    long long values[6];
    int present[6];
    if (!counters(text, keys, 6, values, present) || !present[0]) {
        return 0;
    }
    put(out, "{\"state\":\"OBSERVED\",\"value\":{");
    for (size_t i = 0; i < 6; i++) {
        put_optional(out, names[i], present[i], values[i], i == 0);
    }
    put(out, "},\"reason\":null}");
    return 1;
}

static int put_memory_events(output *out, const char *text)
{
    static const char *const keys[] = {"low", "high", "max", "oom", "oom_kill", "oom_group_kill"};
    static const char *const names[] = {"low", "high", "max", "oom", "oomKill", "oomGroupKill"};
    long long values[6];
    int present[6];
    if (!counters(text, keys, 6, values, present)) {
        return 0;
    }
    put(out, "{\"state\":\"OBSERVED\",\"value\":{");
    for (size_t i = 0; i < 6; i++) {
        put_optional(out, names[i], present[i], values[i], i == 0);
    }
    put(out, "},\"reason\":null}");
    return 1;
}

static int put_memory_current(output *out, const char *text)
{
    char copy[64];
    size_t n = strlen(text);
    const char *start = text;
    while (*start && (unsigned char)*start <= ' ') {
        start++;
        n--;
    }
    while (n > 0 && (unsigned char)start[n - 1] <= ' ') {
        n--;
    }
    long long value;
    if (n >= sizeof copy) {
        return 0;
    }
    snprintf(copy, sizeof copy, "%.*s", (int)n, start);
    if (!nonnegative(copy, &value)) {
        return 0;
    }
    put(out, "{\"state\":\"OBSERVED\",\"value\":%lld,\"reason\":null}", value);
    return 1;
}

typedef struct {
    int present;
    char avg[3][32];
    long long total;
} pressure_sample;

/* A percentage as Kotlin printed the Double: "1.50" is 1.5, "0.00" is 0.0. */
static int percent(const char *text, char *out, size_t size)
{
    char *end;
    errno = 0;
    double value = strtod(text, &end);
    if (text[0] == '\0' || *end != '\0' || errno != 0 || !isfinite(value) || value < 0.0 || value > 100.0 ||
        strspn(text, "0123456789.") != strlen(text)) {
        return 0;
    }
    snprintf(out, size, "%s", text);
    char *dot = strchr(out, '.');
    if (dot == NULL) {
        snprintf(out + strlen(out), size - strlen(out), ".0");
        return 1;
    }
    size_t n = strlen(out);
    while (n > (size_t)(dot - out) + 2 && out[n - 1] == '0') {
        out[--n] = '\0';
    }
    return 1;
}

static int put_pressure(output *out, const char *text)
{
    pressure_sample samples[2] = {{0}, {0}};
    char *copy = strdup(text);
    int ok = copy != NULL;
    for (char *line = copy; ok && line && *line;) {
        size_t length = strcspn(line, "\n");
        char saved = line[length];
        line[length] = '\0';
        char *words[8];
        size_t n = words_of(line, words, 8);
        int kind = n == 0 ? -1 : strcmp(words[0], "some") == 0 ? 0 : strcmp(words[0], "full") == 0 ? 1 : -1;
        if (kind >= 0) {
            if (samples[kind].present) {
                ok = 0;
            }
            static const char *const keys[] = {"avg10", "avg60", "avg300", "total"};
            char *values[4] = {NULL, NULL, NULL, NULL};
            for (size_t w = 1; ok && w < n; w++) {
                char *equals = strchr(words[w], '=');
                size_t key_length = equals ? (size_t)(equals - words[w]) : strlen(words[w]);
                for (size_t k = 0; k < 4; k++) {
                    if (strlen(keys[k]) == key_length && strncmp(words[w], keys[k], key_length) == 0) {
                        if (equals == NULL || values[k] != NULL) {
                            ok = 0;
                        } else {
                            values[k] = equals + 1;
                        }
                    }
                }
            }
            for (size_t k = 0; ok && k < 3; k++) {
                ok = values[k] != NULL && percent(values[k], samples[kind].avg[k], sizeof samples[kind].avg[k]);
            }
            ok = ok && values[3] != NULL && nonnegative(values[3], &samples[kind].total);
            samples[kind].present = ok;
        }
        line[length] = saved;
        line += length + (saved == '\n');
    }
    free(copy);
    if (!ok || (!samples[0].present && !samples[1].present)) {
        return 0;
    }
    put(out, "{\"state\":\"OBSERVED\",\"value\":{");
    static const char *const kinds[] = {"some", "full"};
    for (int k = 0; k < 2; k++) {
        put(out, "%s\"%s\":", k ? "," : "", kinds[k]);
        if (samples[k].present) {
            put(out, "{\"avg10\":%s,\"avg60\":%s,\"avg300\":%s,\"totalUsec\":%lld}", samples[k].avg[0], samples[k].avg[1],
                samples[k].avg[2], samples[k].total);
        } else {
            put(out, "null");
        }
    }
    put(out, "},\"reason\":null}");
    return 1;
}

typedef int (*parser)(output *, const char *);

static void put_counter(output *out, const bound_cgroup *b, const char *file, parser parse)
{
    char path[PATH_MAX + 32];
    snprintf(path, sizeof path, "%s/%s", b->directory, file);
    char *text = NULL;
    int read = read_bounded(path, MAX_COUNTER_BYTES, &text);
    if (read == -ENOENT) {
        put_absent(out, UNSUPPORTED, "COUNTER_NOT_EXPOSED");
    } else if (read != 0) {
        put_absent(out, UNAVAILABLE, "COUNTER_UNREADABLE");
    } else {
        int mark = out->used;
        if (!parse(out, text)) {
            out->used = mark < 0 ? -1 : mark;
            put_absent(out, UNAVAILABLE, "MALFORMED_COUNTER");
        }
    }
    free(text);
}

static void put_scopes(output *out)
{
    put(out, ",\"workloadScopes\":[{\"kind\":\"NATIVE_PROCESS\",\"state\":\"UNAVAILABLE\","
             "\"reason\":\"EXECUTION_BINDING_UNVERIFIED\"},{\"kind\":\"CONTAINER\",\"state\":\"UNAVAILABLE\","
             "\"reason\":\"EXECUTION_BINDING_UNVERIFIED\"},{\"kind\":\"VIRTUAL_MACHINE\",\"state\":\"UNAVAILABLE\","
             "\"reason\":\"EXECUTION_BINDING_UNVERIFIED\"},{\"kind\":\"SYSTEM_SERVICE\",\"state\":\"UNAVAILABLE\","
             "\"reason\":\"SYSTEM_AUTHORITY_REQUIRED\"}]}");
}

static void put_empty(output *out, reading_state state, const char *reason)
{
    out->used = 0;
    put(out, "{\"scope\":\"CURRENT_DAEMON_CGROUP_AGGREGATE\",\"authority\":\"READ_ONLY\"");
    static const char *const fields[] = {"cpu", "memoryEvents", "memoryCurrentBytes", "cpuPressure", "memoryPressure",
                                         "ioPressure"};
    for (size_t i = 0; i < 6; i++) {
        put(out, ",\"%s\":", fields[i]);
        put_absent(out, state, reason);
    }
    put_scopes(out);
}

int rvd_resource_observations_reply(char *buf, size_t capacity)
{
    output out = {buf, capacity, 0};
    bound_cgroup b;
    memset(&b, 0, sizeof b);
    char *mounts = NULL;
    if (read_bounded("/proc/self/cgroup", MAX_COUNTER_BYTES, &b.membership) != 0 ||
        read_bounded("/proc/self/mountinfo", MAX_MOUNTINFO_BYTES, &mounts) != 0) {
        free(b.membership);
        free(mounts);
        put_empty(&out, UNAVAILABLE, "CURRENT_CGROUP_NOT_VISIBLE");
        return out.used;
    }
    if (!has_cgroup2_mount(mounts)) {
        free(b.membership);
        free(mounts);
        put_empty(&out, UNSUPPORTED, "CGROUP_V2_NOT_MOUNTED");
        return out.used;
    }
    b.count = rvd_cgroup2_candidates(b.membership, mounts, b.paths, 64);
    free(mounts);
    int found = 0;
    for (size_t i = 0; i < b.count && !found; i++) {
        char directory[PATH_MAX];
        snprintf(directory, sizeof directory, "%s", b.paths[i]);
        char *slash = strrchr(directory, '/');
        if (slash == NULL) {
            continue;
        }
        *slash = '\0';
        if (directory[0] == '\0') {
            snprintf(directory, sizeof directory, "/");
        }
        if (cgroup_identity(directory, &b.id)) {
            snprintf(b.directory, sizeof b.directory, "%s", directory);
            found = 1;
        }
    }
    if (!found) {
        put_empty(&out, UNAVAILABLE, "CURRENT_CGROUP_NOT_VISIBLE");
    } else if (!still_current(&b)) {
        put_empty(&out, UNAVAILABLE, "MEMBERSHIP_CHANGED");
    } else {
        put(&out, "{\"scope\":\"CURRENT_DAEMON_CGROUP_AGGREGATE\",\"authority\":\"READ_ONLY\",\"cpu\":");
        put_counter(&out, &b, "cpu.stat", put_cpu);
        put(&out, ",\"memoryEvents\":");
        put_counter(&out, &b, "memory.events", put_memory_events);
        put(&out, ",\"memoryCurrentBytes\":");
        put_counter(&out, &b, "memory.current", put_memory_current);
        put(&out, ",\"cpuPressure\":");
        put_counter(&out, &b, "cpu.pressure", put_pressure);
        put(&out, ",\"memoryPressure\":");
        put_counter(&out, &b, "memory.pressure", put_pressure);
        put(&out, ",\"ioPressure\":");
        put_counter(&out, &b, "io.pressure", put_pressure);
        put_scopes(&out);
        /* Membership and directory identity are checked before and after the batch. */
        if (out.used >= 0 && !still_current(&b)) {
            put_empty(&out, UNAVAILABLE, "MEMBERSHIP_CHANGED");
        }
    }
    free(b.membership);
    free_paths(b.paths, b.count);
    return out.used;
}
