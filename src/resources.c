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
    int start;  /* where this report began in buf */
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

struct rvd_cgroup {
    /* the process whose membership chose the scope ("self" for the daemon) and what it was */
    char proc[32];
    char *membership;
    char *daemon_membership;  /* for a workload scope: the daemon's own, which must stay outside it */
    char scope[4096];         /* the membership the candidates were computed from */
    char *paths[64];
    size_t count;
    char directory[PATH_MAX];
    identity id;
    char init_directory[PATH_MAX];
    int has_init;
    identity init_id;
};

static void free_paths(char **paths, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        free(paths[i]);
    }
}

void rvd_cgroup_free(rvd_cgroup *b)
{
    if (b != NULL) {
        free(b->membership);
        free(b->daemon_membership);
        free_paths(b->paths, b->count);
        free(b);
    }
}

int rvd_cgroup_still_current(const rvd_cgroup *b)
{
    char path[64], *membership = NULL, *daemon = NULL, *mounts = NULL;
    snprintf(path, sizeof path, "/proc/%s/cgroup", b->proc);
    int same = read_bounded(path, MAX_COUNTER_BYTES, &membership) == 0 && strcmp(membership, b->membership) == 0;
    if (same && b->daemon_membership != NULL) {
        same = read_bounded("/proc/self/cgroup", MAX_COUNTER_BYTES, &daemon) == 0 && strcmp(daemon, b->daemon_membership) == 0;
    }
    same = same && read_bounded("/proc/self/mountinfo", MAX_MOUNTINFO_BYTES, &mounts) == 0;
    if (same) {
        char *paths[64];
        char scope[4200];
        snprintf(scope, sizeof scope, "0::%s", b->scope);
        size_t count = rvd_cgroup2_candidates(b->daemon_membership ? scope : membership, mounts, paths, 64);
        same = count == b->count;
        for (size_t i = 0; same && i < count; i++) {
            same = strcmp(paths[i], b->paths[i]) == 0;
        }
        free_paths(paths, count);
        identity now;
        same = same && cgroup_identity(b->directory, &now) && now.dev == b->id.dev && now.ino == b->id.ino;
        if (same && b->has_init) {
            same = cgroup_identity(b->init_directory, &now) && now.dev == b->init_id.dev && now.ino == b->init_id.ino;
        }
    }
    free(membership);
    free(daemon);
    free(mounts);
    return same;
}

/* a + "/" + b into out, or "" when it does not fit. */
static void join_path(char *out, size_t size, const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    if (la + 1 + lb >= size) {
        out[0] = '\0';
        return;
    }
    memcpy(out, a, la);
    out[la] = '/';
    memcpy(out + la + 1, b, lb + 1);
}

/* The directory of a candidate cgroup.controllers path. */
static void parent_of(const char *path, char *out, size_t size)
{
    snprintf(out, size, "%s", path);
    char *slash = strrchr(out, '/');
    if (slash != NULL) {
        *slash = '\0';
    }
    if (out[0] == '\0') {
        snprintf(out, size, "/");
    }
}

const char *rvd_cgroup_bind_self(rvd_cgroup **out, int *unsupported)
{
    *out = NULL;
    *unsupported = 0;
    rvd_cgroup *b = calloc(1, sizeof *b);
    char *mounts = NULL;
    if (b == NULL) {
        return "CURRENT_CGROUP_NOT_VISIBLE";
    }
    snprintf(b->proc, sizeof b->proc, "self");
    if (read_bounded("/proc/self/cgroup", MAX_COUNTER_BYTES, &b->membership) != 0 ||
        read_bounded("/proc/self/mountinfo", MAX_MOUNTINFO_BYTES, &mounts) != 0) {
        free(mounts);
        rvd_cgroup_free(b);
        return "CURRENT_CGROUP_NOT_VISIBLE";
    }
    if (!has_cgroup2_mount(mounts)) {
        free(mounts);
        rvd_cgroup_free(b);
        *unsupported = 1;
        return "CGROUP_V2_NOT_MOUNTED";
    }
    b->count = rvd_cgroup2_candidates(b->membership, mounts, b->paths, 64);
    free(mounts);
    for (size_t i = 0; i < b->count; i++) {
        char directory[PATH_MAX];
        parent_of(b->paths[i], directory, sizeof directory);
        if (cgroup_identity(directory, &b->id)) {
            snprintf(b->directory, sizeof b->directory, "%s", directory);
            *out = b;
            return NULL;
        }
    }
    rvd_cgroup_free(b);
    return "CURRENT_CGROUP_NOT_VISIBLE";
}

/* Kotlin cleanAbsoluteCgroupPath. */
static int clean_cgroup_path(const char *path)
{
    if (strcmp(path, "/") == 0) {
        return 1;
    }
    if (path[0] != '/' || strlen(path) > 4096) {
        return 0;
    }
    for (const char *p = path + 1;;) {
        size_t len = strcspn(p, "/");
        if (len == 0 || (len == 1 && p[0] == '.') || (len == 2 && p[0] == '.' && p[1] == '.')) {
            return 0;
        }
        for (size_t i = 0; i < len; i++) {
            unsigned char c = (unsigned char)p[i];
            if (c <= ' ' || c == 0x7f) {
                return 0;
            }
        }
        if (p[len] == '\0') {
            return 1;
        }
        p += len + 1;
    }
}

int rvd_podman_cgroup_path_valid(const char *container_id, const char *path)
{
    if (strlen(container_id) != 64 || strspn(container_id, "0123456789abcdef") != 64 || !clean_cgroup_path(path)) {
        return 0;
    }
    const char *last = strrchr(path, '/');
    last = last ? last + 1 : path;
    char a[96], b2[96];
    snprintf(a, sizeof a, "libpod-%s.scope", container_id);
    snprintf(b2, sizeof b2, "libpod-%s", container_id);
    return strcmp(last, a) == 0 || strcmp(last, b2) == 0 || strcmp(last, container_id) == 0;
}

/* The one unified membership line of /proc/PID/cgroup text, or NULL. */
static int unified_membership(const char *text, char *out, size_t size)
{
    int found = 0;
    for (const char *line = text; *line;) {
        size_t length = strcspn(line, "\n");
        if (strncmp(line, "0::", 3) == 0) {
            if (found || length - 3 >= size) {
                return 0;
            }
            memcpy(out, line + 3, length - 3);
            out[length - 3] = '\0';
            found = 1;
        }
        line += length + (line[length] == '\n');
    }
    return found && clean_cgroup_path(out);
}

static int within_scope(const char *scope, const char *membership)
{
    size_t n = strlen(scope);
    return clean_cgroup_path(scope) && strcmp(scope, "/") != 0 && clean_cgroup_path(membership) &&
           (strcmp(membership, scope) == 0 || (strncmp(membership, scope, n) == 0 && membership[n] == '/'));
}

const char *rvd_cgroup_bind_podman(const char *container_id, long long pid, const char *cgroup_path, rvd_cgroup **out,
                                   int *unsupported)
{
    *out = NULL;
    *unsupported = 0;
    if (!rvd_podman_cgroup_path_valid(container_id, cgroup_path) || pid <= 0) {
        return "EXECUTION_BINDING_UNVERIFIED";
    }
    rvd_cgroup *b = calloc(1, sizeof *b);
    char *mounts = NULL, path[64];
    if (b == NULL) {
        return "EXECUTION_BINDING_UNVERIFIED";
    }
    snprintf(b->proc, sizeof b->proc, "%lld", pid);
    snprintf(path, sizeof path, "/proc/%lld/cgroup", pid);
    if (read_bounded(path, MAX_COUNTER_BYTES, &b->membership) != 0 ||
        read_bounded("/proc/self/cgroup", MAX_COUNTER_BYTES, &b->daemon_membership) != 0 ||
        read_bounded("/proc/self/mountinfo", MAX_MOUNTINFO_BYTES, &mounts) != 0) {
        free(mounts);
        rvd_cgroup_free(b);
        return "EXECUTION_BINDING_UNVERIFIED";
    }
    char actual[4200], daemon[4200];
    if (!unified_membership(b->membership, actual, sizeof actual) || !within_scope(cgroup_path, actual) ||
        !unified_membership(b->daemon_membership, daemon, sizeof daemon) || within_scope(cgroup_path, daemon)) {
        free(mounts);
        rvd_cgroup_free(b);
        return "EXECUTION_BINDING_UNVERIFIED";
    }
    if (!has_cgroup2_mount(mounts)) {
        free(mounts);
        rvd_cgroup_free(b);
        *unsupported = 1;
        return "CGROUP_V2_NOT_MOUNTED";
    }
    snprintf(b->scope, sizeof b->scope, "%s", cgroup_path);
    char scope[4200];
    snprintf(scope, sizeof scope, "0::%s", cgroup_path);
    b->count = rvd_cgroup2_candidates(scope, mounts, b->paths, 64);
    free(mounts);
    int matched = 0;
    for (size_t i = 0; i < b->count; i++) {
        char directory[PATH_MAX];
        identity id;
        parent_of(b->paths[i], directory, sizeof directory);
        if (!cgroup_identity(directory, &id)) {
            continue;
        }
        if (!matched) {
            snprintf(b->directory, sizeof b->directory, "%s", directory);
            b->id = id;
            matched = 1;
        } else if (id.dev != b->id.dev || id.ino != b->id.ino) {
            rvd_cgroup_free(b); /* two views of the scope that are not the same directory */
            return "EXECUTION_BINDING_UNVERIFIED";
        }
    }
    if (!matched) {
        rvd_cgroup_free(b);
        return "CURRENT_CGROUP_NOT_VISIBLE";
    }
    /* The init process can live in a subgroup of the scope; its own limits are read there. */
    const char *rest = actual + strlen(cgroup_path);
    while (*rest == '/') {
        rest++;
    }
    if (*rest) {
        join_path(b->init_directory, sizeof b->init_directory, b->directory, rest);
    } else {
        memcpy(b->init_directory, b->directory, sizeof b->init_directory);
    }
    b->has_init = cgroup_identity(b->init_directory, &b->init_id);
    *out = b;
    return NULL;
}

int rvd_cgroup_read(const rvd_cgroup *b, const char *file, int init, char **text)
{
    *text = NULL;
    if (init && !b->has_init) {
        return -2;
    }
    char path[PATH_MAX + 64];
    join_path(path, sizeof path, init ? b->init_directory : b->directory, file);
    if (path[0] == '\0') {
        return -1;
    }
    return read_bounded(path, MAX_COUNTER_BYTES, text);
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

static void put_counter(output *out, const rvd_cgroup *b, const char *file, parser parse)
{
    char *text = NULL;
    int read = rvd_cgroup_read(b, file, 0, &text);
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

static void put_scopes(output *out, int daemon)
{
    if (!daemon) {
        put(out, ",\"workloadScopes\":[]}");
        return;
    }
    put(out, ",\"workloadScopes\":[{\"kind\":\"NATIVE_PROCESS\",\"state\":\"UNAVAILABLE\","
             "\"reason\":\"EXECUTION_BINDING_UNVERIFIED\"},{\"kind\":\"CONTAINER\",\"state\":\"UNAVAILABLE\","
             "\"reason\":\"EXECUTION_BINDING_UNVERIFIED\"},{\"kind\":\"VIRTUAL_MACHINE\",\"state\":\"UNAVAILABLE\","
             "\"reason\":\"EXECUTION_BINDING_UNVERIFIED\"},{\"kind\":\"SYSTEM_SERVICE\",\"state\":\"UNAVAILABLE\","
             "\"reason\":\"SYSTEM_AUTHORITY_REQUIRED\"}]}");
}

static void put_empty(output *out, int daemon, reading_state state, const char *reason)
{
    out->used = out->start;
    put(out, "{\"scope\":\"%s\",\"authority\":\"READ_ONLY\"",
        daemon ? "CURRENT_DAEMON_CGROUP_AGGREGATE" : "ENROLLED_PODMAN_CGROUP_AGGREGATE");
    static const char *const fields[] = {"cpu", "memoryEvents", "memoryCurrentBytes", "cpuPressure", "memoryPressure",
                                         "ioPressure"};
    for (size_t i = 0; i < 6; i++) {
        put(out, ",\"%s\":", fields[i]);
        put_absent(out, state, reason);
    }
    put_scopes(out, daemon);
}

int rvd_cgroup_report(const rvd_cgroup *b, int daemon, char *buf, size_t capacity, size_t at, int *membership_changed)
{
    output out = {buf, capacity, (int)at, (int)at};
    *membership_changed = 0;
    if (!rvd_cgroup_still_current(b)) {
        *membership_changed = 1;
        put_empty(&out, daemon, UNAVAILABLE, "MEMBERSHIP_CHANGED");
        return out.used;
    }
    put(&out, "{\"scope\":\"%s\",\"authority\":\"READ_ONLY\",\"cpu\":",
        daemon ? "CURRENT_DAEMON_CGROUP_AGGREGATE" : "ENROLLED_PODMAN_CGROUP_AGGREGATE");
    put_counter(&out, b, "cpu.stat", put_cpu);
    put(&out, ",\"memoryEvents\":");
    put_counter(&out, b, "memory.events", put_memory_events);
    put(&out, ",\"memoryCurrentBytes\":");
    put_counter(&out, b, "memory.current", put_memory_current);
    put(&out, ",\"cpuPressure\":");
    put_counter(&out, b, "cpu.pressure", put_pressure);
    put(&out, ",\"memoryPressure\":");
    put_counter(&out, b, "memory.pressure", put_pressure);
    put(&out, ",\"ioPressure\":");
    put_counter(&out, b, "io.pressure", put_pressure);
    put_scopes(&out, daemon);
    /* Membership and directory identity are checked before and after the batch. */
    if (out.used >= 0 && !rvd_cgroup_still_current(b)) {
        *membership_changed = 1;
        put_empty(&out, daemon, UNAVAILABLE, "MEMBERSHIP_CHANGED");
    }
    return out.used;
}

int rvd_resource_observations_reply(char *buf, size_t capacity)
{
    output out = {buf, capacity, 0, 0};
    rvd_cgroup *b = NULL;
    int unsupported = 0;
    const char *missing = rvd_cgroup_bind_self(&b, &unsupported);
    if (missing != NULL) {
        put_empty(&out, 1, unsupported ? UNSUPPORTED : UNAVAILABLE, missing);
        return out.used;
    }
    int changed;
    int length = rvd_cgroup_report(b, 1, buf, capacity, 0, &changed);
    rvd_cgroup_free(b);
    return length;
}
