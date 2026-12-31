#define _GNU_SOURCE

#include "rvd_audit.h"

#include "rvd_events.h"

#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define HASH_HEX 64
#define HASH_MARK ",\"hash\":\""
#define PREV_MARK ",\"prev\":\""

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int log_fd = -1;
static char log_path[512];
static uint64_t last_seq;
static char last_hash[HASH_HEX + 1];
static off_t log_size;
static int last_write_ok;
static long long rotate_bytes = RVD_AUDIT_ROTATE;

static const char ZERO_HASH[] = "0000000000000000000000000000000000000000000000000000000000000000";

static int sha256_hex(const char *data, size_t length, char out[HASH_HEX + 1])
{
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int size = 0;
    if (EVP_Digest(data, length, digest, &size, EVP_sha256(), NULL) != 1 || size != 32) {
        return -1;
    }
    static const char hex[] = "0123456789abcdef";
    for (unsigned int i = 0; i < 32; i++) {
        out[i * 2] = hex[digest[i] >> 4];
        out[i * 2 + 1] = hex[digest[i] & 15];
    }
    out[HASH_HEX] = '\0';
    return 0;
}

static int is_hex64(const char *p)
{
    for (int i = 0; i < HASH_HEX; i++) {
        if (!((p[i] >= '0' && p[i] <= '9') || (p[i] >= 'a' && p[i] <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

/* Parses and checks one record (without its newline). Fills seq, prev and hash. Returns 0 when the record is well formed
 * and its hash matches its contents, else -1 with `why` set. */
static int parse_record(const char *line, size_t length, uint64_t *seq, char prev[HASH_HEX + 1], char hash[HASH_HEX + 1],
                        const char **why)
{
    static const char start[] = "{\"seq\":";
    const size_t mark = sizeof HASH_MARK - 1;
    const size_t prev_mark = sizeof PREV_MARK - 1;
    *why = "the record is not in the audit format";
    if (length < sizeof start - 1 + mark + HASH_HEX + 2 || strncmp(line, start, sizeof start - 1) != 0 ||
        line[length - 1] != '}' || line[length - 2] != '"') {
        return -1;
    }
    size_t body_length = length - 2 - HASH_HEX - mark;
    if (strncmp(line + body_length, HASH_MARK, mark) != 0 || !is_hex64(line + body_length + mark)) {
        return -1;
    }
    if (body_length < prev_mark + HASH_HEX + 1 || line[body_length - 1] != '"' ||
        strncmp(line + body_length - 1 - HASH_HEX - prev_mark, PREV_MARK, prev_mark) != 0 ||
        !is_hex64(line + body_length - 1 - HASH_HEX)) {
        return -1;
    }
    char *end;
    unsigned long long number = strtoull(line + sizeof start - 1, &end, 10);
    if (end == line + sizeof start - 1 || *end != ',') {
        return -1;
    }
    memcpy(prev, line + body_length - 1 - HASH_HEX, HASH_HEX);
    prev[HASH_HEX] = '\0';
    memcpy(hash, line + body_length + mark, HASH_HEX);
    hash[HASH_HEX] = '\0';
    char computed[HASH_HEX + 1];
    if (sha256_hex(line, body_length, computed) != 0 || strcmp(computed, hash) != 0) {
        *why = "the record's hash does not match its contents";
        return -1;
    }
    *seq = number;
    return 0;
}

static void now_text(char *out, size_t capacity)
{
    struct timespec t;
    struct tm utc;
    clock_gettime(CLOCK_REALTIME, &t);
    gmtime_r(&t.tv_sec, &utc);
    strftime(out, capacity, "%Y-%m-%dT%H:%M:%SZ", &utc);
}

/* Opens the file at log_path. Called with the lock held. */
static int open_file(void)
{
    int fd = open(log_path, O_RDWR | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        return -1;
    }
    struct stat info;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != geteuid() || (info.st_mode & 077) != 0) {
        close(fd);
        return -1;
    }
    log_fd = fd;
    log_size = info.st_size;
    return 0;
}

/* Writes one record whose body (everything before the hash) is `body`. Called with the lock held. */
static int append_body(const char *body, size_t length)
{
    char hash[HASH_HEX + 1];
    char line[RVD_AUDIT_LINE + HASH_HEX + 16];
    if (length > RVD_AUDIT_LINE || sha256_hex(body, length, hash) != 0) {
        return -1;
    }
    int n = snprintf(line, sizeof line, "%.*s" HASH_MARK "%s\"}\n", (int)length, body, hash);
    if (n < 0 || (size_t)n >= sizeof line) {
        return -1;
    }
    if ((long long)log_size + n > rotate_bytes) {
        char old[sizeof log_path + 4];
        snprintf(old, sizeof old, "%s.1", log_path);
        close(log_fd);
        log_fd = -1;
        if (rename(log_path, old) != 0 || open_file() != 0) {
            return -1;
        }
    }
    ssize_t put = write(log_fd, line, (size_t)n);
    if (put != n) {
        return -1;
    }
    log_size += n;
    memcpy(last_hash, hash, sizeof last_hash);
    return 0;
}

/* Called with the lock held. */
static int append_restart(const char *reason)
{
    char time_text[32];
    char body[RVD_AUDIT_LINE];
    now_text(time_text, sizeof time_text);
    last_seq++;
    int n = snprintf(body, sizeof body, "{\"seq\":%llu,\"time\":\"%s\",\"event\":\"chain-restart\",\"reason\":\"%s\"" PREV_MARK
                                        "%s\"",
                     (unsigned long long)last_seq, time_text, reason, last_hash);
    return n < 0 || (size_t)n >= sizeof body ? -1 : append_body(body, (size_t)n);
}

/* Reads the last complete line of the open file into `line`. Returns its length, 0 when the file is empty, -1 when it
 * cannot be read or the last line is longer than any record. Called with the lock held. */
static ssize_t last_line(char *line, size_t capacity)
{
    if (log_size == 0) {
        return 0;
    }
    off_t from = log_size > (off_t)capacity ? log_size - (off_t)capacity : 0;
    char *buf = malloc(capacity + 1);
    if (buf == NULL) {
        return -1;
    }
    ssize_t got = pread(log_fd, buf, capacity, from);
    if (got <= 0 || buf[got - 1] != '\n') {
        free(buf);
        return -1;
    }
    ssize_t end = got - 1;
    ssize_t start = end;
    while (start > 0 && buf[start - 1] != '\n') {
        start--;
    }
    if (start == 0 && from > 0) {
        free(buf);
        return -1;
    }
    size_t length = (size_t)(end - start);
    memcpy(line, buf + start, length);
    line[length] = '\0';
    free(buf);
    return (ssize_t)length;
}

int rvd_audit_default_path(char *out, size_t capacity)
{
    const char *state = getenv("XDG_STATE_HOME");
    char folder[400];
    if (state != NULL && state[0] == '/') {
        snprintf(folder, sizeof folder, "%s", state);
    } else {
        const char *home = getenv("HOME");
        if (home == NULL || home[0] != '/') {
            return -1;
        }
        snprintf(folder, sizeof folder, "%s/.local/state", home);
        mkdir(folder, 0700); /* may exist; checked below through the file itself */
    }
    char dir[440];
    int n = snprintf(dir, sizeof dir, "%s/rainbow-virtd", folder);
    if (n < 0 || (size_t)n >= sizeof dir || (mkdir(dir, 0700) != 0 && errno != EEXIST)) {
        return -1;
    }
    n = snprintf(out, capacity, "%s/audit.log", dir);
    return n < 0 || (size_t)n >= capacity ? -1 : 0;
}

int rvd_audit_open(const char *path)
{
    pthread_mutex_lock(&lock);
    if (log_fd >= 0) {
        close(log_fd);
        log_fd = -1;
    }
    snprintf(log_path, sizeof log_path, "%s", path);
    last_seq = 0;
    memcpy(last_hash, ZERO_HASH, sizeof last_hash);
    last_write_ok = 0;
    if (open_file() != 0) {
        pthread_mutex_unlock(&lock);
        return -1;
    }
    char line[RVD_AUDIT_LINE + HASH_HEX + 16];
    ssize_t length = last_line(line, sizeof line - 1);
    int result = 0;
    if (length > 0) {
        uint64_t seq;
        char prev[HASH_HEX + 1];
        char hash[HASH_HEX + 1];
        const char *why;
        if (parse_record(line, (size_t)length, &seq, prev, hash, &why) == 0) {
            last_seq = seq;
            memcpy(last_hash, hash, sizeof last_hash);
            last_write_ok = 1;
        } else {
            length = -1;
        }
    }
    if (length < 0) {
        /* Keep what was there for whoever looks into it, and start a chain that says it was restarted. */
        char aside[sizeof log_path + 8];
        snprintf(aside, sizeof aside, "%s.broken", log_path);
        close(log_fd);
        log_fd = -1;
        if (rename(log_path, aside) != 0 || open_file() != 0 ||
            append_restart("The previous log's last record did not verify; it was kept as audit.log.broken.") != 0) {
            result = -1;
        } else {
            last_write_ok = 1;
        }
    } else if (length == 0) {
        last_write_ok = 1;
    }
    pthread_mutex_unlock(&lock);
    return result;
}

int rvd_audit_decision(rvd_decision decision, const rvd_caller *caller, rvd_class klass, const char *command)
{
    char word[64];
    size_t n = 0;
    while (command[n] != '\0' && command[n] != ' ' && n + 1 < sizeof word) {
        word[n] = command[n];
        n++;
    }
    word[n] = '\0';
    char exe[sizeof caller->exe * 6];
    char escaped_word[sizeof word * 6];
    if (rvd_json_escape(caller->exe, exe, sizeof exe) < 0 || rvd_json_escape(word, escaped_word, sizeof escaped_word) < 0) {
        return -1;
    }
    char time_text[32];
    now_text(time_text, sizeof time_text);
    pthread_mutex_lock(&lock);
    if (log_fd < 0) {
        last_write_ok = 0;
        pthread_mutex_unlock(&lock);
        return -1;
    }
    char body[RVD_AUDIT_LINE];
    uint64_t seq = last_seq + 1;
    int length = snprintf(body, sizeof body,
                          "{\"seq\":%llu,\"time\":\"%s\",\"decision\":\"%s\",\"uid\":%u,\"pid\":%d,\"class\":\"%s\","
                          "\"exe\":\"%s\",\"command\":\"%s\"" PREV_MARK "%s\"",
                          (unsigned long long)seq, time_text, decision == RVD_ALLOW ? "allow" : "deny", caller->uid,
                          caller->pid, klass == RVD_CLASS_SHELL ? "shell" : "unknown", exe, escaped_word, last_hash);
    int result = -1;
    if (length > 0 && (size_t)length < sizeof body && append_body(body, (size_t)length) == 0) {
        last_seq = seq;
        result = 0;
    }
    last_write_ok = result == 0;
    pthread_mutex_unlock(&lock);
    return result;
}

int rvd_audit_available(void)
{
    pthread_mutex_lock(&lock);
    int ok = log_fd >= 0 && last_write_ok;
    pthread_mutex_unlock(&lock);
    return ok;
}

static FILE *open_for_reading(void)
{
    pthread_mutex_lock(&lock);
    FILE *file = log_fd >= 0 ? fopen(log_path, "re") : NULL;
    pthread_mutex_unlock(&lock);
    return file;
}

int rvd_audit_read(uint64_t since, size_t limit, char *buf, size_t capacity)
{
    FILE *file = open_for_reading();
    if (file == NULL) {
        return -1;
    }
    size_t used = 0;
    int n = snprintf(buf, capacity, "{\"records\":[");
    if (n < 0 || (size_t)n >= capacity) {
        fclose(file);
        return -1;
    }
    used = (size_t)n;
    uint64_t next = since;
    size_t count = 0;
    char *line = NULL;
    size_t line_capacity = 0;
    ssize_t length;
    while (count < limit && (length = getline(&line, &line_capacity, file)) > 0) {
        if (line[length - 1] != '\n') {
            break; /* a record being written right now */
        }
        line[--length] = '\0';
        uint64_t seq;
        char prev[HASH_HEX + 1];
        char hash[HASH_HEX + 1];
        const char *why;
        if (parse_record(line, (size_t)length, &seq, prev, hash, &why) != 0 || seq <= since) {
            continue;
        }
        if (used + (size_t)length + 4 >= capacity) {
            break; /* the reply is full; `next` tells the client where to continue */
        }
        if (count > 0) {
            buf[used++] = ',';
        }
        memcpy(buf + used, line, (size_t)length);
        used += (size_t)length;
        next = seq;
        count++;
    }
    free(line);
    fclose(file);
    n = snprintf(buf + used, capacity - used, "],\"next\":%llu}", (unsigned long long)next);
    if (n < 0 || (size_t)n >= capacity - used) {
        return -1;
    }
    return (int)(used + (size_t)n);
}

int rvd_audit_verify(char *buf, size_t capacity)
{
    FILE *file = open_for_reading();
    if (file == NULL) {
        return -1;
    }
    char *line = NULL;
    size_t line_capacity = 0;
    ssize_t length;
    uint64_t count = 0;
    uint64_t expected_seq = 0;
    char previous[HASH_HEX + 1] = "";
    const char *problem = NULL;
    uint64_t broken_at = 0;
    while ((length = getline(&line, &line_capacity, file)) > 0) {
        if (line[length - 1] != '\n') {
            break;
        }
        line[--length] = '\0';
        uint64_t seq = 0;
        char prev[HASH_HEX + 1];
        char hash[HASH_HEX + 1];
        const char *why;
        if (parse_record(line, (size_t)length, &seq, prev, hash, &why) != 0) {
            problem = why;
            broken_at = expected_seq ? expected_seq : 1;
            break;
        }
        if (count > 0 && seq != expected_seq) {
            problem = "a record is missing or out of order";
            broken_at = expected_seq;
            break;
        }
        if (count > 0 && strcmp(prev, previous) != 0) {
            problem = "a record does not follow the one before it";
            broken_at = seq;
            break;
        }
        memcpy(previous, hash, sizeof previous);
        expected_seq = seq + 1;
        count++;
    }
    free(line);
    fclose(file);
    int n = problem == NULL
                ? snprintf(buf, capacity, "{\"ok\":true,\"records\":%llu}", (unsigned long long)count)
                : snprintf(buf, capacity, "{\"ok\":false,\"records\":%llu,\"brokenAt\":%llu,\"reason\":\"%s\"}",
                           (unsigned long long)count, (unsigned long long)broken_at, problem);
    return n < 0 || (size_t)n >= capacity ? -1 : n;
}

void rvd_audit_close(void)
{
    pthread_mutex_lock(&lock);
    if (log_fd >= 0) {
        close(log_fd);
        log_fd = -1;
    }
    pthread_mutex_unlock(&lock);
}

void rvd_audit_set_rotate_bytes(long long bytes)
{
    pthread_mutex_lock(&lock);
    rotate_bytes = bytes > 0 ? bytes : RVD_AUDIT_ROTATE;
    pthread_mutex_unlock(&lock);
}
