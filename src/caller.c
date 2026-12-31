#define _GNU_SOURCE

#include "rvd_caller.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77
#endif

void rvd_caller_set_cgroup_from_text(rvd_caller *out, const char *cgroup_file)
{
    out->cgroup[0] = '\0';
    const char *line = cgroup_file;
    while (line && *line) {
        const char *end = strchr(line, '\n');
        size_t length = end ? (size_t)(end - line) : strlen(line);
        if (length > 3 && strncmp(line, "0::", 3) == 0) {
            size_t path = length - 3;
            if (path >= sizeof out->cgroup) {
                return; /* too long to trust: leave it empty so no prefix rule can match */
            }
            memcpy(out->cgroup, line + 3, path);
            out->cgroup[path] = '\0';
            return;
        }
        line = end ? end + 1 : NULL;
    }
}

static void read_identity_files(rvd_caller *out)
{
    char path[64];
    char text[1024];
    out->exe[0] = '\0';
    out->cgroup[0] = '\0';
    snprintf(path, sizeof path, "/proc/%d/exe", out->pid);
    ssize_t got = readlink(path, out->exe, sizeof out->exe - 1);
    if (got > 0) {
        out->exe[got] = '\0';
        if (strstr(out->exe, " (deleted)") != NULL) {
            out->exe[0] = '\0'; /* the file was replaced while running: not the packaged program */
        }
    } else {
        out->exe[0] = '\0';
    }
    /* The kernel gives a process's /proc files to root when the process is not dumpable. For a caller that is not root
     * itself, root ownership of one of those files is that signal. Not the /proc/PID directory itself: the kernel leaves
     * that directory with the process's own uid whatever its dumpable state (task_dump_owner in fs/proc/base.c). */
    struct stat info;
    snprintf(path, sizeof path, "/proc/%d/stat", out->pid);
    out->nondumpable = out->uid != 0 && stat(path, &info) == 0 && info.st_uid == 0;
    snprintf(path, sizeof path, "/proc/%d/cgroup", out->pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = read(fd, text, sizeof text - 1);
        close(fd);
        if (n > 0) {
            text[n] = '\0';
            rvd_caller_set_cgroup_from_text(out, text);
        }
    }
}

int rvd_caller_read(int fd, rvd_caller *out)
{
    struct ucred peer;
    socklen_t size = sizeof peer;
    memset(out, 0, sizeof *out);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) != 0 || peer.pid <= 0) {
        return -1;
    }
    out->uid = peer.uid;
    out->gid = peer.gid;
    out->pid = peer.pid;

    int pidfd = -1;
    int have_pidfd = 0;
    socklen_t fdsize = sizeof pidfd;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERPIDFD, &pidfd, &fdsize) == 0 && pidfd >= 0) {
        have_pidfd = 1;
    }
    read_identity_files(out);
    if (have_pidfd) {
        /* Signal 0 only checks that the process the pidfd names is still alive: if it exited, its pid may have been reused
         * and the files read above are not its. */
        long alive = syscall(SYS_pidfd_send_signal, pidfd, 0, NULL, 0);
        close(pidfd);
        if (alive != 0) {
            return -1;
        }
    }
    return 0;
}

rvd_class rvd_classify(const rvd_caller *caller, const rvd_trust_rule *rules, size_t count)
{
    if (caller->exe[0] == '\0' || caller->cgroup[0] == '\0') {
        return RVD_CLASS_UNKNOWN;
    }
    for (size_t i = 0; i < count; i++) {
        size_t prefix = strlen(rules[i].cgroup_prefix);
        if (prefix == 0) {
            continue; /* an empty prefix would match everything: a rule must name a scope */
        }
        if (!rules[i].allow_dumpable && !caller->nondumpable) {
            continue; /* a dumpable process can be driven by any program of the same user */
        }
        if (strcmp(caller->exe, rules[i].exe) == 0 && strncmp(caller->cgroup, rules[i].cgroup_prefix, prefix) == 0 &&
            (rules[i].cgroup_prefix[prefix - 1] == '/' || caller->cgroup[prefix] == '\0' ||
             caller->cgroup[prefix] == '/')) {
            return rules[i].klass;
        }
    }
    return RVD_CLASS_UNKNOWN;
}

static int next_token(const char **cursor, const char *end, char *out, size_t capacity)
{
    const char *p = *cursor;
    while (p < end && (*p == ' ' || *p == '\t')) {
        p++;
    }
    const char *start = p;
    while (p < end && *p != ' ' && *p != '\t') {
        p++;
    }
    size_t length = (size_t)(p - start);
    if (length == 0 || length >= capacity) {
        return -1;
    }
    memcpy(out, start, length);
    out[length] = '\0';
    *cursor = p;
    return 0;
}

static int only_blanks(const char *p, const char *end)
{
    for (; p < end; p++) {
        if (*p != ' ' && *p != '\t') {
            return 0;
        }
    }
    return 1;
}

int rvd_trust_parse(const char *text, rvd_trust_list *out)
{
    memset(out, 0, sizeof *out);
    const char *line = text;
    while (line != NULL && *line != '\0') {
        const char *end = strchr(line, '\n');
        if (end == NULL) {
            end = line + strlen(line);
        }
        const char *cursor = line;
        while (cursor < end && (*cursor == ' ' || *cursor == '\t')) {
            cursor++;
        }
        if (cursor < end && *cursor != '#') {
            char klass[16];
            rvd_trust_text entry;
            memset(&entry, 0, sizeof entry);
            if (out->count >= RVD_TRUST_MAX || next_token(&cursor, end, klass, sizeof klass) != 0 ||
                strcmp(klass, "shell") != 0 || next_token(&cursor, end, entry.exe, sizeof entry.exe) != 0 ||
                next_token(&cursor, end, entry.cgroup_prefix, sizeof entry.cgroup_prefix) != 0 ||
                !only_blanks(cursor, end) || entry.exe[0] != '/' ||
                entry.cgroup_prefix[0] != '/' || strlen(entry.cgroup_prefix) < 2) {
                memset(out, 0, sizeof *out);
                return -1;
            }
            out->text[out->count] = entry;
            out->count++;
        }
        line = *end == '\n' ? end + 1 : NULL;
    }
    for (size_t i = 0; i < out->count; i++) {
        out->rules[i].exe = out->text[i].exe;
        out->rules[i].cgroup_prefix = out->text[i].cgroup_prefix;
        out->rules[i].klass = RVD_CLASS_SHELL;
        out->rules[i].allow_dumpable = 0;
    }
    return (int)out->count;
}

int rvd_trust_load(const char *path, rvd_trust_list *out)
{
    memset(out, 0, sizeof *out);
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        return errno == ENOENT ? 0 : -1;
    }
    struct stat info;
    char text[8192];
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != 0 || (info.st_mode & 022) != 0 ||
        info.st_size >= (off_t)sizeof text) {
        close(fd);
        return -1;
    }
    ssize_t got = read(fd, text, sizeof text - 1);
    close(fd);
    if (got < 0) {
        return -1;
    }
    text[got] = '\0';
    return rvd_trust_parse(text, out) < 0 ? -1 : (int)out->count;
}
