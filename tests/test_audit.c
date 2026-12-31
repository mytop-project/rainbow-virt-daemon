#define _GNU_SOURCE

#include "rvd_audit.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

static void check(int ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "failed: %s\n", what);
        failures++;
    }
}

static rvd_caller someone(void)
{
    rvd_caller c;
    memset(&c, 0, sizeof c);
    c.uid = 1000;
    c.pid = 77;
    snprintf(c.exe, sizeof c.exe, "/usr/bin/odd \"name\"");
    return c;
}

static long file_size(const char *path)
{
    struct stat info;
    return stat(path, &info) == 0 ? (long)info.st_size : -1;
}

/* Changes one byte of the file at `offset`. */
static void poke(const char *path, long offset, char value)
{
    FILE *f = fopen(path, "r+");
    if (f) {
        fseek(f, offset, SEEK_SET);
        fputc(value, f);
        fclose(f);
    }
}

int main(void)
{
    char dir[] = "/tmp/rvd-audit-XXXXXX";
    check(mkdtemp(dir) != NULL, "a scratch folder");
    char path[256];
    snprintf(path, sizeof path, "%s/audit.log", dir);
    char reply[65536];

    check(rvd_audit_open(path) == 0 && rvd_audit_available(), "a new log opens");
    struct stat info;
    check(stat(path, &info) == 0 && (info.st_mode & 0777) == 0600, "the log is owner-only");
    rvd_caller c = someone();
    check(rvd_audit_decision(RVD_ALLOW, &c, RVD_CLASS_UNKNOWN, "hello") == 0, "a decision is written");
    check(rvd_audit_decision(RVD_DENY, &c, RVD_CLASS_UNKNOWN, "compartment-start abc") == 0, "a denial is written");
    check(rvd_audit_decision(RVD_ALLOW, &c, RVD_CLASS_SHELL, "jobs") == 0, "a third decision is written");
    check(rvd_audit_verify(reply, sizeof reply) > 0 && strcmp(reply, "{\"ok\":true,\"records\":3}") == 0, "the chain verifies");
    check(rvd_audit_read(1, 10, reply, sizeof reply) > 0 && strstr(reply, "\"seq\":2") && strstr(reply, "\"seq\":3") &&
              !strstr(reply, "\"seq\":1,") && strstr(reply, "\"next\":3}") && strstr(reply, "\"command\":\"compartment-start\"") &&
              strstr(reply, "\"decision\":\"deny\"") && strstr(reply, "odd \\\"name\\\""),
          "records after a cursor are read, with the command's first word and escaped text");
    check(rvd_audit_read(0, 1, reply, sizeof reply) > 0 && strstr(reply, "\"next\":1}"), "a limit stops the read");

    /* Reopening continues the numbering and the chain. */
    rvd_audit_close();
    check(rvd_audit_open(path) == 0, "the log reopens");
    check(rvd_audit_decision(RVD_ALLOW, &c, RVD_CLASS_UNKNOWN, "hello") == 0, "a fourth decision");
    check(rvd_audit_verify(reply, sizeof reply) > 0 && strcmp(reply, "{\"ok\":true,\"records\":4}") == 0,
          "the chain continues across a restart");

    /* Editing a record in the middle breaks the chain there. */
    FILE *f = fopen(path, "r");
    char line[4096];
    long second = 0;
    if (f && fgets(line, sizeof line, f)) {
        second = ftell(f);
    }
    if (f) {
        fclose(f);
    }
    poke(path, second + 40, 'X');
    check(rvd_audit_verify(reply, sizeof reply) > 0 && strstr(reply, "\"ok\":false") && strstr(reply, "\"brokenAt\":2"),
          "an edited record is found");

    /* A log whose last record does not verify is kept aside and a new chain starts that says so. */
    rvd_audit_close();
    long size = file_size(path);
    poke(path, size - 10, 'X');
    check(rvd_audit_open(path) == 0, "a damaged log is replaced");
    char aside[300];
    snprintf(aside, sizeof aside, "%s.broken", path);
    check(file_size(aside) == size, "the damaged log is kept as .broken");
    check(rvd_audit_read(0, 10, reply, sizeof reply) > 0 && strstr(reply, "\"event\":\"chain-restart\""),
          "the new chain starts with a restart record");
    check(rvd_audit_verify(reply, sizeof reply) > 0 && strstr(reply, "\"ok\":true"), "the new chain verifies");

    /* Rotation keeps one old file and the chain goes on in the new one. */
    rvd_audit_set_rotate_bytes(2000);
    for (int i = 0; i < 12; i++) {
        rvd_audit_decision(RVD_ALLOW, &c, RVD_CLASS_UNKNOWN, "hello");
    }
    char old[300];
    snprintf(old, sizeof old, "%s.1", path);
    check(file_size(old) > 0 && file_size(path) > 0 && file_size(path) <= 2000, "the log rotates");
    check(rvd_audit_verify(reply, sizeof reply) > 0 && strstr(reply, "\"ok\":true"), "the rotated chain verifies");
    rvd_audit_set_rotate_bytes(0);

    /* A log file anyone else can write is refused. */
    rvd_audit_close();
    chmod(path, 0644);
    check(rvd_audit_open(path) == -1 && !rvd_audit_available(), "a log others can read or write is refused");
    check(rvd_audit_decision(RVD_ALLOW, &c, RVD_CLASS_UNKNOWN, "hello") == -1, "nothing is written then");

    char command[600];
    snprintf(command, sizeof command, "rm -rf '%s'", dir);
    if (system(command) != 0) {
        fprintf(stderr, "note: could not remove %s\n", dir);
    }
    return failures == 0 ? 0 : 1;
}
