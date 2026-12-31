/* Jobs: the table, the events they publish, and the shell-only socket operations (jobs, job-get, job-cancel,
 * audit-verify) on the real socket loop, with this test program as the trusted caller. */
#define _GNU_SOURCE

#include "rvd_audit.h"
#include "rvd_caller.h"
#include "rvd_events.h"
#include "rvd_jobs.h"
#include "rvd_server.h"

#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int failures;
static int cancelled;

static void check(int ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "failed: %s\n", what);
        failures++;
    }
}

static void on_cancel(uint64_t id, void *context)
{
    (void)context;
    cancelled = 1;
    rvd_job_finish(id, RVD_JOB_CANCELLED, NULL, "Stopped at your request.");
}

static int has_job_event(uint64_t since, uint64_t job, const char *state)
{
    rvd_event batch[64];
    int reset;
    size_t got = rvd_events_since(since, batch, 64, &reset);
    for (size_t i = 0; i < got; i++) {
        if (batch[i].kind == RVD_EV_JOB && batch[i].job == job && strcmp(batch[i].state, state) == 0) {
            return 1;
        }
    }
    return 0;
}

static void *serve(void *arg)
{
    rvd_serve_with(arg);
    return NULL;
}

/* One line request; the reply (without its newline) goes into `reply`. */
static void ask(const char *path, const char *request, char *reply, size_t capacity)
{
    reply[0] = '\0';
    for (int attempt = 0; attempt < 250; attempt++) {
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un address;
        memset(&address, 0, sizeof address);
        address.sun_family = AF_UNIX;
        strcpy(address.sun_path, path);
        if (connect(fd, (struct sockaddr *)&address, sizeof address) == 0) {
            size_t length = strlen(request);
            if (write(fd, request, length) == (ssize_t)length && write(fd, "\n", 1) == 1) {
                size_t used = 0;
                char ch;
                while (used + 1 < capacity && read(fd, &ch, 1) == 1 && ch != '\n') {
                    reply[used++] = ch;
                }
                reply[used] = '\0';
            }
            close(fd);
            return;
        }
        close(fd);
        struct timespec tick = {0, 20 * 1000 * 1000};
        nanosleep(&tick, NULL);
    }
}

int main(void)
{
    rvd_events_init();
    char buf[16384];

    uint64_t start = rvd_events_latest();
    uint64_t a = rvd_job_start("Create \"Work\"", "env-1", NULL, NULL);
    uint64_t b = rvd_job_start("Pull Fedora", "fedora:45", on_cancel, NULL);
    check(a == 1 && b == 2, "jobs are numbered from 1");
    check(has_job_event(start, a, "running"), "starting publishes an event");
    rvd_job_progress(a, 140, "Writing the disk");
    check(rvd_jobs_render(a, buf, sizeof buf) > 0 && strstr(buf, "\"progress\":100") && strstr(buf, "\"step\":\"Writing the disk\"") &&
              strstr(buf, "\"title\":\"Create \\\"Work\\\"\"") && strstr(buf, "\"cancellable\":false"),
          "progress is clamped and the job is rendered with escaped text");
    rvd_job_finish(a, RVD_JOB_SUCCEEDED, "{\"environment\":\"env-1\"}", NULL);
    check(has_job_event(start, a, "succeeded"), "finishing publishes an event");
    check(rvd_jobs_render(a, buf, sizeof buf) > 0 && strstr(buf, "\"result\":{\"environment\":\"env-1\"}"), "the result is kept");
    rvd_job_progress(a, 5, "late");
    check(rvd_jobs_render(a, buf, sizeof buf) > 0 && strstr(buf, "\"progress\":100"), "a finished job does not move");
    check(rvd_job_cancel(a) == -1, "a finished job cannot be cancelled");
    check(rvd_jobs_render(0, buf, sizeof buf) > 0 && strstr(buf, "{\"jobs\":[{\"id\":2,") != NULL, "newest first");
    check(rvd_jobs_render(99, buf, sizeof buf) == -1, "an unknown job is not found");

    /* The socket operations, with this program trusted (as a test rule may allow a dumpable process). */
    char dir[] = "/tmp/rvd-jobs-XXXXXX";
    check(mkdtemp(dir) != NULL, "a scratch folder");
    char audit_path[256], path[108];
    snprintf(audit_path, sizeof audit_path, "%s/audit.log", dir);
    snprintf(path, sizeof path, "%s/s.sock", dir);
    check(rvd_audit_open(audit_path) == 0, "the audit log opens");
    rvd_caller self;
    memset(&self, 0, sizeof self);
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0) {
        rvd_caller_read(pair[0], &self);
        close(pair[0]);
        close(pair[1]);
    }
    rvd_trust_rule rule = {self.exe, self.cgroup, RVD_CLASS_SHELL, 1};
    rvd_serve_options options = {path, -1, 0, 0, &rule, 1, rvd_events_fd(), 0};
    pthread_t server;
    check(self.exe[0] && self.cgroup[0] && pthread_create(&server, NULL, serve, &options) == 0, "the server starts");

    ask(path, "jobs", buf, sizeof buf);
    check(strncmp(buf, "{\"jobs\":[{\"id\":2,", 17) == 0, "jobs are listed for a trusted caller");
    ask(path, "job-get 2", buf, sizeof buf);
    check(strstr(buf, "\"title\":\"Pull Fedora\"") && strstr(buf, "\"cancellable\":true"), "one job is read");
    ask(path, "job-get x", buf, sizeof buf);
    check(strstr(buf, "\"error\":\"Use job-get JOB_ID.\"") != NULL, "a bad id is explained");
    ask(path, "job-cancel 1", buf, sizeof buf);
    check(strstr(buf, "no such running job") != NULL, "a finished job is not cancelled");
    ask(path, "job-cancel 2", buf, sizeof buf);
    check(strstr(buf, "\"cancelAsked\":true") && cancelled, "cancel reaches the job");
    ask(path, "job-get 2", buf, sizeof buf);
    check(strstr(buf, "\"state\":\"cancelled\"") && strstr(buf, "Stopped at your request."), "the job reports its end");
    ask(path, "audit-verify", buf, sizeof buf);
    check(strstr(buf, "\"ok\":true") && strstr(buf, "\"records\":7"), "every request above was audited and the chain holds");
    ask(path, "audit 4 1", buf, sizeof buf);
    check(strstr(buf, "\"seq\":5") && strstr(buf, "\"command\":\"job-cancel\"") && strstr(buf, "\"next\":5}"),
          "the audit log is read through the socket");
    ask(path, "audit 0 5000", buf, sizeof buf);
    check(strstr(buf, "LIMIT from 1 to 1000") != NULL, "a limit out of range is refused");
    ask(path, "jobs extra", buf, sizeof buf);
    check(strstr(buf, "Expected start, inspect, or stop") != NULL, "an operation without arguments refuses them");

    char command[300];
    snprintf(command, sizeof command, "rm -rf '%s'", dir);
    if (system(command) != 0) {
        fprintf(stderr, "note: could not remove %s\n", dir);
    }
    return failures == 0 ? 0 : 1;
}
