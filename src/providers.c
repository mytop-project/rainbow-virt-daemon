#define _GNU_SOURCE

#include "rvd_providers.h"

#include <errno.h>
#include <fcntl.h>
#include <libvirt/libvirt.h>
#include <libvirt/virterror.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static long long now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* The environment for a provider: the daemon's own, without anything that would send Podman to a remote engine. */
static char **provider_environment(void)
{
    size_t count = 0;
    while (environ[count] != NULL) {
        count++;
    }
    char **env = calloc(count + 1, sizeof *env);
    if (env == NULL) {
        return NULL;
    }
    size_t kept = 0;
    for (size_t i = 0; i < count; i++) {
        if (strncmp(environ[i], "CONTAINER_HOST=", 15) != 0 && strncmp(environ[i], "CONTAINER_CONNECTION=", 21) != 0) {
            env[kept++] = environ[i];
        }
    }
    return env;
}

int rvd_run(char *const argv[], int timeout_ms, char *out, size_t capacity, size_t *length, int *exit_code)
{
    int pipefd[2];
    *length = 0;
    *exit_code = -1;
    if (pipe2(pipefd, O_CLOEXEC) != 0) {
        return RVD_RUN_FAILED;
    }
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO);
    posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    char **env = provider_environment();
    pid_t pid;
    int spawned = env != NULL ? posix_spawn(&pid, argv[0], &actions, NULL, argv, env) : ENOMEM;
    posix_spawn_file_actions_destroy(&actions);
    free(env);
    close(pipefd[1]);
    if (spawned != 0) {
        close(pipefd[0]);
        return RVD_RUN_NOT_STARTED;
    }
    int result = RVD_RUN_OK;
    long long deadline = now_ms() + timeout_ms;
    for (;;) {
        long long left = deadline - now_ms();
        if (left <= 0) {
            result = RVD_RUN_TIMED_OUT;
            break;
        }
        struct pollfd p = {pipefd[0], POLLIN, 0};
        int ready = poll(&p, 1, (int)left);
        if (ready < 0 && errno == EINTR) {
            continue;
        }
        if (ready <= 0) {
            continue;
        }
        if (*length >= capacity) {
            result = RVD_RUN_TOO_LONG;
            break;
        }
        ssize_t got = read(pipefd[0], out + *length, capacity - *length);
        if (got < 0 && errno == EINTR) {
            continue;
        }
        if (got <= 0) {
            break; /* the provider closed its output */
        }
        *length += (size_t)got;
    }
    close(pipefd[0]);
    if (result != RVD_RUN_OK) {
        kill(pid, SIGKILL);
    }
    int status;
    long long wait_until = result == RVD_RUN_OK ? deadline : now_ms() + 1000;
    for (;;) {
        pid_t done = waitpid(pid, &status, WNOHANG);
        if (done == pid) {
            break;
        }
        if (now_ms() >= wait_until) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            if (result == RVD_RUN_OK) {
                result = RVD_RUN_TIMED_OUT;
            }
            break;
        }
        struct timespec tick = {0, 5 * 1000 * 1000};
        nanosleep(&tick, NULL);
    }
    if (result == RVD_RUN_OK) {
        *exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 0);
    }
    if (*length < capacity) {
        out[*length] = '\0';
    }
    return result;
}

int rvd_run_quietly(char *const argv[], int timeout_ms, int *exit_code)
{
    *exit_code = -1;
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    char **env = provider_environment();
    pid_t pid;
    int spawned = env != NULL ? posix_spawn(&pid, argv[0], &actions, NULL, argv, env) : ENOMEM;
    posix_spawn_file_actions_destroy(&actions);
    free(env);
    if (spawned != 0) {
        return RVD_RUN_NOT_STARTED;
    }
    long long deadline = now_ms() + timeout_ms;
    int status;
    for (;;) {
        pid_t done = waitpid(pid, &status, WNOHANG);
        if (done == pid) {
            break;
        }
        if (now_ms() >= deadline) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            return RVD_RUN_TIMED_OUT;
        }
        struct timespec tick = {0, 50 * 1000 * 1000};
        nanosleep(&tick, NULL);
    }
    *exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 0);
    return RVD_RUN_OK;
}

/* [a-z][a-z-]{0,31} */
int rvd_state_name(const char *text, size_t length)
{
    if (length == 0 || length > 32 || text[0] < 'a' || text[0] > 'z') {
        return 0;
    }
    for (size_t i = 1; i < length; i++) {
        if (!((text[i] >= 'a' && text[i] <= 'z') || text[i] == '-')) {
            return 0;
        }
    }
    return 1;
}

static void set_state(rvd_state *states, size_t count, const char *id, size_t id_length, const char *state,
                      size_t state_length)
{
    for (size_t i = 0; i < count; i++) {
        if (strlen(states[i].instance) == id_length && strncmp(states[i].instance, id, id_length) == 0) {
            if (states[i].conflict) {
                return;
            }
            if (states[i].state[0] == '\0') {
                memcpy(states[i].state, state, state_length);
                states[i].state[state_length] = '\0';
            } else if (strlen(states[i].state) != state_length || strncmp(states[i].state, state, state_length) != 0) {
                states[i].state[0] = '\0'; /* two different answers for one runtime: neither is trusted */
                states[i].conflict = 1;
            }
            return;
        }
    }
}

void rvd_podman_states(rvd_state *states, size_t count)
{
    if (count == 0) {
        return;
    }
    char *argv[16 + RVD_STATE_MAX];
    char filters[RVD_STATE_MAX][80];
    size_t n = 0;
    argv[n++] = "/usr/bin/podman";
    argv[n++] = "--remote=false";
    argv[n++] = "container";
    argv[n++] = "ps";
    argv[n++] = "--all";
    argv[n++] = "--no-trunc";
    argv[n++] = "--format";
    argv[n++] = "{{.ID}} {{.State}}";
    for (size_t i = 0; i < count && i < RVD_STATE_MAX; i++) {
        snprintf(filters[i], sizeof filters[i], "--filter=id=%s", states[i].instance);
        argv[n++] = filters[i];
    }
    argv[n] = NULL;
    static char out[256 * 1024 + 1];
    size_t length;
    int code;
    if (rvd_run(argv, 5000, out, sizeof out - 1, &length, &code) != RVD_RUN_OK || code != 0) {
        fprintf(stderr, "rainbow-virt-daemon: Podman could not list local workloads\n");
        return; /* this provider's states stay unknown */
    }
    out[length] = '\0';
    for (char *line = out; *line != '\0';) {
        char *end = strchr(line, '\n');
        size_t line_length = end ? (size_t)(end - line) : strlen(line);
        char *space = memchr(line, ' ', line_length);
        if (space != NULL) {
            const char *state = space + 1;
            size_t state_length = line_length - (size_t)(state - line);
            while (state_length > 0 && (state[state_length - 1] == ' ' || state[state_length - 1] == '\r')) {
                state_length--;
            }
            while (state_length > 0 && *state == ' ') {
                state++;
                state_length--;
            }
            if (rvd_state_name(state, state_length)) {
                set_state(states, count, line, (size_t)(space - line), state, state_length);
            }
        }
        line = end ? end + 1 : line + line_length;
    }
}

const char *rvd_domain_state_name(int state)
{
    switch (state) {
    case VIR_DOMAIN_RUNNING:
        return "running";
    case VIR_DOMAIN_BLOCKED:
        return "blocked";
    case VIR_DOMAIN_PAUSED:
        return "paused";
    case VIR_DOMAIN_SHUTDOWN:
        return "shutting-down";
    case VIR_DOMAIN_SHUTOFF:
        return "shutoff";
    case VIR_DOMAIN_CRASHED:
        return "crashed";
    case VIR_DOMAIN_PMSUSPENDED:
        return "suspended";
    default:
        return "unknown";
    }
}

static void quiet_errors(void *data, virErrorPtr error)
{
    (void)data;
    (void)error;
}

/* A read-only connection that really is `uri` and the QEMU driver, as the Kotlin scripts checked. */
static virConnectPtr open_checked(const char *uri)
{
    virSetErrorFunc(NULL, quiet_errors);
    virConnectPtr connection = virConnectOpenReadOnly(uri);
    if (connection == NULL) {
        return NULL;
    }
    const char *type = virConnectGetType(connection);
    char *actual = virConnectGetURI(connection);
    int ok = type != NULL && strcmp(type, "QEMU") == 0 && actual != NULL && strcmp(actual, uri) == 0;
    free(actual);
    if (!ok) {
        virConnectClose(connection);
        return NULL;
    }
    return connection;
}

void rvd_libvirt_states(const char *uri, rvd_state *states, size_t count)
{
    if (count == 0) {
        return;
    }
    virConnectPtr connection = open_checked(uri);
    if (connection == NULL) {
        fprintf(stderr, "rainbow-virt-daemon: libvirt %s is unavailable\n", uri);
        return;
    }
    for (size_t i = 0; i < count; i++) {
        virDomainPtr domain = virDomainLookupByUUIDString(connection, states[i].instance);
        if (domain == NULL) {
            continue; /* not defined: unknown, as a missing row was */
        }
        int state, reason;
        if (virDomainGetState(domain, &state, &reason, 0) == 0) {
            const char *name = rvd_domain_state_name(state);
            set_state(states, count, states[i].instance, strlen(states[i].instance), name, strlen(name));
        }
        virDomainFree(domain);
    }
    virConnectClose(connection);
}

int rvd_libvirt_domain_state(const char *uri, const char *uuid, char *state, size_t size, int *missing)
{
    *missing = 0;
    virConnectPtr connection = open_checked(uri);
    if (connection == NULL) {
        return -1;
    }
    virDomainPtr domain = virDomainLookupByUUIDString(connection, uuid);
    int result = -1;
    if (domain == NULL) {
        *missing = 1;
    } else {
        int value, reason;
        if (virDomainGetState(domain, &value, &reason, 0) == 0) {
            snprintf(state, size, "%s", rvd_domain_state_name(value));
            result = 0;
        }
        virDomainFree(domain);
    }
    virConnectClose(connection);
    return result;
}
