#ifndef RVD_PROVIDERS_H
#define RVD_PROVIDERS_H

#include <stddef.h>

/* Asking the providers (rootless Podman through its command, libvirt through its C API) what state a workload is in. */

#define RVD_RUN_OK 0
#define RVD_RUN_FAILED (-1)
#define RVD_RUN_NOT_STARTED (-2)
#define RVD_RUN_TIMED_OUT (-3)
#define RVD_RUN_TOO_LONG (-4)

/* Runs `argv` (argv[0] an absolute path) with no shell, stdin from /dev/null, stderr inherited, and the daemon's
 * environment minus CONTAINER_HOST and CONTAINER_CONNECTION. Collects at most `capacity` bytes of its output and gives up
 * after `timeout_ms`, killing it. Returns RVD_RUN_OK with *exit_code set, or one of the failures. */
int rvd_run(char *const argv[], int timeout_ms, char *out, size_t capacity, size_t *length, int *exit_code);

/* Runs a long command whose output nobody reads (stdout and stderr to /dev/null), bounded only by time. */
int rvd_run_quietly(char *const argv[], int timeout_ms, int *exit_code);

/* A provider state name: [a-z][a-z-]{0,31}. */
int rvd_state_name(const char *text, size_t length);

#define RVD_STATE_MAX 128

typedef struct {
    char instance[65];
    char state[33]; /* empty when unknown */
    int conflict;
} rvd_state;

/* Fills in the states the provider reports; any it cannot confirm stay empty. */
void rvd_podman_states(rvd_state *states, size_t count);
void rvd_libvirt_states(const char *uri, rvd_state *states, size_t count);

/* libvirt's state number as the wire names it. */
const char *rvd_domain_state_name(int state);

/* The state of one domain on `uri`. Returns 0, or -1 with *missing set when the domain is not defined there. */
int rvd_libvirt_domain_state(const char *uri, const char *uuid, char *state, size_t size, int *missing);

#endif
