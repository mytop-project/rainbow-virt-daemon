#ifndef RVD_SERVER_H
#define RVD_SERVER_H

#include "rvd_caller.h"

#include <stddef.h>

typedef struct {
    const char *path;               /* socket path to create (mode 0600); NULL with listen_fd >= 0 */
    int listen_fd;                  /* an already listening socket (socket activation), or -1 */
    int max_requests;               /* stop after this many answered requests; 0 serves until the process ends */
    int idle_exit_seconds;          /* exit after this long with no connection; 0 never */
    const rvd_trust_rule *rules;    /* the trust list; NULL or 0 rules trusts nobody */
    size_t rule_count;
    int event_fd;                   /* the event journal's wake-up pipe (rvd_events_fd), or -1 for no subscriptions */
    int explain_trust;              /* log what the daemon saw of each caller the trust list did not match */
} rvd_serve_options;

/* Serves many connections at once in one poll loop, only for the same user. A connection is either one line request
 * (protocols 1 and 2) or, when it starts with RVD_FRAMED_PREAMBLE, any number of framed requests (protocol 3). Returns 0
 * after a clean stop, -1 when the socket cannot be set up. */
int rvd_serve_with(const rvd_serve_options *options);

/* rvd_serve_with on a new socket at `path`, no idle exit, no trust rules. */
int rvd_serve(const char *path, int max_requests);

/* The listening socket systemd passed this process (LISTEN_PID and LISTEN_FDS, first descriptor 3), or -1. */
int rvd_activation_fd(void);

#endif
