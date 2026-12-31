#ifndef RVD_WORKERS_H
#define RVD_WORKERS_H

#include <stddef.h>
#include <stdint.h>

#include "rvd_caller.h"

/* Worker threads for the requests that may ask a provider (Podman, libvirt, the host probes), so the event loop never
 * waits on one. A finished request is handed back to the loop, which writes the reply to its connection. */

typedef struct rvd_work {
    uint64_t token;        /* the connection's token; the loop drops the reply if that connection is gone */
    int framed;            /* write the reply as a frame with `frame_id`, or as a line */
    uint32_t frame_id;
    rvd_class klass;
    int protocol;
    char command[512];
    size_t reply_limit;
    char *reply;           /* the reply, or NULL when it did not fit in `reply_limit` */
    size_t reply_length;
    struct rvd_work *next;
} rvd_work;

/* Starts the workers once. Returns the descriptor that becomes readable when work is done, or -1. */
int rvd_workers_start(void);

/* Queues `work` (the queue owns it). Returns 0, or -1 when every worker is busy and the queue is full. */
int rvd_workers_submit(rvd_work *work);

/* The finished work, oldest first, as a list the caller frees with rvd_work_free. Clears the readiness signal. */
rvd_work *rvd_workers_finished(void);

void rvd_work_free(rvd_work *work);

#endif
