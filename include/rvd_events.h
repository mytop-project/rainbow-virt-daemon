#ifndef RVD_EVENTS_H
#define RVD_EVENTS_H

#include <stddef.h>
#include <stdint.h>

/* The event journal: a bounded ring of what happened, numbered in order, written by provider threads and read by the
 * socket loop. A subscriber that falls further behind than the ring holds gets a reset and re-reads state. */
#define RVD_EVENT_RING 1024

typedef enum {
    RVD_EV_CONNECTION = 0,  /* a provider connection came up or went away */
    RVD_EV_DOMAIN_LIFECYCLE,
    RVD_EV_DOMAIN_REBOOT,
    RVD_EV_DEVICE_ADDED,
    RVD_EV_DEVICE_REMOVED,
    RVD_EV_JOB,             /* a job started, moved on or ended (trusted callers only) */
} rvd_event_kind;

typedef struct {
    uint64_t seq;           /* set by rvd_events_publish */
    rvd_event_kind kind;
    char connection[64];    /* the provider URI */
    char uuid[37];          /* empty for connection events */
    char name[128];         /* domain name, or empty */
    char state[24];         /* lifecycle word, "connected" / "disconnected", or empty */
    int detail;             /* libvirt's numeric detail for lifecycle events, else 0 */
    char device[64];        /* device alias for device events, else empty */
    char reason[160];       /* plain words for a disconnect or a failed job, else empty */
    uint64_t job;           /* job events: the job id */
    int progress;           /* job events: percent, or -1 when unknown */
    char step[96];          /* job events: what the job does now */
    char target[64];        /* job events: what it acts on */
} rvd_event;

/* Creates the wake-up pipe. Returns its read end (non-blocking), or -1. Safe to call once. */
int rvd_events_init(void);

/* The read end of the wake-up pipe, or -1 before init. */
int rvd_events_fd(void);

/* Thread safe. Copies `event`, gives it the next number and wakes the socket loop. */
void rvd_events_publish(const rvd_event *event);

/* The number of the newest event (0 when none yet). */
uint64_t rvd_events_latest(void);

/* Copies up to `max` events numbered above `since`, oldest first. Sets *reset to 1 when events after `since` have already
 * left the ring (the subscriber must re-read state), else 0. Returns the number copied. */
size_t rvd_events_since(uint64_t since, rvd_event *out, size_t max, int *reset);

/* Empties the wake-up pipe. */
void rvd_events_clear_signal(void);

/* Renders one event as a JSON object. `full` adds what only trusted callers see (device events and aliases). Returns the
 * length, 0 when this caller does not get this event, or -1 when it does not fit. */
int rvd_event_json(const rvd_event *event, int full, char *buf, size_t capacity);

/* Writes `text` as a JSON string body (without quotes) into `buf`. Returns the length, or -1 when it does not fit. */
int rvd_json_escape(const char *text, char *buf, size_t capacity);

#endif
