#define _GNU_SOURCE

#include "rvd_events.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static rvd_event ring[RVD_EVENT_RING];
static uint64_t latest;
static int pipe_read = -1;
static int pipe_write = -1;

int rvd_events_init(void)
{
    pthread_mutex_lock(&lock);
    if (pipe_read < 0) {
        int fds[2];
        if (pipe2(fds, O_CLOEXEC | O_NONBLOCK) == 0) {
            pipe_read = fds[0];
            pipe_write = fds[1];
        }
    }
    int fd = pipe_read;
    pthread_mutex_unlock(&lock);
    return fd;
}

int rvd_events_fd(void)
{
    pthread_mutex_lock(&lock);
    int fd = pipe_read;
    pthread_mutex_unlock(&lock);
    return fd;
}

void rvd_events_publish(const rvd_event *event)
{
    pthread_mutex_lock(&lock);
    latest++;
    rvd_event *slot = &ring[latest % RVD_EVENT_RING];
    *slot = *event;
    slot->seq = latest;
    int fd = pipe_write;
    pthread_mutex_unlock(&lock);
    if (fd >= 0) {
        char byte = 1;
        /* A full pipe already means "something is waiting"; losing this byte loses nothing. */
        if (write(fd, &byte, 1) < 0 && errno != EAGAIN) {
            /* nothing else to do: the next event or the reader's own wake-up picks it up */
        }
    }
}

uint64_t rvd_events_latest(void)
{
    pthread_mutex_lock(&lock);
    uint64_t value = latest;
    pthread_mutex_unlock(&lock);
    return value;
}

size_t rvd_events_since(uint64_t since, rvd_event *out, size_t max, int *reset)
{
    size_t copied = 0;
    pthread_mutex_lock(&lock);
    uint64_t oldest = latest >= RVD_EVENT_RING ? latest - RVD_EVENT_RING + 1 : 1;
    *reset = since + 1 < oldest && latest > 0;
    uint64_t next = *reset ? oldest : since + 1;
    for (; next <= latest && copied < max; next++) {
        out[copied++] = ring[next % RVD_EVENT_RING];
    }
    pthread_mutex_unlock(&lock);
    return copied;
}

void rvd_events_clear_signal(void)
{
    int fd = rvd_events_fd();
    char sink[256];
    while (fd >= 0 && read(fd, sink, sizeof sink) > 0) {
    }
}

int rvd_json_escape(const char *text, char *buf, size_t capacity)
{
    size_t used = 0;
    for (const unsigned char *p = (const unsigned char *)text; *p != '\0'; p++) {
        char piece[8];
        size_t length;
        if (*p == '"' || *p == '\\') {
            piece[0] = '\\';
            piece[1] = (char)*p;
            length = 2;
        } else if (*p < 0x20 || *p == 0x7F) {
            length = (size_t)snprintf(piece, sizeof piece, "\\u%04x", *p);
        } else {
            piece[0] = (char)*p;
            length = 1;
        }
        if (used + length >= capacity) {
            return -1;
        }
        memcpy(buf + used, piece, length);
        used += length;
    }
    if (capacity == 0) {
        return -1;
    }
    buf[used] = '\0';
    return (int)used;
}

static const char *kind_word(rvd_event_kind kind)
{
    switch (kind) {
    case RVD_EV_CONNECTION:
        return "connection";
    case RVD_EV_DOMAIN_LIFECYCLE:
        return "domain-lifecycle";
    case RVD_EV_DOMAIN_REBOOT:
        return "domain-reboot";
    case RVD_EV_DEVICE_ADDED:
        return "device-added";
    case RVD_EV_DEVICE_REMOVED:
        return "device-removed";
    case RVD_EV_JOB:
        return "job";
    }
    return "unknown";
}

int rvd_event_json(const rvd_event *event, int full, char *buf, size_t capacity)
{
    if (!full && (event->kind == RVD_EV_DEVICE_ADDED || event->kind == RVD_EV_DEVICE_REMOVED || event->kind == RVD_EV_JOB)) {
        return 0;
    }
    if (event->kind == RVD_EV_JOB) {
        char title[sizeof event->name * 6];
        char step[sizeof event->step * 6];
        char target[sizeof event->target * 6];
        char why[sizeof event->reason * 6];
        if (rvd_json_escape(event->name, title, sizeof title) < 0 || rvd_json_escape(event->step, step, sizeof step) < 0 ||
            rvd_json_escape(event->target, target, sizeof target) < 0 ||
            rvd_json_escape(event->reason, why, sizeof why) < 0) {
            return -1;
        }
        int n = snprintf(buf, capacity,
                         "{\"event\":\"job\",\"seq\":%llu,\"job\":%llu,\"title\":\"%s\",\"target\":\"%s\",\"state\":\"%s\","
                         "\"progress\":%d,\"step\":\"%s\",\"reason\":\"%s\"}",
                         (unsigned long long)event->seq, (unsigned long long)event->job, title, target, event->state,
                         event->progress, step, why);
        return n < 0 || (size_t)n >= capacity ? -1 : n;
    }
    char connection[sizeof event->connection * 6];
    char name[sizeof event->name * 6];
    char device[sizeof event->device * 6];
    char reason[sizeof event->reason * 6];
    char state[sizeof event->state * 6];
    if (rvd_json_escape(event->connection, connection, sizeof connection) < 0 ||
        rvd_json_escape(event->name, name, sizeof name) < 0 || rvd_json_escape(event->device, device, sizeof device) < 0 ||
        rvd_json_escape(event->reason, reason, sizeof reason) < 0 || rvd_json_escape(event->state, state, sizeof state) < 0) {
        return -1;
    }
    int n;
    if (event->kind == RVD_EV_CONNECTION) {
        n = snprintf(buf, capacity, "{\"event\":\"connection\",\"seq\":%llu,\"connection\":\"%s\",\"state\":\"%s\",\"reason\":\"%s\"}",
                     (unsigned long long)event->seq, connection, state, reason);
    } else {
        n = snprintf(buf, capacity,
                     "{\"event\":\"%s\",\"seq\":%llu,\"connection\":\"%s\",\"uuid\":\"%s\",\"name\":\"%s\",\"state\":\"%s\","
                     "\"detail\":%d%s%s%s}",
                     kind_word(event->kind), (unsigned long long)event->seq, connection, event->uuid, name, state,
                     event->detail, device[0] ? ",\"device\":\"" : "", device, device[0] ? "\"" : "");
    }
    return n < 0 || (size_t)n >= capacity ? -1 : n;
}
