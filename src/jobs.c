#define _GNU_SOURCE

#include "rvd_jobs.h"

#include "rvd_events.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

typedef struct {
    uint64_t id;
    rvd_job_state state;
    char title[128];
    char target[64];
    char step[96];
    char reason[160];
    char result[1024];
    int progress;
    rvd_job_cancel_fn cancel;
    void *context;
    int cancel_asked;
    int64_t started;
    int64_t updated;
} job;

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static job table[RVD_JOBS_MAX];
static size_t used;
static uint64_t next_id = 1;

static int64_t wall_seconds(void)
{
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return (int64_t)t.tv_sec;
}

static void copy_text(char *field, size_t size, const char *text)
{
    size_t length = text ? strnlen(text, size - 1) : 0;
    if (length) {
        memcpy(field, text, length);
    }
    field[length] = '\0';
}

static const char *state_word(rvd_job_state state)
{
    switch (state) {
    case RVD_JOB_RUNNING:
        return "running";
    case RVD_JOB_SUCCEEDED:
        return "succeeded";
    case RVD_JOB_FAILED:
        return "failed";
    case RVD_JOB_CANCELLED:
        return "cancelled";
    }
    return "unknown";
}

/* Called with the lock held. */
static void publish(const job *j)
{
    rvd_event event;
    memset(&event, 0, sizeof event);
    event.kind = RVD_EV_JOB;
    event.job = j->id;
    event.progress = j->progress;
    copy_text(event.name, sizeof event.name, j->title);
    copy_text(event.target, sizeof event.target, j->target);
    copy_text(event.step, sizeof event.step, j->step);
    copy_text(event.reason, sizeof event.reason, j->reason);
    copy_text(event.state, sizeof event.state, state_word(j->state));
    rvd_events_publish(&event);
}

static job *find(uint64_t id)
{
    for (size_t i = 0; i < used && i < RVD_JOBS_MAX; i++) {
        if (table[i].id == id) {
            return &table[i];
        }
    }
    return NULL;
}

uint64_t rvd_job_start(const char *title, const char *target, rvd_job_cancel_fn cancel, void *context)
{
    pthread_mutex_lock(&lock);
    if (used == RVD_JOBS_MAX) {
        /* Forget the oldest finished job; when every job is still running there is no room. */
        size_t oldest = RVD_JOBS_MAX;
        for (size_t i = 0; i < used; i++) {
            if (table[i].state != RVD_JOB_RUNNING && (oldest == RVD_JOBS_MAX || table[i].id < table[oldest].id)) {
                oldest = i;
            }
        }
        if (oldest == RVD_JOBS_MAX) {
            pthread_mutex_unlock(&lock);
            return 0;
        }
        table[oldest] = table[used - 1];
        used--;
    }
    job *j = &table[used++];
    memset(j, 0, sizeof *j);
    j->id = next_id++;
    j->state = RVD_JOB_RUNNING;
    j->progress = -1;
    copy_text(j->title, sizeof j->title, title);
    copy_text(j->target, sizeof j->target, target);
    j->cancel = cancel;
    j->context = context;
    j->started = j->updated = wall_seconds();
    publish(j);
    uint64_t id = j->id;
    pthread_mutex_unlock(&lock);
    return id;
}

void rvd_job_progress(uint64_t id, int percent, const char *step)
{
    pthread_mutex_lock(&lock);
    job *j = find(id);
    if (j != NULL && j->state == RVD_JOB_RUNNING) {
        j->progress = percent < -1 ? -1 : percent > 100 ? 100 : percent;
        copy_text(j->step, sizeof j->step, step);
        j->updated = wall_seconds();
        publish(j);
    }
    pthread_mutex_unlock(&lock);
}

void rvd_job_finish(uint64_t id, rvd_job_state state, const char *result, const char *reason)
{
    pthread_mutex_lock(&lock);
    job *j = find(id);
    if (j != NULL && j->state == RVD_JOB_RUNNING && state != RVD_JOB_RUNNING) {
        j->state = state;
        if (state == RVD_JOB_SUCCEEDED) {
            j->progress = 100;
        }
        copy_text(j->result, sizeof j->result, result);
        copy_text(j->reason, sizeof j->reason, reason);
        j->step[0] = '\0';
        j->updated = wall_seconds();
        publish(j);
    }
    pthread_mutex_unlock(&lock);
}

int rvd_job_cancel(uint64_t id)
{
    pthread_mutex_lock(&lock);
    job *j = find(id);
    if (j == NULL || j->state != RVD_JOB_RUNNING) {
        pthread_mutex_unlock(&lock);
        return -1;
    }
    if (j->cancel == NULL) {
        pthread_mutex_unlock(&lock);
        return -2;
    }
    rvd_job_cancel_fn cancel = j->cancel;
    void *context = j->context;
    j->cancel_asked = 1;
    copy_text(j->step, sizeof j->step, "Stopping");
    publish(j);
    pthread_mutex_unlock(&lock);
    cancel(id, context); /* outside the lock: the job may report its end from inside */
    return 0;
}

/* Called with the lock held. */
static int render_one(const job *j, char *buf, size_t capacity)
{
    char title[sizeof j->title * 6];
    char target[sizeof j->target * 6];
    char step[sizeof j->step * 6];
    char reason[sizeof j->reason * 6];
    if (rvd_json_escape(j->title, title, sizeof title) < 0 || rvd_json_escape(j->target, target, sizeof target) < 0 ||
        rvd_json_escape(j->step, step, sizeof step) < 0 || rvd_json_escape(j->reason, reason, sizeof reason) < 0) {
        return -1;
    }
    int n = snprintf(buf, capacity,
                     "{\"id\":%llu,\"title\":\"%s\",\"target\":\"%s\",\"state\":\"%s\",\"progress\":%d,\"step\":\"%s\","
                     "\"cancellable\":%s,\"cancelAsked\":%s,\"started\":%lld,\"updated\":%lld,\"reason\":\"%s\",\"result\":%s}",
                     (unsigned long long)j->id, title, target, state_word(j->state), j->progress, step,
                     j->cancel && j->state == RVD_JOB_RUNNING ? "true" : "false", j->cancel_asked ? "true" : "false",
                     (long long)j->started, (long long)j->updated, reason, j->result[0] ? j->result : "null");
    return n < 0 || (size_t)n >= capacity ? -1 : n;
}

int rvd_jobs_render(uint64_t id, char *buf, size_t capacity)
{
    pthread_mutex_lock(&lock);
    if (id > 0) {
        job *j = find(id);
        int n = j ? render_one(j, buf, capacity) : -1;
        pthread_mutex_unlock(&lock);
        return n;
    }
    size_t at = 0;
    int n = snprintf(buf, capacity, "{\"jobs\":[");
    if (n < 0 || (size_t)n >= capacity) {
        pthread_mutex_unlock(&lock);
        return -1;
    }
    at = (size_t)n;
    /* Newest first: higher ids are newer. A short selection sort keeps the table itself unordered. */
    uint64_t below = UINT64_MAX;
    for (size_t k = 0; k < used; k++) {
        const job *best = NULL;
        for (size_t i = 0; i < used && i < RVD_JOBS_MAX; i++) {
            if (table[i].id < below && (best == NULL || table[i].id > best->id)) {
                best = &table[i];
            }
        }
        if (best == NULL) {
            break;
        }
        below = best->id;
        if (k > 0) {
            if (at + 1 >= capacity) {
                pthread_mutex_unlock(&lock);
                return -1;
            }
            buf[at++] = ',';
        }
        n = render_one(best, buf + at, capacity - at);
        if (n < 0) {
            pthread_mutex_unlock(&lock);
            return -1;
        }
        at += (size_t)n;
    }
    pthread_mutex_unlock(&lock);
    n = snprintf(buf + at, capacity - at, "]}");
    return n < 0 || (size_t)n >= capacity - at ? -1 : (int)(at + (size_t)n);
}

void rvd_jobs_reset(void)
{
    pthread_mutex_lock(&lock);
    used = 0;
    next_id = 1;
    pthread_mutex_unlock(&lock);
}
