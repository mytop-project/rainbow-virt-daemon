#define _GNU_SOURCE

#include "rvd_workers.h"
#include "rvd_reply.h"

#include <errno.h>
#include <libvirt/libvirt.h>
#include <libxml/parser.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

/* Eight workers, as many as the Kotlin daemon's lifecycle, preview and overview slots together, and a short queue. */
#define WORKERS 8
#define QUEUE_LIMIT 32

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t wake = PTHREAD_COND_INITIALIZER;
static rvd_work *queue_head, *queue_tail, *done_head, *done_tail;
static size_t queued;
static int signal_fd = -1;
static pthread_once_t once = PTHREAD_ONCE_INIT;

static void run(rvd_work *work)
{
    rvd_request request = {work->protocol, work->command};
    /* A display capture, and a VM definition, are asked once, into a buffer of the whole limit: growing the buffer would
     * capture again, or create the disks again. */
    int capture = strncmp(work->command, "compartment-display ", 20) == 0 ||
                  (strncmp(work->command, "@proto=", 7) == 0 && strstr(work->command, " compartment-display ") != NULL) ||
                  strncmp(work->command, "vm-define ", 10) == 0;
    size_t first = capture ? work->reply_limit : 64 * 1024;
    for (size_t capacity = first; capacity <= work->reply_limit; capacity *= 2) {
        char *reply = malloc(capacity);
        if (reply == NULL) {
            break;
        }
        int length = rvd_reply(&request, work->klass, reply, capacity);
        if (length >= 0) {
            work->reply = reply;
            work->reply_length = (size_t)length;
            return;
        }
        free(reply);
    }
}

static void *worker(void *unused)
{
    (void)unused;
    for (;;) {
        pthread_mutex_lock(&lock);
        while (queue_head == NULL) {
            pthread_cond_wait(&wake, &lock);
        }
        rvd_work *work = queue_head;
        queue_head = work->next;
        if (queue_head == NULL) {
            queue_tail = NULL;
        }
        queued--;
        pthread_mutex_unlock(&lock);

        work->next = NULL;
        run(work);

        pthread_mutex_lock(&lock);
        if (done_tail) {
            done_tail->next = work;
        } else {
            done_head = work;
        }
        done_tail = work;
        pthread_mutex_unlock(&lock);
        uint64_t one = 1;
        ssize_t written = write(signal_fd, &one, sizeof one);
        (void)written;
    }
    return NULL;
}

static void start(void)
{
    /* Both libraries are used from several threads: they are set up once, before any worker runs. */
    virInitialize();
    xmlInitParser();
    signal_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (signal_fd < 0) {
        return;
    }
    pthread_attr_t attributes;
    pthread_attr_init(&attributes);
    pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED);
    for (int i = 0; i < WORKERS; i++) {
        pthread_t thread;
        pthread_create(&thread, &attributes, worker, NULL);
    }
    pthread_attr_destroy(&attributes);
}

int rvd_workers_start(void)
{
    pthread_once(&once, start);
    return signal_fd;
}

int rvd_workers_submit(rvd_work *work)
{
    pthread_mutex_lock(&lock);
    if (queued >= QUEUE_LIMIT) {
        pthread_mutex_unlock(&lock);
        return -1;
    }
    work->next = NULL;
    if (queue_tail) {
        queue_tail->next = work;
    } else {
        queue_head = work;
    }
    queue_tail = work;
    queued++;
    pthread_cond_signal(&wake);
    pthread_mutex_unlock(&lock);
    return 0;
}

rvd_work *rvd_workers_finished(void)
{
    uint64_t count;
    while (read(signal_fd, &count, sizeof count) > 0) {
    }
    pthread_mutex_lock(&lock);
    rvd_work *list = done_head;
    done_head = done_tail = NULL;
    pthread_mutex_unlock(&lock);
    return list;
}

void rvd_work_free(rvd_work *work)
{
    if (work != NULL) {
        free(work->reply);
        free(work);
    }
}
