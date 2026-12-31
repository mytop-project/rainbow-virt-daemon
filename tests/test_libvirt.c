/* libvirt connections and events against libvirt's in-process test driver (test:///default), and the same events
 * pushed to a framed subscriber through the real socket loop. */
#define _GNU_SOURCE

#include "rvd_events.h"
#include "rvd_libvirt.h"
#include "rvd_request.h"
#include "rvd_server.h"

#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int failures;

static void check(int ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "failed: %s\n", what);
        failures++;
    }
}

static int64_t now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* Waits up to `ms` for an event of `kind` with `state` after `since`; returns its number or 0. */
static uint64_t wait_event(uint64_t since, rvd_event_kind kind, const char *state, int ms)
{
    int64_t until = now_ms() + ms;
    while (now_ms() < until) {
        rvd_event batch[16];
        int reset = 0;
        size_t got = rvd_events_since(since, batch, 16, &reset);
        for (size_t i = 0; i < got; i++) {
            since = batch[i].seq;
            if (batch[i].kind == kind && strcmp(batch[i].state, state) == 0) {
                return batch[i].seq;
            }
        }
        struct timespec tick = {0, 20 * 1000 * 1000};
        nanosleep(&tick, NULL);
    }
    return 0;
}

static void *serve(void *arg)
{
    rvd_serve_with(arg);
    return NULL;
}

static int read_exact(int fd, char *buf, size_t size)
{
    size_t got = 0;
    while (got < size) {
        struct pollfd ready = {fd, POLLIN, 0};
        if (poll(&ready, 1, 5000) != 1) {
            return -1;
        }
        ssize_t n = read(fd, buf + got, size - got);
        if (n <= 0) {
            return -1;
        }
        got += (size_t)n;
    }
    return 0;
}

static uint32_t get_u32(const char *at)
{
    const unsigned char *b = (const unsigned char *)at;
    return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | (uint32_t)b[3];
}

/* Reads one frame into `body` (NUL terminated); returns its id, or UINT32_MAX on failure. */
static uint32_t read_frame(int fd, char *body, size_t capacity)
{
    char header[8];
    if (read_exact(fd, header, 8) != 0) {
        return UINT32_MAX;
    }
    uint32_t length = get_u32(header);
    if (length + 1 > capacity || read_exact(fd, body, length) != 0) {
        return UINT32_MAX;
    }
    body[length] = '\0';
    return get_u32(header + 4);
}

int main(void)
{
    check(rvd_libvirt_uri_allowed("qemu:///session") && rvd_libvirt_uri_allowed("qemu:///system") &&
              rvd_libvirt_uri_allowed("test:///default"),
          "session, system and the test driver are allowed");
    check(!rvd_libvirt_uri_allowed("qemu+ssh://host/system") && !rvd_libvirt_uri_allowed("xen:///"),
          "other URIs are not opened yet");
    char text[4096];
    check(rvd_libvirt_describe(text, sizeof text) > 0 && strcmp(text, "{\"connections\":[]}") == 0,
          "nothing described before start");

    int events = rvd_events_init();
    const char *uris[] = {"test:///default"};
    check(rvd_libvirt_start(uris, 1) == 0, "the event loop starts");
    check(wait_event(0, RVD_EV_CONNECTION, "connected", 5000) != 0, "the test driver connects");
    check(rvd_libvirt_describe(text, sizeof text) > 0 && strstr(text, "\"uri\":\"test:///default\"") != NULL &&
              strstr(text, "\"state\":\"connected\"") != NULL,
          "the connection is described as connected");

    /* A framed subscriber on the real socket loop. */
    char path[108];
    snprintf(path, sizeof path, "/tmp/rvd-libvirt-%ld.sock", (long)getpid());
    rvd_serve_options options = {path, -1, 0, 0, NULL, 0, events, 0};
    pthread_t server;
    check(pthread_create(&server, NULL, serve, &options) == 0, "the server thread starts");
    int fd = -1;
    for (int i = 0; i < 250 && fd < 0; i++) {
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un address;
        memset(&address, 0, sizeof address);
        address.sun_family = AF_UNIX;
        strcpy(address.sun_path, path);
        if (connect(fd, (struct sockaddr *)&address, sizeof address) != 0) {
            close(fd);
            fd = -1;
            struct timespec tick = {0, 20 * 1000 * 1000};
            nanosleep(&tick, NULL);
        }
    }
    check(fd >= 0, "the subscriber connects");
    static const char request[] = "\0RV3\0\0\0\x09\0\0\0\x05subscribe";
    check(write(fd, request, sizeof request - 1) == (ssize_t)(sizeof request - 1), "subscribe is sent");
    char body[4096];
    check(read_frame(fd, body, sizeof body) == 5 && strstr(body, "\"subscribed\":true") != NULL, "subscribe is answered");

    /* Pause the test driver's domain: libvirt reports it, and the subscriber gets it pushed with id 0. */
    uint64_t before = rvd_events_latest();
    virConnectPtr conn = rvd_libvirt_connection("test:///default");
    check(conn != NULL, "a reference to the open connection");
    virDomainPtr dom = conn ? virDomainLookupByName(conn, "test") : NULL;
    check(dom != NULL && virDomainSuspend(dom) == 0, "the test domain pauses");
    check(wait_event(before, RVD_EV_DOMAIN_LIFECYCLE, "suspended", 5000) != 0, "the pause is in the journal");
    int pushed = 0;
    for (int i = 0; i < 8 && !pushed; i++) {
        uint32_t id = read_frame(fd, body, sizeof body);
        if (id == UINT32_MAX) {
            break;
        }
        pushed = id == 0 && strstr(body, "\"event\":\"domain-lifecycle\"") != NULL &&
                 strstr(body, "\"state\":\"suspended\"") != NULL && strstr(body, "\"name\":\"test\"") != NULL;
    }
    check(pushed, "the subscriber gets the pause as a pushed frame");
    if (dom) {
        virDomainResume(dom);
        virDomainFree(dom);
    }
    if (conn) {
        virConnectClose(conn);
    }
    close(fd);

    rvd_libvirt_stop();
    check(rvd_libvirt_connection("test:///default") == NULL, "nothing is open after stop");
    /* The server thread serves until the process ends; the test ends here. */
    unlink(path);
    return failures == 0 ? 0 : 1;
}
