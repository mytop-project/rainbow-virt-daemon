#define _GNU_SOURCE

#include "rvd_libvirt.h"

#include "rvd_events.h"

#include <libvirt/virterror.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>

typedef enum { STATE_CONNECTING, STATE_CONNECTED, STATE_DISCONNECTED } conn_state;

typedef struct {
    char uri[64];
    virConnectPtr conn;
    conn_state state;
    char reason[160];
    unsigned long library_version;
    unsigned long hypervisor_version;
    int callbacks[4];
    int closed;     /* set by libvirt's close callback; handled on the next tick */
    int retry_in;   /* ticks until the next attempt */
    int backoff;    /* seconds between attempts, doubling to 60 */
} entry;

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static entry entries[RVD_LIBVIRT_MAX];
static size_t entry_count;
static pthread_t loop_thread;
static int running;
static int stopping;
static int tick_timer = -1;

int rvd_libvirt_uri_allowed(const char *uri)
{
    return strcmp(uri, "qemu:///session") == 0 || strcmp(uri, "qemu:///system") == 0 || strcmp(uri, "test:///default") == 0;
}

/* Copies a NUL-terminated string into a fixed field, cutting it at the field's size. */
static void copy_text(char *field, size_t size, const char *text)
{
    size_t length = strnlen(text, size - 1);
    memcpy(field, text, length);
    field[length] = '\0';
}

static void quiet(void *opaque, virErrorPtr error)
{
    (void)opaque;
    (void)error; /* errors are read where they happen, as plain words, never printed by libvirt itself */
}

static void last_error(char *out, size_t capacity)
{
    const char *message = virGetLastErrorMessage();
    snprintf(out, capacity, "%s", message ? message : "libvirt gave no reason");
}

static void publish_connection(const entry *e, const char *state)
{
    rvd_event event;
    memset(&event, 0, sizeof event);
    event.kind = RVD_EV_CONNECTION;
    copy_text(event.connection, sizeof event.connection, e->uri);
    copy_text(event.state, sizeof event.state, state);
    copy_text(event.reason, sizeof event.reason, e->reason);
    rvd_events_publish(&event);
}

static void fill_domain(rvd_event *event, virConnectPtr conn, virDomainPtr dom)
{
    (void)conn;
    for (size_t i = 0; i < entry_count && i < RVD_LIBVIRT_MAX; i++) {
        if (entries[i].conn == conn) {
            copy_text(event->connection, sizeof event->connection, entries[i].uri);
        }
    }
    if (virDomainGetUUIDString(dom, event->uuid) != 0) {
        event->uuid[0] = '\0';
    }
    const char *name = virDomainGetName(dom);
    copy_text(event->name, sizeof event->name, name ? name : "");
}

static const char *lifecycle_word(int kind)
{
    switch (kind) {
    case VIR_DOMAIN_EVENT_DEFINED:
        return "defined";
    case VIR_DOMAIN_EVENT_UNDEFINED:
        return "undefined";
    case VIR_DOMAIN_EVENT_STARTED:
        return "started";
    case VIR_DOMAIN_EVENT_SUSPENDED:
        return "suspended";
    case VIR_DOMAIN_EVENT_RESUMED:
        return "resumed";
    case VIR_DOMAIN_EVENT_STOPPED:
        return "stopped";
    case VIR_DOMAIN_EVENT_SHUTDOWN:
        return "shutdown";
    case VIR_DOMAIN_EVENT_PMSUSPENDED:
        return "pmsuspended";
    case VIR_DOMAIN_EVENT_CRASHED:
        return "crashed";
    default:
        return "other";
    }
}

/* The callbacks below run on the event loop thread, outside the table lock; each takes it only to read the URI. */

static int on_lifecycle(virConnectPtr conn, virDomainPtr dom, int kind, int detail, void *opaque)
{
    (void)opaque;
    rvd_event event;
    memset(&event, 0, sizeof event);
    event.kind = RVD_EV_DOMAIN_LIFECYCLE;
    pthread_mutex_lock(&lock);
    fill_domain(&event, conn, dom);
    pthread_mutex_unlock(&lock);
    copy_text(event.state, sizeof event.state, lifecycle_word(kind));
    event.detail = detail;
    rvd_events_publish(&event);
    return 0;
}

static void on_reboot(virConnectPtr conn, virDomainPtr dom, void *opaque)
{
    (void)opaque;
    rvd_event event;
    memset(&event, 0, sizeof event);
    event.kind = RVD_EV_DOMAIN_REBOOT;
    pthread_mutex_lock(&lock);
    fill_domain(&event, conn, dom);
    pthread_mutex_unlock(&lock);
    rvd_events_publish(&event);
}

static void on_device(virConnectPtr conn, virDomainPtr dom, const char *alias, rvd_event_kind kind)
{
    rvd_event event;
    memset(&event, 0, sizeof event);
    event.kind = kind;
    pthread_mutex_lock(&lock);
    fill_domain(&event, conn, dom);
    pthread_mutex_unlock(&lock);
    copy_text(event.device, sizeof event.device, alias ? alias : "");
    rvd_events_publish(&event);
}

static void on_device_added(virConnectPtr conn, virDomainPtr dom, const char *alias, void *opaque)
{
    (void)opaque;
    on_device(conn, dom, alias, RVD_EV_DEVICE_ADDED);
}

static void on_device_removed(virConnectPtr conn, virDomainPtr dom, const char *alias, void *opaque)
{
    (void)opaque;
    on_device(conn, dom, alias, RVD_EV_DEVICE_REMOVED);
}

static void on_close(virConnectPtr conn, int reason, void *opaque)
{
    (void)conn;
    entry *e = opaque;
    pthread_mutex_lock(&lock);
    e->closed = 1;
    snprintf(e->reason, sizeof e->reason, "%s",
             reason == VIR_CONNECT_CLOSE_REASON_KEEPALIVE ? "The connection stopped answering (keep-alive timed out)."
             : reason == VIR_CONNECT_CLOSE_REASON_EOF     ? "libvirt closed the connection."
                                                          : "The connection to libvirt was lost.");
    pthread_mutex_unlock(&lock);
}

/* Called with the lock held. The lock is released while libvirt opens the connection (that can take seconds, for example
 * while the session daemon starts), so the socket loop never waits for it. Only the event loop thread, or start before
 * that thread exists, opens connections, so nothing else changes this entry meanwhile. */
static void try_open(entry *e)
{
    char uri[sizeof e->uri];
    memcpy(uri, e->uri, sizeof uri);
    pthread_mutex_unlock(&lock);
    virConnectPtr conn = virConnectOpen(uri);
    char failure[sizeof e->reason] = "";
    if (conn == NULL) {
        last_error(failure, sizeof failure);
    }
    pthread_mutex_lock(&lock);
    if (conn == NULL) {
        int was = e->state;
        e->state = STATE_DISCONNECTED;
        memcpy(e->reason, failure, sizeof e->reason);
        e->retry_in = e->backoff;
        e->backoff = e->backoff >= 30 ? 60 : e->backoff * 2;
        if (was != STATE_DISCONNECTED) {
            publish_connection(e, "disconnected");
        }
        return;
    }
    e->conn = conn;
    e->closed = 0;
    e->reason[0] = '\0';
    e->backoff = 1;
    if (virConnectGetLibVersion(conn, &e->library_version) != 0) {
        e->library_version = 0;
    }
    if (virConnectGetVersion(conn, &e->hypervisor_version) != 0) {
        e->hypervisor_version = 0;
    }
    /* The test driver has no keep-alive; for real connections a dead peer is noticed within about 15 seconds. */
    virConnectSetKeepAlive(conn, 5, 3);
    virConnectRegisterCloseCallback(conn, on_close, e, NULL);
    e->callbacks[0] = virConnectDomainEventRegisterAny(conn, NULL, VIR_DOMAIN_EVENT_ID_LIFECYCLE,
                                                       VIR_DOMAIN_EVENT_CALLBACK(on_lifecycle), NULL, NULL);
    e->callbacks[1] = virConnectDomainEventRegisterAny(conn, NULL, VIR_DOMAIN_EVENT_ID_REBOOT,
                                                       VIR_DOMAIN_EVENT_CALLBACK(on_reboot), NULL, NULL);
    e->callbacks[2] = virConnectDomainEventRegisterAny(conn, NULL, VIR_DOMAIN_EVENT_ID_DEVICE_ADDED,
                                                       VIR_DOMAIN_EVENT_CALLBACK(on_device_added), NULL, NULL);
    e->callbacks[3] = virConnectDomainEventRegisterAny(conn, NULL, VIR_DOMAIN_EVENT_ID_DEVICE_REMOVED,
                                                       VIR_DOMAIN_EVENT_CALLBACK(on_device_removed), NULL, NULL);
    e->state = STATE_CONNECTED;
    publish_connection(e, "connected");
}

/* Called with the lock held. */
static void close_entry(entry *e)
{
    if (e->conn == NULL) {
        return;
    }
    for (int i = 0; i < 4; i++) {
        if (e->callbacks[i] >= 0) {
            virConnectDomainEventDeregisterAny(e->conn, e->callbacks[i]);
        }
        e->callbacks[i] = -1;
    }
    virConnectUnregisterCloseCallback(e->conn, on_close);
    virConnectClose(e->conn);
    e->conn = NULL;
}

/* Once a second on the event loop thread: notice lost connections and retry closed ones. */
static void tick(int timer, void *opaque)
{
    (void)timer;
    (void)opaque;
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < entry_count && i < RVD_LIBVIRT_MAX; i++) {
        entry *e = &entries[i];
        if (e->closed && e->conn != NULL) {
            close_entry(e);
            e->state = STATE_DISCONNECTED;
            e->retry_in = 1;
            publish_connection(e, "disconnected");
        }
        if (e->conn == NULL && !stopping && --e->retry_in <= 0) {
            try_open(e);
        }
    }
    pthread_mutex_unlock(&lock);
}

static void *run_loop(void *unused)
{
    (void)unused;
    for (;;) {
        pthread_mutex_lock(&lock);
        int stop = stopping;
        pthread_mutex_unlock(&lock);
        if (stop || virEventRunDefaultImpl() < 0) {
            break;
        }
    }
    return NULL;
}

int rvd_libvirt_start(const char *const *uris, size_t count)
{
    if (count > RVD_LIBVIRT_MAX || running) {
        return -1;
    }
    for (size_t i = 0; i < count; i++) {
        if (!rvd_libvirt_uri_allowed(uris[i])) {
            return -1;
        }
    }
    virSetErrorFunc(NULL, quiet);
    if (virInitialize() != 0 || virEventRegisterDefaultImpl() != 0) {
        return -1;
    }
    pthread_mutex_lock(&lock);
    entry_count = count;
    for (size_t i = 0; i < count; i++) {
        memset(&entries[i], 0, sizeof entries[i]);
        copy_text(entries[i].uri, sizeof entries[i].uri, uris[i]);
        entries[i].state = STATE_CONNECTING;
        entries[i].backoff = 1;
        for (int k = 0; k < 4; k++) {
            entries[i].callbacks[k] = -1;
        }
    }
    /* Connections open on the first tick, on the event loop thread, so the socket is up at once even when libvirt is slow
     * or missing. */
    tick_timer = virEventAddTimeout(1000, tick, NULL, NULL);
    pthread_mutex_unlock(&lock);
    if (tick_timer < 0 || pthread_create(&loop_thread, NULL, run_loop, NULL) != 0) {
        return -1;
    }
    running = 1;
    return 0;
}

void rvd_libvirt_stop(void)
{
    if (!running) {
        return;
    }
    pthread_mutex_lock(&lock);
    stopping = 1;
    pthread_mutex_unlock(&lock);
    /* The tick wakes the loop within a second, and the loop then sees `stopping`. */
    virEventUpdateTimeout(tick_timer, 0);
    pthread_join(loop_thread, NULL);
    virEventRemoveTimeout(tick_timer);
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < entry_count && i < RVD_LIBVIRT_MAX; i++) {
        close_entry(&entries[i]);
    }
    entry_count = 0;
    pthread_mutex_unlock(&lock);
    running = 0;
}

static const char *state_word(conn_state state)
{
    return state == STATE_CONNECTED ? "connected" : state == STATE_CONNECTING ? "connecting" : "disconnected";
}

int rvd_libvirt_describe(char *buf, size_t capacity)
{
    size_t used = 0;
    int n = snprintf(buf, capacity, "{\"connections\":[");
    if (n < 0 || (size_t)n >= capacity) {
        return -1;
    }
    used = (size_t)n;
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < entry_count && i < RVD_LIBVIRT_MAX; i++) {
        const entry *e = &entries[i];
        char reason[sizeof e->reason * 6];
        if (rvd_json_escape(e->reason, reason, sizeof reason) < 0) {
            reason[0] = '\0';
        }
        n = snprintf(buf + used, capacity - used,
                     "%s{\"uri\":\"%s\",\"state\":\"%s\",\"libraryVersion\":%lu,\"hypervisorVersion\":%lu,\"reason\":\"%s\"}",
                     i ? "," : "", e->uri, state_word(e->state), e->state == STATE_CONNECTED ? e->library_version : 0UL,
                     e->state == STATE_CONNECTED ? e->hypervisor_version : 0UL,
                     e->state == STATE_CONNECTED ? "" : reason);
        if (n < 0 || (size_t)n >= capacity - used) {
            pthread_mutex_unlock(&lock);
            return -1;
        }
        used += (size_t)n;
    }
    pthread_mutex_unlock(&lock);
    n = snprintf(buf + used, capacity - used, "]}");
    if (n < 0 || (size_t)n >= capacity - used) {
        return -1;
    }
    return (int)(used + (size_t)n);
}

virConnectPtr rvd_libvirt_connection(const char *uri)
{
    virConnectPtr found = NULL;
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < entry_count && i < RVD_LIBVIRT_MAX; i++) {
        if (strcmp(entries[i].uri, uri) == 0 && entries[i].conn != NULL && !entries[i].closed) {
            found = entries[i].conn;
            virConnectRef(found);
        }
    }
    pthread_mutex_unlock(&lock);
    return found;
}
