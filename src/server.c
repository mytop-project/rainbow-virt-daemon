#define _GNU_SOURCE

#include "rvd_server.h"
#include "rvd_compat.h"
#include "rvd_workers.h"

#include "rvd_audit.h"
#include "rvd_caller.h"
#include "rvd_events.h"
#include "rvd_policy.h"
#include "rvd_reply.h"
#include "rvd_request.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* A request has to arrive, and a reply has to leave, within this long of the last progress. */
#define IO_TIMEOUT_MS 2000
/* A framed connection may wait this long between requests. */
#define FRAMED_IDLE_MS 300000
/* Connections served at once. The listener is not polled while all are in use, so later callers wait in the backlog. */
#define MAX_CONNECTIONS 64
/* Large enough for the Kotlin display preview: an 8 MiB image in base64 with its reply (MAX_DISPLAY_REPLY_BYTES). */
#define LINE_REPLY_LIMIT (16 * 1024 * 1024)
#define FRAME_HEADER 8
/* A subscriber whose unsent output passes this gets no more events until it catches up (events wait in the journal;
 * if they leave it meanwhile the subscriber gets a reset). */
#define SUBSCRIBER_BACKLOG (1024 * 1024)
#define SUBSCRIBE_NEEDS_FRAMES "Subscriptions need the framed protocol (protocol 3)."

static const size_t LINE_LIMIT = RVD_MAX_REQUEST;
static const size_t PREAMBLE_SIZE = RVD_FRAMED_PREAMBLE_SIZE;
static const size_t FRAME_REQUEST_LIMIT = RVD_FRAME_MAX_REQUEST;
static const size_t FRAME_REPLY_LIMIT = RVD_FRAME_MAX_REPLY;

typedef enum { MODE_UNDECIDED, MODE_LINE, MODE_FRAMED } conn_mode;

typedef struct {
    int fd;
    conn_mode mode;
    rvd_caller caller;
    rvd_class klass;
    char *in;
    size_t in_used;
    size_t in_capacity;
    char *out;
    size_t out_used;
    size_t out_sent;
    int64_t deadline_ms;
    int close_after_write;
    int subscribed;
    uint64_t cursor; /* the last event number sent to this subscriber */
    uint64_t token;  /* names this connection to the workers */
    int pending;     /* a worker is answering its request; nothing more is read until it has */
} connection;

typedef struct {
    const rvd_serve_options *options;
    connection conns[MAX_CONNECTIONS];
    size_t count;
    int served;
    uint64_t next_token;
} server;

#define SERVICE_BUSY "The service is busy. Try again shortly."

static int64_t now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int same_user(int fd)
{
    struct ucred peer;
    socklen_t size = sizeof peer;
    return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0 && peer.uid == geteuid();
}

static void put_u32(char *at, uint32_t value)
{
    at[0] = (char)(value >> 24);
    at[1] = (char)(value >> 16);
    at[2] = (char)(value >> 8);
    at[3] = (char)value;
}

static uint32_t get_u32(const char *at)
{
    const unsigned char *b = (const unsigned char *)at;
    return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | (uint32_t)b[3];
}

static void drop(server *s, size_t index)
{
    connection *c = &s->conns[index];
    close(c->fd);
    free(c->in);
    free(c->out);
    s->conns[index] = s->conns[s->count - 1];
    s->count--;
}

/* Queues `length` bytes to send. Returns 0, or -1 when memory runs out (the connection is then closed). */
static int queue(connection *c, const char *data, size_t length)
{
    char *grown = realloc(c->out, c->out_used + length);
    if (grown == NULL) {
        return -1;
    }
    c->out = grown;
    memcpy(c->out + c->out_used, data, length);
    c->out_used += length;
    return 0;
}

static void audit(rvd_decision decision, const connection *c, const char *command)
{
    char line[160];
    if (rvd_audit_line(decision, &c->caller, c->klass, command, line, sizeof line) > 0) {
        fprintf(stderr, "rainbow-virt-daemon: %s\n", line);
    }
    rvd_audit_decision(decision, &c->caller, c->klass, command);
}

/* ----- line mode (protocols 1 and 2): one request, one reply, then the connection closes ----- */

static void line_reply(connection *c, const char *body, size_t length)
{
    if (queue(c, body, length) == 0) {
        queue(c, "\n", 1);
    }
    c->close_after_write = 1;
}

static void line_error(connection *c, const char *reason)
{
    char body[256];
    int length = snprintf(body, sizeof body, "{\"error\":\"%s\"}", reason);
    line_reply(c, body, (size_t)length);
}

/* Hands a request that may ask a provider to a worker. Returns 0, or -1 when every worker is busy. */
static int hand_off(connection *c, const rvd_request *request, int framed, uint32_t id, size_t limit)
{
    rvd_work *work = calloc(1, sizeof *work);
    if (work == NULL || strlen(request->command) >= sizeof work->command) {
        free(work);
        return -1;
    }
    work->token = c->token;
    work->framed = framed;
    work->frame_id = id;
    work->klass = c->klass;
    work->protocol = request->protocol;
    memcpy(work->command, request->command, strlen(request->command) + 1);
    work->reply_limit = limit;
    if (rvd_workers_submit(work) != 0) {
        free(work);
        return -1;
    }
    c->pending = 1;
    c->deadline_ms = INT64_MAX; /* the worker's provider calls carry their own time limits */
    return 0;
}

static void answer_line(server *s, connection *c, char *line)
{
    rvd_request request;
    s->served++;
    if (rvd_parse_request(line, &request) != 0) {
        /* Only a declaration can be malformed; the Kotlin daemon answered it this way. */
        line_reply(c, RVD_COMPAT_MALFORMED, strlen(RVD_COMPAT_MALFORMED));
        return;
    }
    rvd_decision decision = rvd_decide(c->klass, request.command);
    audit(decision, c, request.command);
    if (decision == RVD_DENY) {
        line_error(c, RVD_DENIED);
        return;
    }
    if (strncmp(request.command, "subscribe", 9) == 0 && (request.command[9] == '\0' || request.command[9] == ' ')) {
        line_error(c, SUBSCRIBE_NEEDS_FRAMES);
        return;
    }
    if (!rvd_reply_native(request.command)) {
        if (hand_off(c, &request, 0, 0, LINE_REPLY_LIMIT) != 0) {
            line_error(c, SERVICE_BUSY);
        }
        return;
    }
    /* Replies grow as needed. */
    for (size_t capacity = 64 * 1024; capacity <= LINE_REPLY_LIMIT; capacity *= 2) {
        char *reply = malloc(capacity);
        if (reply == NULL) {
            break;
        }
        int length = rvd_reply(&request, c->klass, reply, capacity);
        if (length >= 0) {
            line_reply(c, reply, (size_t)length);
            free(reply);
            return;
        }
        free(reply);
    }
    line_error(c, RVD_INVALID);
}

static int process_line(server *s, connection *c)
{
    size_t scan = c->in_used < LINE_LIMIT + 1 ? c->in_used : LINE_LIMIT + 1;
    for (size_t i = 0; i < scan; i++) {
        if (c->in[i] == '\0') {
            s->served++;
            line_error(c, RVD_INVALID);
            return 0;
        }
        if (c->in[i] == '\n') {
            c->in[i] = '\0';
            answer_line(s, c, c->in);
            return 0;
        }
    }
    if (c->in_used > LINE_LIMIT) {
        /* Longer than the limit: never answered as if it were shorter. The Kotlin daemon closed the connection without
         * a reply, and so does this one. */
        s->served++;
        return -1;
    }
    return 0;
}

/* ----- framed mode (protocol 3): length-prefixed requests and replies, many per connection ----- */

static int frame(connection *c, uint32_t id, const char *body, size_t length)
{
    char header[FRAME_HEADER];
    put_u32(header, (uint32_t)length);
    put_u32(header + 4, id);
    return queue(c, header, sizeof header) == 0 && queue(c, body, length) == 0 ? 0 : -1;
}

static int frame_error(connection *c, uint32_t id, const char *code, const char *reason)
{
    char body[320];
    int length = snprintf(body, sizeof body, "{\"error\":{\"code\":\"%s\",\"reason\":\"%s\"}}", code, reason);
    return frame(c, id, body, (size_t)length);
}

/* Queues the events this subscriber has not seen, up to its backlog limit. Returns 0, or -1 when memory runs out. */
static int push_events(connection *c)
{
    while (c->subscribed && c->out_used - c->out_sent < SUBSCRIBER_BACKLOG) {
        rvd_event batch[32];
        int reset = 0;
        size_t got = rvd_events_since(c->cursor, batch, sizeof batch / sizeof batch[0], &reset);
        if (reset) {
            char body[96];
            uint64_t latest = rvd_events_latest();
            int length = snprintf(body, sizeof body, "{\"event\":\"reset\",\"seq\":%llu}", (unsigned long long)latest);
            if (frame(c, 0, body, (size_t)length) != 0) {
                return -1;
            }
            c->cursor = latest; /* the subscriber re-reads state; nothing older is sent */
            continue;
        }
        if (got == 0) {
            break;
        }
        for (size_t i = 0; i < got; i++) {
            char body[2048];
            int length = rvd_event_json(&batch[i], c->klass == RVD_CLASS_SHELL, body, sizeof body);
            if (length > 0 && frame(c, 0, body, (size_t)length) != 0) {
                return -1;
            }
            c->cursor = batch[i].seq;
        }
    }
    return 0;
}

/* `subscribe [SINCE]`: the reply carries the newest event number; then every later event arrives as a frame with id 0.
 * With SINCE, events after it are sent first (or a reset, when they have left the journal). */
static int subscribe(server *s, connection *c, uint32_t id, const char *arguments)
{
    if (s->options->event_fd < 0) {
        return frame_error(c, id, "UNSUPPORTED_OPERATION", RVD_UNSUPPORTED);
    }
    uint64_t latest = rvd_events_latest();
    uint64_t cursor = latest;
    while (*arguments == ' ') {
        arguments++;
    }
    if (*arguments != '\0') {
        char *end;
        unsigned long long since = strtoull(arguments, &end, 10);
        if (*end != '\0' || arguments[0] == '-' || since > latest) {
            return frame_error(c, id, "INVALID_REQUEST", RVD_INVALID);
        }
        cursor = since;
    }
    char body[96];
    int length = snprintf(body, sizeof body, "{\"subscribed\":true,\"cursor\":%llu}", (unsigned long long)latest);
    if (frame(c, id, body, (size_t)length) != 0) {
        return -1;
    }
    c->subscribed = 1;
    c->cursor = cursor;
    return push_events(c);
}

static int answer_frame(server *s, connection *c, uint32_t id, char *body, size_t length)
{
    rvd_request request;
    s->served++;
    if (rvd_parse_framed(body, length, &request) != 0) {
        return frame_error(c, id, "INVALID_REQUEST", RVD_INVALID);
    }
    rvd_decision decision = rvd_decide(c->klass, request.command);
    audit(decision, c, request.command);
    if (decision == RVD_DENY) {
        return frame_error(c, id, "PERMISSION_DENIED", RVD_DENIED);
    }
    if (id == 0) {
        return frame_error(c, id, "INVALID_REQUEST", RVD_INVALID); /* id 0 is reserved for pushed events */
    }
    if (strncmp(request.command, "subscribe", 9) == 0 && (request.command[9] == '\0' || request.command[9] == ' ')) {
        return subscribe(s, c, id, request.command + 9);
    }
    if (!rvd_operation_known(request.command)) {
        return frame_error(c, id, "UNSUPPORTED_OPERATION", RVD_UNSUPPORTED);
    }
    if (!rvd_reply_native(request.command)) {
        return hand_off(c, &request, 1, id, FRAME_REPLY_LIMIT) == 0 ? 0 : frame_error(c, id, "BUSY", SERVICE_BUSY);
    }
    for (size_t capacity = 16 * 1024; capacity <= FRAME_REPLY_LIMIT; capacity *= 2) {
        char *reply = malloc(capacity);
        if (reply == NULL) {
            return -1;
        }
        int written = rvd_reply(&request, c->klass, reply, capacity);
        if (written >= 0) {
            int result = frame(c, id, reply, (size_t)written);
            free(reply);
            return result;
        }
        free(reply);
    }
    return frame_error(c, id, "REPLY_TOO_LARGE", "The reply is larger than the framed protocol allows.");
}

/* Answers one complete frame, if there is one and nothing is still waiting to be sent (one request at a time per
 * connection, so a client that does not read its replies cannot make the daemon buffer without limit). Returns 1 when
 * a frame was answered, 0 when more input is needed, -1 when the connection must close. */
static int process_frame(server *s, connection *c)
{
    if (c->pending || c->out_used > c->out_sent || c->in_used < FRAME_HEADER) {
        return 0;
    }
    uint32_t length = get_u32(c->in);
    uint32_t id = get_u32(c->in + 4);
    if ((size_t)length > FRAME_REQUEST_LIMIT) {
        s->served++;
        frame_error(c, id, "REQUEST_TOO_LARGE", "The request is larger than the framed protocol allows.");
        c->close_after_write = 1; /* the rest of the stream cannot be framed reliably any more */
        return -1;
    }
    if (c->in_used < FRAME_HEADER + (size_t)length) {
        return 0;
    }
    char *body = malloc((size_t)length + 1);
    if (body == NULL) {
        return -1;
    }
    memcpy(body, c->in + FRAME_HEADER, length);
    body[length] = '\0';
    int result = answer_frame(s, c, id, body, length);
    free(body);
    size_t consumed = FRAME_HEADER + (size_t)length;
    memmove(c->in, c->in + consumed, c->in_used - consumed);
    c->in_used -= consumed;
    return result < 0 ? -1 : 1;
}

/* ----- connection handling ----- */

/* Returns 0 to keep the connection, -1 to drop it. */
static int process_input(server *s, connection *c)
{
    if (c->mode == MODE_UNDECIDED && c->in_used > 0) {
        if (c->in[0] != '\0') {
            c->mode = MODE_LINE;
        } else {
            size_t have = c->in_used < PREAMBLE_SIZE ? c->in_used : PREAMBLE_SIZE;
            if (memcmp(c->in, RVD_FRAMED_PREAMBLE, have) != 0) {
                c->mode = MODE_LINE; /* a NUL that does not start the preamble is an invalid line */
            } else if (have < PREAMBLE_SIZE) {
                return 0;
            } else {
                c->mode = MODE_FRAMED;
                memmove(c->in, c->in + PREAMBLE_SIZE, c->in_used - PREAMBLE_SIZE);
                c->in_used -= PREAMBLE_SIZE;
            }
        }
    }
    if (c->mode == MODE_LINE && !c->close_after_write) {
        return process_line(s, c);
    } else if (c->mode == MODE_FRAMED && !c->close_after_write) {
        int result;
        while ((result = process_frame(s, c)) == 1) {
            if (s->options->max_requests > 0 && s->served >= s->options->max_requests) {
                c->close_after_write = 1;
                break;
            }
        }
        if (result < 0 && !c->close_after_write) {
            return -1;
        }
    }
    return 0;
}

static int read_input(connection *c)
{
    size_t limit = c->mode == MODE_FRAMED ? FRAME_HEADER + FRAME_REQUEST_LIMIT : LINE_LIMIT + 1 + PREAMBLE_SIZE;
    if (c->in_used >= limit) {
        return 0; /* a full buffer is processed before more is read */
    }
    if (c->in_capacity - c->in_used < 4096 && c->in_capacity < limit) {
        size_t capacity = c->in_capacity * 2 > limit ? limit : c->in_capacity * 2;
        char *grown = realloc(c->in, capacity);
        if (grown == NULL) {
            return -1;
        }
        c->in = grown;
        c->in_capacity = capacity;
    }
    ssize_t got = recv(c->fd, c->in + c->in_used, c->in_capacity - c->in_used, 0);
    if (got < 0) {
        return errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK ? 0 : -1;
    }
    if (got == 0) {
        return -1;
    }
    c->in_used += (size_t)got;
    return 0;
}

static int write_output(connection *c)
{
    while (c->out_sent < c->out_used) {
        ssize_t put = send(c->fd, c->out + c->out_sent, c->out_used - c->out_sent, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (put < 0) {
            return errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK ? 0 : -1;
        }
        c->out_sent += (size_t)put;
    }
    c->out_used = 0;
    c->out_sent = 0;
    return 0;
}

static void set_deadline(connection *c)
{
    if (c->pending) {
        c->deadline_ms = INT64_MAX; /* the worker's provider calls carry their own time limits */
        return;
    }
    int waiting_between_frames = c->mode == MODE_FRAMED && c->in_used == 0 && c->out_used == 0;
    if (waiting_between_frames && c->subscribed) {
        c->deadline_ms = INT64_MAX; /* a subscriber waits for events as long as it likes */
        return;
    }
    c->deadline_ms = now_ms() + (waiting_between_frames ? FRAMED_IDLE_MS : IO_TIMEOUT_MS);
}

static void accept_one(server *s, int listener)
{
    int fd = accept4(listener, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
    if (fd < 0) {
        return;
    }
    connection c;
    memset(&c, 0, sizeof c);
    c.fd = fd;
    if (!same_user(fd) || rvd_caller_read(fd, &c.caller) != 0) {
        close(fd);
        return;
    }
    c.klass = rvd_classify(&c.caller, s->options->rules, s->options->rules ? s->options->rule_count : 0);
    if (s->options->explain_trust && c.klass == RVD_CLASS_UNKNOWN) {
        fprintf(stderr, "rainbow-virt-daemon: untrusted caller pid=%d exe=%s cgroup=%s nondumpable=%d\n", c.caller.pid,
                c.caller.exe[0] ? c.caller.exe : "(unreadable)", c.caller.cgroup[0] ? c.caller.cgroup : "(unreadable)",
                c.caller.nondumpable);
    }
    c.in_capacity = 512;
    c.in = malloc(c.in_capacity);
    if (c.in == NULL) {
        close(fd);
        return;
    }
    c.mode = MODE_UNDECIDED;
    c.token = ++s->next_token;
    set_deadline(&c);
    s->conns[s->count++] = c;
}

static int open_listener(const rvd_serve_options *options)
{
    if (options->listen_fd >= 0) {
        int flags = fcntl(options->listen_fd, F_GETFL);
        if (flags < 0 || fcntl(options->listen_fd, F_SETFL, flags | O_NONBLOCK) != 0) {
            return -1;
        }
        return options->listen_fd;
    }
    struct sockaddr_un address;
    if (options->path == NULL || strlen(options->path) >= sizeof address.sun_path) {
        return -1;
    }
    int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (listener < 0) {
        return -1;
    }
    memset(&address, 0, sizeof address);
    address.sun_family = AF_UNIX;
    strcpy(address.sun_path, options->path);
    unlink(options->path);
    mode_t old = umask(0177);
    int bound = bind(listener, (struct sockaddr *)&address, sizeof address);
    umask(old);
    if (bound != 0 || listen(listener, 16) != 0) {
        close(listener);
        return -1;
    }
    return listener;
}

int rvd_activation_fd(void)
{
    const char *pid = getenv("LISTEN_PID");
    const char *fds = getenv("LISTEN_FDS");
    if (pid == NULL || fds == NULL) {
        return -1;
    }
    char *end;
    long owner = strtol(pid, &end, 10);
    if (*end != '\0' || owner != (long)getpid()) {
        return -1;
    }
    long count = strtol(fds, &end, 10);
    if (*end != '\0' || count != 1) {
        return -1; /* exactly one socket is expected; anything else is a unit file mistake */
    }
    struct stat info;
    if (fstat(3, &info) != 0 || !S_ISSOCK(info.st_mode)) {
        return -1;
    }
    unsetenv("LISTEN_PID");
    unsetenv("LISTEN_FDS");
    unsetenv("LISTEN_FDNAMES");
    return 3;
}

/* Writes each finished worker reply to its connection, if that connection is still open. */
static void deliver(server *s)
{
    rvd_work *list = rvd_workers_finished();
    while (list != NULL) {
        rvd_work *work = list;
        list = list->next;
        for (size_t i = 0; i < s->count; i++) {
            connection *c = &s->conns[i];
            if (c->token != work->token || !c->pending) {
                continue;
            }
            c->pending = 0;
            if (work->framed) {
                int written = work->reply != NULL
                                  ? frame(c, work->frame_id, work->reply, work->reply_length)
                                  : frame_error(c, work->frame_id, "REPLY_TOO_LARGE",
                                                "The reply is larger than the framed protocol allows.");
                if (written != 0) {
                    c->close_after_write = 1;
                }
            } else if (work->reply != NULL) {
                line_reply(c, work->reply, work->reply_length);
            } else {
                line_error(c, RVD_INVALID);
            }
            set_deadline(c);
            break;
        }
        rvd_work_free(work);
    }
}

int rvd_serve_with(const rvd_serve_options *options)
{
    int listener = open_listener(options);
    if (listener < 0) {
        return -1;
    }
    server *s = calloc(1, sizeof *s);
    if (s == NULL) {
        return -1;
    }
    s->options = options;
    int work_fd = rvd_workers_start();
    if (work_fd < 0) {
        free(s);
        return -1;
    }
    int64_t idle_since = now_ms();
    struct pollfd fds[MAX_CONNECTIONS + 3];

    for (;;) {
        int done = options->max_requests > 0 && s->served >= options->max_requests;
        if (done && s->count == 0) {
            break;
        }
        int64_t now = now_ms();
        int timeout = -1;
        size_t n = 0;
        int listening = !done && s->count < MAX_CONNECTIONS;
        if (listening) {
            fds[n++] = (struct pollfd){.fd = listener, .events = POLLIN, .revents = 0};
        }
        size_t work_slot = n;
        fds[n++] = (struct pollfd){.fd = work_fd, .events = POLLIN, .revents = 0};
        size_t event_slot = n;
        if (options->event_fd >= 0) {
            fds[n++] = (struct pollfd){.fd = options->event_fd, .events = POLLIN, .revents = 0};
        }
        for (size_t i = 0; i < s->count; i++) {
            connection *c = &s->conns[i];
            short events = c->pending ? 0 : c->out_used > c->out_sent ? POLLOUT : POLLIN;
            fds[n++] = (struct pollfd){.fd = c->fd, .events = events, .revents = 0};
            if (c->deadline_ms == INT64_MAX) {
                continue; /* a subscriber has no deadline */
            }
            int64_t left = c->deadline_ms - now;
            int ms = left < 0 ? 0 : left > FRAMED_IDLE_MS ? FRAMED_IDLE_MS : (int)left;
            if (timeout < 0 || ms < timeout) {
                timeout = ms;
            }
        }
        if (s->count == 0 && options->idle_exit_seconds > 0) {
            int64_t left = idle_since + (int64_t)options->idle_exit_seconds * 1000 - now;
            if (left <= 0) {
                break;
            }
            timeout = (int)left;
        }
        int ready = poll(fds, n, timeout);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (fds[work_slot].revents & POLLIN) {
            deliver(s);
        }
        size_t first = event_slot + (options->event_fd >= 0 ? 1 : 0);
        int events_ready = options->event_fd >= 0 && (fds[event_slot].revents & POLLIN);
        if (events_ready) {
            rvd_events_clear_signal();
        }
        /* Walk the connections from the end, so dropping one (which moves the last into its place) skips nothing. */
        for (size_t k = s->count; k-- > 0;) {
            connection *c = &s->conns[k];
            short revents = fds[first + k].revents;
            int keep = 1;
            if (revents & (POLLERR | POLLNVAL)) {
                keep = 0;
            } else if (revents & POLLOUT) {
                keep = write_output(c) == 0;
                if (keep && c->out_used == 0) {
                    if (c->close_after_write) {
                        keep = 0;
                    } else if (process_input(s, c) != 0) {
                        keep = 0; /* frames that arrived while the reply was being sent */
                    }
                }
                set_deadline(c);
            } else if (revents & (POLLIN | POLLHUP)) {
                keep = read_input(c) == 0 && process_input(s, c) == 0;
                set_deadline(c);
            } else if (now_ms() >= c->deadline_ms) {
                keep = 0; /* a stalled peer never holds the daemon up */
            }
            if (keep && c->subscribed && (events_ready || c->out_used == 0) && push_events(c) != 0) {
                keep = 0;
            }
            if (!keep) {
                drop(s, k);
            }
        }
        if (listening && (fds[0].revents & POLLIN)) {
            accept_one(s, listener);
        }
        if (s->count > 0) {
            idle_since = now_ms();
        }
    }
    for (size_t i = s->count; i-- > 0;) {
        drop(s, i);
    }
    free(s);
    if (options->listen_fd < 0) {
        close(listener);
        unlink(options->path);
    }
    return 0;
}

int rvd_serve(const char *path, int max_requests)
{
    rvd_serve_options options = {path, -1, max_requests, 0, NULL, 0, -1, 0};
    return rvd_serve_with(&options);
}
