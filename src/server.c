#define _GNU_SOURCE

#include "rvd_server.h"

#include "rvd_caller.h"
#include "rvd_policy.h"
#include "rvd_reply.h"
#include "rvd_request.h"

#include <errno.h>
#include <stdio.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#define IO_TIMEOUT_MS 2000
#define REPLY_LIMIT (16 * 1024)

/* Reads one line (without its newline) of at most RVD_MAX_REQUEST bytes. Returns its length or -1. */
static int read_line(int fd, char *line)
{
    int length = 0;
    for (;;) {
        struct pollfd waiting = {.fd = fd, .events = POLLIN, .revents = 0};
        if (poll(&waiting, 1, IO_TIMEOUT_MS) <= 0) {
            return -1;
        }
        char c;
        ssize_t got = read(fd, &c, 1);
        if (got <= 0) {
            return -1;
        }
        if (c == '\n') {
            line[length] = '\0';
            return length;
        }
        if (length >= RVD_MAX_REQUEST) {
            return -1;
        }
        line[length++] = c;
    }
}

static int write_all(int fd, const char *data, size_t length)
{
    while (length > 0) {
        struct pollfd ready = {.fd = fd, .events = POLLOUT, .revents = 0};
        if (poll(&ready, 1, IO_TIMEOUT_MS) <= 0) {
            return -1;
        }
        ssize_t put = send(fd, data, length, MSG_NOSIGNAL);
        if (put < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        data += put;
        length -= (size_t)put;
    }
    return 0;
}

static int same_user(int fd)
{
    struct ucred peer;
    socklen_t size = sizeof peer;
    return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0 && peer.uid == geteuid();
}

static int error_reply(char *buf, size_t capacity)
{
    static const char text[] = "{\"error\":\"The request could not be read.\"}";
    if (capacity < sizeof text) {
        return 0;
    }
    memcpy(buf, text, sizeof text);
    return (int)sizeof text - 1;
}

static const char DENIED[] = "{\"error\":\"This caller is not allowed to do that.\"}";

static void answer(int fd, rvd_class klass, const rvd_caller *caller)
{
    char line[RVD_MAX_REQUEST + 1];
    char reply[REPLY_LIMIT + 2];
    rvd_request request;
    int length = read_line(fd, line);
    int body;
    if (length < 0 || rvd_parse_request(line, &request) != 0) {
        body = error_reply(reply, sizeof reply);
    } else {
        rvd_decision decision = rvd_decide(klass, request.command);
        char audit[160];
        if (rvd_audit_line(decision, caller, klass, request.command, audit, sizeof audit) > 0) {
            fprintf(stderr, "rainbow-virt-daemon: %s\n", audit);
        }
        if (decision == RVD_DENY) {
            memcpy(reply, DENIED, sizeof DENIED);
            body = (int)sizeof DENIED - 1;
        } else {
            body = rvd_reply(&request, reply, REPLY_LIMIT);
            if (body < 0) {
                body = error_reply(reply, sizeof reply);
            }
        }
    }
    reply[body] = '\n';
    write_all(fd, reply, (size_t)body + 1);
}

int rvd_serve(const char *path, int max_requests)
{
    struct sockaddr_un address;
    if (strlen(path) >= sizeof address.sun_path) {
        return -1;
    }
    int listener = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listener < 0) {
        return -1;
    }
    memset(&address, 0, sizeof address);
    address.sun_family = AF_UNIX;
    strcpy(address.sun_path, path);
    unlink(path);
    mode_t old = umask(0177);
    int bound = bind(listener, (struct sockaddr *)&address, sizeof address);
    umask(old);
    if (bound != 0 || listen(listener, 8) != 0) {
        close(listener);
        return -1;
    }
    int served = 0;
    while (max_requests <= 0 || served < max_requests) {
        int peer = accept(listener, NULL, NULL);
        if (peer < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        rvd_caller caller;
        if (same_user(peer) && rvd_caller_read(peer, &caller) == 0) {
            /* The trust list is empty until the package names the Environment Manager: every program is read only. */
            answer(peer, rvd_classify(&caller, NULL, 0), &caller);
        }
        close(peer);
        served++;
    }
    close(listener);
    unlink(path);
    return 0;
}
