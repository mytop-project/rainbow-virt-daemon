#define _GNU_SOURCE

/* rainbow-virtd-identity (tracker #1037, J4f): the first piece of the system service Mech decided on Dec 19 (#1001,
 * Q-C29). A user's daemon cannot read the program of a caller that set itself not dumpable, which every trusted caller
 * must; a system service can. This helper answers one question, "which program, scope and dumpable state is the peer of
 * this socket", and only about peers of the same user as the one asking. It reads /proc and does nothing else, and it
 * logs every answer. When J23 moves the daemon into the system service, the daemon reads the same facts itself.
 *
 * A request is one byte with the connected socket passed as SCM_RIGHTS. The answer is "ok D\nEXE\nCGROUP\n" or
 * "no REASON\n" (rvd_caller.h). Usage: rainbow-virtd-identity (--socket-activated | --listen PATH) [--idle-exit SECONDS]
 */

#include "rvd_caller.h"
#include "rvd_server.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

static void answer(int connection, const char *text)
{
    size_t length = strlen(text), done = 0;
    while (done < length) {
        ssize_t n = send(connection, text + done, length - done, MSG_NOSIGNAL);
        if (n <= 0) {
            return;
        }
        done += (size_t)n;
    }
}

/* One received descriptor, or -1. Every other descriptor that came with the message is closed. */
static int receive_fd(int connection)
{
    char byte;
    struct iovec part = {&byte, 1};
    union {
        char buffer[CMSG_SPACE(4 * sizeof(int))];
        struct cmsghdr align;
    } control;
    struct msghdr message = {.msg_iov = &part, .msg_iovlen = 1, .msg_control = control.buffer, .msg_controllen = sizeof control.buffer};
    ssize_t n = recvmsg(connection, &message, MSG_CMSG_CLOEXEC);
    int found = -1, extra = 0;
    for (struct cmsghdr *h = n == 1 ? CMSG_FIRSTHDR(&message) : NULL; h != NULL; h = CMSG_NXTHDR(&message, h)) {
        if (h->cmsg_level != SOL_SOCKET || h->cmsg_type != SCM_RIGHTS) {
            continue;
        }
        size_t count = (h->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (size_t i = 0; i < count; i++) {
            int fd;
            memcpy(&fd, CMSG_DATA(h) + i * sizeof(int), sizeof fd);
            if (found < 0) {
                found = fd;
            } else {
                close(fd);
                extra = 1;
            }
        }
    }
    if (n == 1 && (message.msg_flags & MSG_CTRUNC)) {
        extra = 1;
    }
    if (extra && found >= 0) {
        close(found);
        found = -1;
    }
    return found;
}

static void serve(int connection)
{
    struct timeval limit = {1, 0};
    setsockopt(connection, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
    setsockopt(connection, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof limit);
    struct ucred asker;
    socklen_t size = sizeof asker;
    if (getsockopt(connection, SOL_SOCKET, SO_PEERCRED, &asker, &size) != 0) {
        return;
    }
    int peer = receive_fd(connection);
    if (peer < 0) {
        answer(connection, "no send one connected socket\n");
        fprintf(stderr, "identity: uid=%u pid=%d sent no single socket\n", asker.uid, asker.pid);
        return;
    }
    int domain = 0, type = 0;
    socklen_t length = sizeof domain;
    int stream = getsockopt(peer, SOL_SOCKET, SO_DOMAIN, &domain, &length) == 0 && domain == AF_UNIX;
    length = sizeof type;
    stream = stream && getsockopt(peer, SOL_SOCKET, SO_TYPE, &type, &length) == 0 && type == SOCK_STREAM;
    rvd_caller caller;
    if (!stream) {
        answer(connection, "no not a connected Unix stream socket\n");
    } else if (rvd_caller_read_direct(peer, &caller) != 0) {
        answer(connection, "no the peer cannot be identified\n");
    } else if (caller.uid != asker.uid) {
        /* only about the asker's own programs: the helper tells no user about anyone else's */
        answer(connection, "no the peer belongs to another user\n");
        fprintf(stderr, "identity: uid=%u pid=%d asked about pid=%d of uid=%u: refused\n", asker.uid, asker.pid, caller.pid,
                caller.uid);
    } else if (strchr(caller.exe, '\n') != NULL || strchr(caller.cgroup, '\n') != NULL) {
        answer(connection, "no the peer's program or scope cannot be given\n");
    } else {
        char reply[RVD_IDENTITY_REPLY_MAX + 1];
        snprintf(reply, sizeof reply, "ok %d\n%s\n%s\n", caller.nondumpable ? 1 : 0, caller.exe, caller.cgroup);
        answer(connection, reply);
        fprintf(stderr, "identity: uid=%u pid=%d asked about pid=%d: exe=%s cgroup=%s nondumpable=%d\n", asker.uid,
                asker.pid, caller.pid, caller.exe[0] ? caller.exe : "(unreadable)",
                caller.cgroup[0] ? caller.cgroup : "(unreadable)", caller.nondumpable);
    }
    close(peer);
}

static int listen_on(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    if (fd < 0 || strlen(path) >= sizeof address.sun_path) {
        return -1;
    }
    memcpy(address.sun_path, path, strlen(path) + 1);
    unlink(path);
    /* every user's daemon may ask; the answer is only ever about the asker's own programs */
    mode_t old = umask(0);
    int ok = bind(fd, (struct sockaddr *)&address, sizeof address) == 0 && chmod(path, 0666) == 0 && listen(fd, 64) == 0;
    umask(old);
    if (!ok) {
        close(fd);
        return -1;
    }
    return fd;
}

int main(int argc, char **argv)
{
    const char *path = NULL;
    int activated = 0, idle_exit = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) {
            path = argv[++i];
        } else if (strcmp(argv[i], "--socket-activated") == 0) {
            activated = 1;
        } else if (strcmp(argv[i], "--idle-exit") == 0 && i + 1 < argc) {
            idle_exit = atoi(argv[++i]);
        } else {
            fprintf(stderr, "Usage: rainbow-virtd-identity (--socket-activated | --listen PATH) [--idle-exit SECONDS]\n");
            return 2;
        }
    }
    if ((path != NULL) == activated) {
        fprintf(stderr, "Usage: rainbow-virtd-identity (--socket-activated | --listen PATH) [--idle-exit SECONDS]\n");
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    int listener = activated ? rvd_activation_fd() : listen_on(path);
    if (listener < 0) {
        fprintf(stderr, "rainbow-virtd-identity: cannot listen\n");
        return 1;
    }
    for (;;) {
        struct pollfd p = {listener, POLLIN, 0};
        int ready = poll(&p, 1, idle_exit > 0 ? idle_exit * 1000 : -1);
        if (ready == 0) {
            return 0; /* socket activation starts it again on the next request */
        }
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            return 1;
        }
        int connection = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
        if (connection >= 0) {
            serve(connection);
            close(connection);
        }
    }
}
