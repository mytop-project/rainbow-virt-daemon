#define _GNU_SOURCE

#include "rvd_server.h"

#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;

static void pause_briefly(void)
{
    struct timespec tick = {0, 20 * 1000 * 1000};
    nanosleep(&tick, NULL);
}

/* Sends one request line and returns the reply line (without its newline) in `reply`. */
static int exchange(const char *path, const char *request, char *reply, size_t capacity)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un address;
    memset(&address, 0, sizeof address);
    address.sun_family = AF_UNIX;
    strcpy(address.sun_path, path);
    if (fd < 0 || connect(fd, (struct sockaddr *)&address, sizeof address) != 0) {
        return -1;
    }
    size_t length = strlen(request);
    if (write(fd, request, length) != (ssize_t)length || write(fd, "\n", 1) != 1) {
        close(fd);
        return -1;
    }
    size_t used = 0;
    for (;;) {
        char c;
        ssize_t got = read(fd, &c, 1);
        if (got <= 0 || c == '\n' || used + 1 >= capacity) {
            break;
        }
        reply[used++] = c;
    }
    reply[used] = '\0';
    close(fd);
    return (int)used;
}

static void expect(const char *path, const char *request, const char *wanted)
{
    char reply[512];
    if (exchange(path, request, reply, sizeof reply) < 0 || strcmp(reply, wanted) != 0) {
        fprintf(stderr, "request \"%s\": got \"%s\", wanted \"%s\"\n", request, reply, wanted);
        failures++;
    }
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN); /* the daemon may close before an oversized request is fully written */
    char path[108];
    snprintf(path, sizeof path, "/tmp/rvd-test-%ld.sock", (long)getpid());
    const char *kinds = "{\"protocol\":2,\"compartmentKinds\":[\"ROOTLESS_PODMAN\",\"LIBVIRT_QEMU_SESSION\","
                        "\"LIBVIRT_QEMU_SYSTEM\",\"INTEGRATED_CONTAINER\"]}";

    pid_t child = fork();
    if (child == 0) {
        _exit(rvd_serve(path, 11) == 0 ? 0 : 1);
    }
    struct stat info;
    for (int waited = 0; waited < 250 && stat(path, &info) != 0; waited++) {
        pause_briefly();
    }
    if (stat(path, &info) != 0) {
        fprintf(stderr, "the daemon never created its socket\n");
        return 1;
    }
    if ((info.st_mode & 0777) != 0600) {
        fprintf(stderr, "the socket is not private to its user\n");
        failures++;
    }

    expect(path, "daemon-capabilities", kinds);
    expect(path, "@proto=2 daemon-capabilities", kinds);
    expect(path, "@proto=9 daemon-capabilities", "{\"type\":\"invalid\",\"reason\":\"Malformed client declaration\"}");
    expect(path, "compartments", "[]");
    expect(path, "compartment-capabilities nobody 0", "{\"type\":\"unavailable\",\"reason\":\"Unknown compartment ID\"}");

    expect(path, "compartment-start abc", "{\"error\":\"This caller is not allowed to do that.\"}");

    /* Requests the Kotlin daemon answered, answered as it did, for any program of the user. */
    expect(path, "managed-container", "{\"id\":null}");
    expect(path, "resource-policy-preview CONTAINER HIDDEN MANAGED ELEVATED CRITICAL",
           "{\"type\":\"preview\",\"scenario\":{\"kind\":\"CONTAINER\",\"visibility\":\"HIDDEN\","
           "\"backgroundPolicy\":\"MANAGED\",\"cpuPressure\":\"ELEVATED\",\"memoryPressure\":\"CRITICAL\"},"
           "\"recommendations\":[\"LOWER_RELATIVE_CPU_WEIGHT\",\"REQUEST_COOPERATIVE_MEMORY_TRIM\"],"
           "\"reason\":\"BACKGROUND_PRESSURE\",\"mode\":\"PREVIEW_ONLY\"}");
    expect(path, "desktop-system-vm", "{\"error\":\"This daemon does not provide desktop-system-vm\"}");
    /* An unknown command is refused to a program that is not trusted, before Kotlin's own refusal could apply. */
    expect(path, "nonsense", "{\"error\":\"This caller is not allowed to do that.\"}");

    /* A request longer than the limit is never answered as if it were shorter: the connection closes with no reply. */
    char longest[400];
    memset(longest, 'a', sizeof longest - 1);
    longest[sizeof longest - 1] = '\0';
    expect(path, longest, "");

    int status = 0;
    waitpid(child, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "the daemon did not stop cleanly\n");
        failures++;
    }
    return failures == 0 ? 0 : 1;
}
