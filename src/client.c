#define _GNU_SOURCE

/* rainbow-virtd-client: the command-line verbs of the Kotlin `rainbow-virtd` client, sent to the native daemon
 * (tracker #1037, J4c). J4e installs it under the `rainbow-virtd` name.
 *
 *   rainbow-virtd-client [--socket PATH] VERB [ARGUMENT]...
 *
 * A verb the Kotlin client ran itself (enroll, discover, integrated-create, ...) goes as `VERB ["ARG",...]`; any other
 * request goes as its words joined by spaces. The request travels in framed mode, so long arguments fit. The daemon's
 * reply is printed as one line. A failure's reason goes to standard error instead, as the Kotlin client did.
 *
 * Exit codes, as the Kotlin client's: 0 done; 1 a failure or an invalid request; 2 refused, unavailable or rejected; 3 a
 * provider failure or an unknown outcome. */

#include "rvd_clientverbs.h"
#include "rvd_inventory.h"

#include <arpa/inet.h>
#include <errno.h>
#include <json-c/json.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define MAX_REQUEST 262144
#define MAX_REPLY (4 * 1024 * 1024)

static int append(char *buf, size_t *used, size_t capacity, const char *text, size_t length)
{
    if (*used + length >= capacity) {
        return -1;
    }
    memcpy(buf + *used, text, length);
    *used += length;
    buf[*used] = '\0';
    return 0;
}

static int append_json_string(char *buf, size_t *used, size_t capacity, const char *text)
{
    if (append(buf, used, capacity, "\"", 1) != 0) {
        return -1;
    }
    for (const unsigned char *p = (const unsigned char *)text; *p; p++) {
        char escaped[8];
        if (*p == '"' || *p == '\\') {
            snprintf(escaped, sizeof escaped, "\\%c", *p);
        } else if (*p < 0x20 || *p == 0x7f) {
            snprintf(escaped, sizeof escaped, "\\u%04x", *p);
        } else {
            escaped[0] = (char)*p;
            escaped[1] = '\0';
        }
        if (append(buf, used, capacity, escaped, strlen(escaped)) != 0) {
            return -1;
        }
    }
    return append(buf, used, capacity, "\"", 1);
}

static int write_all(int fd, const void *data, size_t length)
{
    const char *p = data;
    while (length > 0) {
        ssize_t n = write(fd, p, length);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return -1;
        }
        p += n;
        length -= (size_t)n;
    }
    return 0;
}

static int read_all(int fd, void *data, size_t length)
{
    char *p = data;
    while (length > 0) {
        ssize_t n = read(fd, p, length);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return -1;
        }
        p += n;
        length -= (size_t)n;
    }
    return 0;
}

static int is_one_of(const char *word, const char *const *list)
{
    for (; *list; list++) {
        if (strcmp(word, *list) == 0) {
            return 1;
        }
    }
    return 0;
}

/* The Kotlin client's own forms of the socket requests: an optional SOCKET path as the second word, and
 * `--instance`, `--execution` and `--socket` options, turned into the daemon's words. Returns the number of words left
 * in `out` (pointers into argv), or -1 when the form is not one of these. */
static int kotlin_form(int count, char **words, const char **socket_path, char **out)
{
    static const char *const bare[] = {"info", "managed-container", "reload-inventory", "compartment-statuses", "compartments",
                                       "providers", "host-capabilities", "libvirt-capabilities",
                                       "libvirt-capabilities-system", NULL};
    static const char *const pair[] = {"compartment-enter", "compartment-vm-config", NULL};
    static const char *const preview[] = {"compartment-capabilities", "compartment-display", "compartment-console", NULL};
    static const char *const lifecycle[] = {"compartment-start", "compartment-inspect", "compartment-stop", "compartment-pause",
                                            "compartment-resume", NULL};
    static const char *const engine[] = {"start", "inspect", "stop", NULL};
    const char *command = words[0];
    int n = 0;
    out[n++] = words[0];
    if (is_one_of(command, bare)) {
        if (count > 2) {
            return -1;
        }
        if (count == 2) {
            *socket_path = words[1];
        }
        return n;
    }
    if (is_one_of(command, pair) || is_one_of(command, engine)) {
        int want = is_one_of(command, engine) ? 2 : 3;
        if (count != want && count != want + 1) {
            return -1;
        }
        int at = 1;
        if (count == want + 1) {
            *socket_path = words[at++];
        }
        for (; at < count; at++) {
            out[n++] = words[at];
        }
        return n;
    }
    int is_preview = is_one_of(command, preview), is_lifecycle = is_one_of(command, lifecycle);
    if (is_preview || is_lifecycle) {
        int end = count;
        char *execution = NULL, *instance = NULL;
        if (end >= 5 && strcmp(words[end - 2], "--execution") == 0) {
            execution = words[end - 1];
            end -= 2;
        }
        if (is_lifecycle && end >= 4 && strcmp(words[end - 2], "--instance") == 0) {
            instance = words[end - 1];
            end -= 2;
        }
        int positional = end; /* the command and the words after it */
        if (is_preview ? (positional < 3 || positional > 4) : (positional < 2 || positional > 3)) {
            return -1;
        }
        int at = 1;
        if (positional == (is_preview ? 4 : 3)) {
            *socket_path = words[at++];
        }
        for (; at < end; at++) {
            out[n++] = words[at];
        }
        if (instance) {
            out[n++] = instance;
        }
        if (execution) {
            out[n++] = execution;
        }
        return n;
    }
    if (strcmp(command, "compartment-distrobox") == 0) {
        int at = 1;
        if (count > 2 && strcmp(words[1], "--socket") == 0) {
            *socket_path = words[2];
            at = 3;
        }
        for (; at < count; at++) {
            out[n++] = words[at];
        }
        return n;
    }
    return -1;
}

static int ends_with(const char *text, const char *suffix)
{
    size_t a = strlen(text), b = strlen(suffix);
    return a >= b && strcmp(text + a - b, suffix) == 0;
}

int main(int argc, char **argv)
{
    /* A trusted caller must not be dumpable; for anyone else it costs nothing. */
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    int first = 1;
    char socket_path[4200] = "";
    if (argc > 2 && strcmp(argv[1], "--socket") == 0) {
        first = 3;
    }
    if (first >= argc) {
        fprintf(stderr, "Usage: rainbow-virtd-client [--socket PATH] VERB [ARGUMENT]...\n");
        return 1;
    }
    if (first == 3) {
        snprintf(socket_path, sizeof socket_path, "%s", argv[2]);
    } else {
        const char *runtime = getenv("XDG_RUNTIME_DIR");
        if (runtime == NULL || runtime[0] != '/') {
            fprintf(stderr, "rainbow-virtd: XDG_RUNTIME_DIR is required\n");
            return 1;
        }
        snprintf(socket_path, sizeof socket_path, "%.4000s/rainbow-virtd/agent.sock", runtime);
    }
    /* The viewer's lease check (view-compartment.py): silent, exit 0 for the current execution, 2 when it is gone. */
    int execution_check = strcmp(argv[first], "compartment-execution-current") == 0;
    if (execution_check) {
        char reason[1100];
        rvd_kind kind;
        const char *why = argc - first != 4 ? "Specify one compartment ID, VM UUID, and execution ID"
                          : !rvd_inventory_valid_id(argv[first + 1]) ? "Use a lowercase compartment ID of up to 64 characters"
                          : rvd_inventory_runtime("LIBVIRT_QEMU_SESSION", argv[first + 2], &kind, reason, sizeof reason) != 0 ? reason
                          : strlen(argv[first + 3]) != 64 || strspn(argv[first + 3], "0123456789abcdef") != 64
                              ? "Use the full execution ID from the previous report"
                              : NULL;
        if (why != NULL) {
            fprintf(stderr, "rainbow-virtd: %s\n", why);
            return 1;
        }
    }
    static char request[MAX_REQUEST + 1];
    size_t used = 0;
    int ok = append(request, &used, sizeof request, argv[first], strlen(argv[first])) == 0;
    if (rvd_client_verb(argv[first])) {
        if (argc > first + 1) {
            ok = ok && append(request, &used, sizeof request, " [", 2) == 0;
            for (int i = first + 1; ok && i < argc; i++) {
                ok = (i == first + 1 || append(request, &used, sizeof request, ",", 1) == 0) &&
                     append_json_string(request, &used, sizeof request, argv[i]) == 0;
            }
            ok = ok && append(request, &used, sizeof request, "]", 1) == 0;
        }
    } else {
        /* the Kotlin client's forms for socket requests become the daemon's words; anything else goes as written */
        char *words[64];
        const char *positional_socket = NULL;
        int count = argc - first <= 64 ? kotlin_form(argc - first, argv + first, &positional_socket, words) : -1;
        if (count < 0) {
            count = 0;
            for (int i = first; i < argc && count < 64; i++) {
                words[count++] = argv[i];
            }
        }
        if (positional_socket != NULL) {
            snprintf(socket_path, sizeof socket_path, "%s", positional_socket);
        }
        for (int i = 1; ok && i < count; i++) {
            ok = append(request, &used, sizeof request, " ", 1) == 0 &&
                 append(request, &used, sizeof request, words[i], strlen(words[i])) == 0;
        }
    }
    if (!ok) {
        fprintf(stderr, "rainbow-virtd: the request is too long\n");
        return 1;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    if (strlen(socket_path) >= sizeof address.sun_path) {
        fprintf(stderr, "rainbow-virtd: the socket path is too long\n");
        return 1;
    }
    strcpy(address.sun_path, socket_path);
    if (fd < 0 || connect(fd, (struct sockaddr *)&address, sizeof address) != 0) {
        fprintf(stderr, "rainbow-virtd: could not reach the service at %s\n", socket_path);
        return 1;
    }
    uint32_t header[2] = {htonl((uint32_t)used), htonl(1)};
    static char reply[MAX_REPLY + 1];
    uint32_t reply_header[2];
    if (write_all(fd, "\0RV3", 4) != 0 || write_all(fd, header, sizeof header) != 0 || write_all(fd, request, used) != 0 ||
        read_all(fd, reply_header, sizeof reply_header) != 0 || ntohl(reply_header[0]) > MAX_REPLY ||
        read_all(fd, reply, ntohl(reply_header[0])) != 0) {
        close(fd);
        fprintf(stderr, "rainbow-virtd: the service did not answer\n");
        return 1;
    }
    close(fd);
    size_t length = ntohl(reply_header[0]);
    reply[length] = '\0';
    if (execution_check) {
        if (strcmp(reply, "current") == 0) {
            return 0;
        }
        if (strcmp(reply, "unavailable") == 0) {
            return 2;
        }
        fprintf(stderr, "rainbow-virtd: The container agent did not confirm the VM execution\n");
        return 4;
    }
    json_object *root = json_tokener_parse(reply);
    json_object *error = NULL, *type = NULL, *reason = NULL;
    if (root != NULL && json_object_is_type(root, json_type_object) && json_object_object_get_ex(root, "error", &error)) {
        json_object_object_get_ex(error, "reason", &reason);
        fprintf(stderr, "rainbow-virtd: %s\n", reason ? json_object_get_string(reason) : json_object_get_string(error));
        json_object_put(root);
        return 1;
    }
    const char *kind = root != NULL && json_object_is_type(root, json_type_object) && json_object_object_get_ex(root, "type", &type)
                           ? json_object_get_string(type)
                           : "";
    if (strcmp(kind, "failed") == 0 && json_object_object_get_ex(root, "reason", &reason) &&
        !json_object_object_get_ex(root, "exitCode", NULL)) {
        fprintf(stderr, "rainbow-virtd: %s\n", json_object_get_string(reason));
        json_object_put(root);
        return 1;
    }
    printf("%s\n", reply);
    int code = 0;
    if (ends_with(kind, "Refused") || ends_with(kind, "Failed") || strcmp(kind, "unavailable") == 0 ||
        strcmp(kind, "rejected") == 0) {
        code = 2;
    } else if (strcmp(kind, "invalid") == 0) {
        code = 1;
    } else if (strcmp(kind, "unknown") == 0) {
        code = 3;
    } else if (strcmp(kind, "failed") == 0) {
        code = 3;
    }
    json_object_put(root);
    return code;
}
