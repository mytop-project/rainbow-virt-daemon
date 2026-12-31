#include "rvd_reply.h"
#include "rvd_policy.h"
#include "rvd_libvirt.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    char *buf;
    size_t capacity;
    int used;
} output;

/* All strings interpolated below are daemon constants, never request data. */
static void append(output *out, const char *format, ...)
{
    if (out->used < 0) {
        return;
    }
    size_t left = out->capacity - (size_t)out->used;
    va_list args;
    va_start(args, format);
    int n = vsnprintf(out->buf + out->used, left, format, args);
    va_end(args);
    out->used = n < 0 || (size_t)n >= left ? -1 : out->used + n;
}

static void hello(output *out, rvd_class klass);

static void kinds(output *out, rvd_class klass)
{
    (void)klass;
    append(out, "{\"protocol\":%d,\"compartmentKinds\":[\"ROOTLESS_PODMAN\",\"LIBVIRT_QEMU_SESSION\",\"INTEGRATED_CONTAINER\"]}",
           RVD_MAX_PROTOCOL);
}

static void providers(output *out, rvd_class klass)
{
    (void)klass;
    static const struct {
        const char *id;
        const char *model;
    } catalog[] = {
        {"podman-rootless", "shared-kernel"},
        {"podman-rootless-service-user", "shared-kernel"},
        {"podman-system", "shared-kernel"},
        {"distrobox", "host-integrated"},
        {"libvirt-session", "guest-vm"},
        {"libvirt-system", "guest-vm"},
        {"qemu", "guest-vm"},
        {"xen", "guest-vm"},
        {"remote", "unspecified"},
    };
    append(out, "{\"schemaVersion\":1,\"providers\":[");
    for (size_t i = 0; i < sizeof catalog / sizeof catalog[0]; ++i) {
        append(out, "%s{\"id\":\"%s\",\"isolationModel\":\"%s\",\"availability\":\"unsupported\","
                    "\"status\":false,\"actions\":[]}", i ? "," : "", catalog[i].id, catalog[i].model);
    }
    append(out, "]}");
}

static void connections(output *out, rvd_class klass)
{
    (void)klass;
    char text[8192];
    if (rvd_libvirt_describe(text, sizeof text) < 0) {
        out->used = -1;
        return;
    }
    append(out, "%s", text);
}

/* Line requests cannot carry pushed events; the framed server answers `subscribe` itself before it gets here. */
static void subscribe_line(output *out, rvd_class klass)
{
    (void)klass;
    append(out, "{\"error\":\"Subscriptions need the framed protocol (protocol 3).\"}");
}

static const struct {
    const char *name;
    void (*render)(output *, rvd_class);
} operations[] = {
    {"daemon-capabilities", kinds},
    {"hello", hello},
    {"libvirt-connections", connections},
    {"provider-capabilities", providers},
    {"subscribe", subscribe_line},
};

static void hello(output *out, rvd_class klass)
{
    append(out, "{\"schemaVersion\":1,\"protocol\":%d,\"framedProtocol\":%d,\"limits\":{\"lineRequest\":%d,"
                "\"frameRequest\":%d,\"frameReply\":%d},\"callerClass\":\"%s\",\"operations\":[",
           RVD_MAX_PROTOCOL, RVD_FRAMED_PROTOCOL, RVD_MAX_REQUEST, RVD_FRAME_MAX_REQUEST, RVD_FRAME_MAX_REPLY,
           klass == RVD_CLASS_SHELL ? "shell" : "unknown");
    const char *separator = "";
    for (size_t i = 0; i < sizeof operations / sizeof operations[0]; ++i) {
        if (rvd_decide(klass, operations[i].name) == RVD_ALLOW) {
            append(out, "%s\"%s\"", separator, operations[i].name);
            separator = ",";
        }
    }
    append(out, "],\"errorCodes\":{\"INVALID_REQUEST\":\"" RVD_INVALID "\","
                "\"PERMISSION_DENIED\":\"" RVD_DENIED "\",\"UNSUPPORTED_OPERATION\":\"" RVD_UNSUPPORTED "\"}}");
}

int rvd_operation_known(const char *command)
{
    for (size_t i = 0; i < sizeof operations / sizeof operations[0]; ++i) {
        if (strcmp(command, operations[i].name) == 0) {
            return 1;
        }
    }
    return 0;
}

int rvd_reply(const rvd_request *request, rvd_class klass, char *buf, size_t capacity)
{
    output out = {buf, capacity, 0};
    for (size_t i = 0; i < sizeof operations / sizeof operations[0]; ++i) {
        if (strcmp(request->command, operations[i].name) == 0) {
            operations[i].render(&out, klass);
            return out.used;
        }
    }
    append(&out, "{\"error\":\"" RVD_UNSUPPORTED "\"}");
    return out.used;
}
