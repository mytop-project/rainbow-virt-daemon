#include "rvd_reply.h"
#include "rvd_policy.h"
#include "rvd_libvirt.h"
#include "rvd_audit.h"
#include "rvd_jobs.h"
#include "rvd_compat.h"

#include <stdint.h>
#include <stdlib.h>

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

/* The words after the operation name, for operations that take any; set by rvd_reply for the render it calls. */
static const char *arguments = "";

/* Lets a module render straight into the reply. */
static void append_rendered(output *out, int (*render)(char *, size_t))
{
    if (out->used < 0) {
        return;
    }
    int n = render(out->buf + out->used, out->capacity - (size_t)out->used);
    out->used = n < 0 ? -1 : out->used + n;
}

/* Parses an unsigned number that fills the whole word. Returns 0 and sets *value, or -1. */
static int number_arg(const char *text, size_t length, uint64_t *value)
{
    if (length == 0 || length > 19) {
        return -1;
    }
    uint64_t v = 0;
    for (size_t i = 0; i < length; i++) {
        if (text[i] < '0' || text[i] > '9') {
            return -1;
        }
        v = v * 10 + (uint64_t)(text[i] - '0');
    }
    *value = v;
    return 0;
}

static void error_text(output *out, const char *reason)
{
    append(out, "{\"error\":\"%s\"}", reason);
}

static void jobs(output *out, rvd_class klass)
{
    (void)klass;
    if (out->used < 0) {
        return;
    }
    int n = rvd_jobs_render(0, out->buf + out->used, out->capacity - (size_t)out->used);
    out->used = n < 0 ? -1 : out->used + n;
}

static void job_get(output *out, rvd_class klass)
{
    (void)klass;
    uint64_t id;
    if (number_arg(arguments, strlen(arguments), &id) != 0 || id == 0) {
        error_text(out, "Use job-get JOB_ID.");
        return;
    }
    int n = rvd_jobs_render(id, out->buf + out->used, out->capacity - (size_t)out->used);
    if (n < 0) {
        error_text(out, "There is no such job.");
        return;
    }
    out->used += n;
}

static void job_cancel(output *out, rvd_class klass)
{
    (void)klass;
    uint64_t id;
    if (number_arg(arguments, strlen(arguments), &id) != 0 || id == 0) {
        error_text(out, "Use job-cancel JOB_ID.");
        return;
    }
    int result = rvd_job_cancel(id);
    if (result == -1) {
        error_text(out, "There is no such running job.");
    } else if (result == -2) {
        error_text(out, "This job cannot be stopped safely.");
    } else {
        append(out, "{\"cancelAsked\":true,\"job\":%llu}", (unsigned long long)id);
    }
}

static void audit(output *out, rvd_class klass)
{
    (void)klass;
    uint64_t since = 0;
    uint64_t limit = 100;
    const char *space = strchr(arguments, ' ');
    size_t first = space ? (size_t)(space - arguments) : strlen(arguments);
    if ((first > 0 && number_arg(arguments, first, &since) != 0) ||
        (space && number_arg(space + 1, strlen(space + 1), &limit) != 0) || limit == 0 || limit > 1000) {
        error_text(out, "Use audit [SINCE [LIMIT]] with LIMIT from 1 to 1000.");
        return;
    }
    if (out->used < 0) {
        return;
    }
    int n = rvd_audit_read(since, (size_t)limit, out->buf + out->used, out->capacity - (size_t)out->used);
    if (n < 0) {
        error_text(out, "The audit log is not available.");
        return;
    }
    out->used += n;
}

static void audit_verify(output *out, rvd_class klass)
{
    (void)klass;
    int before = out->used;
    append_rendered(out, rvd_audit_verify);
    if (out->used < 0) {
        out->used = before;
        error_text(out, "The audit log is not available.");
    }
}

static void kinds(output *out, rvd_class klass)
{
    (void)klass;
    append(out, "{\"protocol\":%d,\"compartmentKinds\":[\"ROOTLESS_PODMAN\",\"LIBVIRT_QEMU_SESSION\","
                "\"LIBVIRT_QEMU_SYSTEM\",\"INTEGRATED_CONTAINER\"]}", RVD_MAX_PROTOCOL);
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
    int takes_arguments;
} operations[] = {
    {"audit", audit, 1},
    {"audit-verify", audit_verify, 0},
    {"daemon-capabilities", kinds, 0},
    {"hello", hello, 0},
    {"job-cancel", job_cancel, 1},
    {"job-get", job_get, 1},
    {"jobs", jobs, 0},
    {"libvirt-connections", connections, 0},
    {"provider-capabilities", providers, 0},
    {"subscribe", subscribe_line, 1},
};

/* The operation `command` names, or -1. A word after an operation that takes none makes it no operation at all. */
static int find_operation(const char *command, const char **rest)
{
    const char *space = strchr(command, ' ');
    size_t length = space ? (size_t)(space - command) : strlen(command);
    for (size_t i = 0; i < sizeof operations / sizeof operations[0]; ++i) {
        if (strlen(operations[i].name) == length && strncmp(command, operations[i].name, length) == 0) {
            if (space && !operations[i].takes_arguments) {
                return -1;
            }
            *rest = space ? space + 1 : "";
            return (int)i;
        }
    }
    return -1;
}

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

int rvd_reply_native(const char *command)
{
    const char *rest;
    return find_operation(command, &rest) >= 0;
}

int rvd_operation_known(const char *command)
{
    const char *rest;
    if (find_operation(command, &rest) >= 0) {
        return 1;
    }
    return rvd_compat_answers(command);
}

/* The class of the caller whose request this thread is answering, for replies that depend on it. */
static _Thread_local rvd_class answering = RVD_CLASS_UNKNOWN;

rvd_class rvd_reply_caller(void)
{
    return answering;
}

int rvd_reply(const rvd_request *request, rvd_class klass, char *buf, size_t capacity)
{
    answering = klass;
    output out = {buf, capacity, 0};
    const char *rest = "";
    int index = find_operation(request->command, &rest);
    if (index >= 0) {
        arguments = rest;
        operations[index].render(&out, klass);
        arguments = "";
        return out.used;
    }
    /* The Kotlin requests, answered as the Kotlin daemon did (rvd_compat.h). */
    int answered = rvd_compat_reply(request->command, request->protocol == RVD_FRAMED_PROTOCOL ? 2 : request->protocol,
                                    buf, capacity);
    if (answered >= 0 || answered == -1) {
        return answered;
    }
    if (answered == RVD_COMPAT_NOT_KOTLIN && request->protocol != RVD_FRAMED_PROTOCOL) {
        append(&out, "%s", RVD_COMPAT_LEGACY);
        return out.used;
    }
    append(&out, "{\"error\":\"" RVD_UNSUPPORTED "\"}");
    return out.used;
}
