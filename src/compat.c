#define _GNU_SOURCE

#include "rvd_compat.h"
#include "rvd_inventory.h"

#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Replies are written exactly as kotlinx.serialization wrote them: compact, fields in declaration order. */

typedef struct {
    char *buf;
    size_t capacity;
    int used;
} output;

static void put(output *out, const char *format, ...)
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

/* Writes `text` escaped for the inside of a JSON string. */
static void put_escaped(output *out, const char *text)
{
    for (const char *p = text; *p != '\0' && out->used >= 0; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\') {
            put(out, "\\%c", c);
        } else if (c < 0x20) {
            put(out, "\\u%04x", c);
        } else {
            put(out, "%c", c);
        }
    }
}

static void put_string(output *out, const char *text)
{
    put(out, "\"");
    put_escaped(out, text);
    put(out, "\"");
}

static int word_is(const char *command, const char *word)
{
    size_t length = strlen(word);
    return strncmp(command, word, length) == 0 && (command[length] == '\0' || command[length] == ' ');
}

static int starts_with(const char *text, const char *prefix)
{
    return strncmp(text, prefix, strlen(prefix)) == 0;
}

/* ----- desktop API (Kotlin DesktopApi.kt, apiVersion 1) ----- */

/* Kotlin split the words after the first on single spaces and dropped the empty ones. Returns how many there were. */
static size_t desktop_args(const char *command, char words[][232], size_t max)
{
    const char *space = strchr(command, ' ');
    size_t count = 0;
    if (space == NULL) {
        return 0;
    }
    const char *p = space + 1;
    while (*p != '\0') {
        while (*p == ' ') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *end = strchr(p, ' ');
        size_t length = end ? (size_t)(end - p) : strlen(p);
        if (count < max) {
            size_t kept = length < 231 ? length : 231;
            memcpy(words[count], p, kept);
            words[count][kept] = '\0';
            if (length > 231) {
                words[count][0] = '\0'; /* too long to be any valid argument: matches nothing */
            }
        }
        count++;
        p += length;
    }
    return count;
}

static void desktop_error(output *out, const char *reason)
{
    put(out, "{\"error\":");
    put_string(out, reason);
    put(out, "}");
}

/* The Kotlin staged-spec name rule: [A-Za-z0-9][A-Za-z0-9_.-]{0,63}. */
static int staged_name(const char *name)
{
    size_t length = strlen(name);
    if (length == 0 || length > 64) {
        return 0;
    }
    for (size_t i = 0; i < length; i++) {
        char c = name[i];
        int alnum = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
        if (!alnum && (i == 0 || (c != '_' && c != '.' && c != '-'))) {
            return 0;
        }
    }
    return 1;
}

/* 1 when $XDG_RUNTIME_DIR/rainbow-virtd/specs/NAME.json is a regular file (not followed if a link) of at most 64 KiB. */
static int staged_spec_present(const char *runtime, const char *name)
{
    char path[512];
    if (!staged_name(name) || snprintf(path, sizeof path, "%s/rainbow-virtd/specs/%s.json", runtime, name) >= (int)sizeof path) {
        return 0;
    }
    struct stat info;
    return lstat(path, &info) == 0 && S_ISREG(info.st_mode) && info.st_size <= 64 * 1024;
}

static int desktop(const char *command, output *out)
{
    char word[64];
    const char *space = strchr(command, ' ');
    size_t length = space ? (size_t)(space - command) : strlen(command);
    if (length >= sizeof word) {
        desktop_error(out, "Unknown desktop command");
        return out->used;
    }
    memcpy(word, command, length);
    word[length] = '\0';
    char args[3][232];
    size_t count = desktop_args(command, args, 3);

    if (strcmp(word, "desktop-capabilities") == 0) {
        static const char *const names[] = {"desktop-capabilities", "desktop-snapshot", "desktop-isolation", "desktop-validate"};
        put(out, "{\"apiVersion\":1,\"operations\":[");
        for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
            put(out, "%s{\"name\":\"%s\",\"privileged\":false,\"polkitAction\":null}", i ? "," : "", names[i]);
        }
        put(out, "],\"authorization\":\"owner-only socket; privileged operations also require polkit\"}");
        return out->used;
    }
    if (strcmp(word, "desktop-system-vm") == 0 || strcmp(word, "desktop-rootful-container") == 0) {
        char reason[96];
        snprintf(reason, sizeof reason, "This daemon does not provide %s", word);
        desktop_error(out, reason);
        return out->used;
    }
    if (strcmp(word, "desktop-isolation") == 0) {
        if (count != 2) {
            desktop_error(out, "Use desktop-isolation ID INSTANCE");
            return out->used;
        }
        return RVD_COMPAT_NOT_PORTED;
    }
    if (strcmp(word, "desktop-validate") == 0) {
        if (count != 2) {
            desktop_error(out, "Use desktop-validate vm|container NAME");
            return out->used;
        }
        const char *runtime = getenv("XDG_RUNTIME_DIR");
        if (runtime == NULL) {
            desktop_error(out, "No user runtime directory");
            return out->used;
        }
        if (!staged_spec_present(runtime, args[1])) {
            /* Kotlin put the name in the reason as the client sent it. */
            put(out, "{\"error\":\"No staged spec named ");
            put_escaped(out, args[1]);
            put(out, "\"}");
            return out->used;
        }
        return RVD_COMPAT_NOT_PORTED;
    }
    if (strcmp(word, "desktop-snapshot") == 0) {
        return RVD_COMPAT_NOT_PORTED;
    }
    desktop_error(out, "Unknown desktop command");
    return out->used;
}

/* ----- resource-policy-preview (Kotlin ResourcePolicy.kt): advice for an explicit scenario, no workload touched ----- */

static int token(const char *text, size_t length, const char *const *names, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        if (strlen(names[i]) == length && strncmp(text, names[i], length) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static int policy_preview(const char *command, output *out)
{
    static const char *const kinds[] = {"NATIVE_PROCESS", "CONTAINER", "VIRTUAL_MACHINE", "SYSTEM_SERVICE"};
    static const char *const visibility[] = {"FOREGROUND", "HIDDEN", "UNKNOWN"};
    static const char *const background[] = {"UNMANAGED", "MANAGED", "KEEP_ACTIVE"};
    static const char *const pressure[] = {"NORMAL", "ELEVATED", "CRITICAL", "UNKNOWN"};
    static const char *const *const tables[] = {kinds, visibility, background, pressure, pressure};
    static const size_t sizes[] = {4, 3, 3, 4, 4};
    int picked[5] = {0};
    /* Exactly six words separated by single spaces, as Kotlin's split(' ') required. */
    const char *p = strchr(command, ' ');
    size_t n = 0;
    while (p != NULL && n < 5) {
        const char *start = p + 1;
        const char *end = strchr(start, ' ');
        size_t length = end ? (size_t)(end - start) : strlen(start);
        picked[n] = token(start, length, tables[n], sizes[n]);
        if (picked[n] < 0) {
            break;
        }
        n++;
        p = end;
    }
    if (n != 5 || p != NULL) {
        put(out, "{\"type\":\"invalid\",\"code\":\"INVALID_SCENARIO\"}");
        return out->used;
    }
    const char *reason;
    int lower_cpu = 0;
    int trim_memory = 0;
    if (picked[0] == 3) {
        reason = "SEPARATE_SERVICE_AUTHORITY_REQUIRED";
    } else if (picked[1] == 0) {
        reason = "FOREGROUND";
    } else if (picked[2] == 2) {
        reason = "BACKGROUND_EXEMPTION";
    } else if (picked[2] != 1) {
        reason = "NOT_OPTED_IN";
    } else if (picked[1] != 1) {
        reason = "VISIBILITY_UNKNOWN";
    } else {
        lower_cpu = picked[3] == 1 || picked[3] == 2;
        trim_memory = picked[4] == 1 || picked[4] == 2;
        if (lower_cpu || trim_memory) {
            reason = "BACKGROUND_PRESSURE";
        } else if (picked[3] == 3 || picked[4] == 3) {
            reason = "PRESSURE_UNKNOWN";
        } else {
            reason = "NO_PRESSURE";
        }
    }
    put(out, "{\"type\":\"preview\",\"scenario\":{\"kind\":\"%s\",\"visibility\":\"%s\",\"backgroundPolicy\":\"%s\","
             "\"cpuPressure\":\"%s\",\"memoryPressure\":\"%s\"},\"recommendations\":[%s%s%s],\"reason\":\"%s\","
             "\"mode\":\"PREVIEW_ONLY\"}",
        kinds[picked[0]], visibility[picked[1]], background[picked[2]], pressure[picked[3]], pressure[picked[4]],
        lower_cpu ? "\"LOWER_RELATIVE_CPU_WEIGHT\"" : "", lower_cpu && trim_memory ? "," : "",
        trim_memory ? "\"REQUEST_COOPERATIVE_MEMORY_TRIM\"" : "", reason);
    return out->used;
}

/* ----- the single managed container (Kotlin lifecycle()): this daemon never has one configured ----- */

static int full_container_id(const char *text)
{
    size_t length = strlen(text);
    if (length != 64) {
        return 0;
    }
    for (size_t i = 0; i < length; i++) {
        if (!((text[i] >= '0' && text[i] <= '9') || (text[i] >= 'a' && text[i] <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

static int legacy(const char *command, output *out)
{
    const char *space = strchr(command, ' ');
    const char *id = space ? space + 1 : "";
    if (!word_is(command, "start") && !word_is(command, "inspect") && !word_is(command, "stop")) {
        return RVD_COMPAT_NOT_KOTLIN;
    }
    if (!full_container_id(id)) {
        put(out, "{\"type\":\"invalid\",\"reason\":\"Expected one full lowercase container ID\"}");
    } else {
        put(out, "{\"type\":\"unavailable\",\"reason\":\"No managed container backend is configured\"}");
    }
    return out->used;
}

/* ----- the table ----- */

/* Kotlin answered these only when they were the whole command. */
static const char *const EXACT_READS[] = {
    "info", "daemon-capabilities", "resource-observations", "managed-container", "libvirt-capabilities",
    "libvirt-capabilities-system", "providers", "host-capabilities", "compartments", "compartment-statuses",
    "reload-inventory",
};

/* These took arguments after their name and only read. */
static const char *const WORD_READS[] = {
    "resource-policy-preview", "compartment-inspect", "compartment-capabilities", "compartment-vm-config",
    "compartment-execution-current", "compartment-display", "compartment-console", "compartment-enter",
    "compartment-resource-observations", "compartment-cpu-plan", "compartment-memory-plan",
};

static int exact_read(const char *command)
{
    for (size_t i = 0; i < sizeof EXACT_READS / sizeof EXACT_READS[0]; i++) {
        if (strcmp(command, EXACT_READS[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static int word_read(const char *command)
{
    for (size_t i = 0; i < sizeof WORD_READS / sizeof WORD_READS[0]; i++) {
        if (word_is(command, WORD_READS[i])) {
            return 1;
        }
    }
    return 0;
}

int rvd_compat_read_only(const char *command)
{
    return exact_read(command) || word_read(command) || starts_with(command, "desktop-") || word_is(command, "inspect");
}

int rvd_compat_answers(const char *command)
{
    if (strcmp(command, "daemon-capabilities") == 0 || strcmp(command, "managed-container") == 0 ||
        strcmp(command, "compartments") == 0 || strcmp(command, "reload-inventory") == 0 ||
        word_is(command, "resource-policy-preview")) {
        return 1;
    }
    /* desktop-snapshot is ported with the inventory; the other desktop requests answer here, if only with a refusal */
    return starts_with(command, "desktop-") && !word_is(command, "desktop-snapshot");
}

int rvd_compat_reply(const char *command, int protocol, char *buf, size_t capacity)
{
    output out = {buf, capacity, 0};
    if (strcmp(command, "compartments") == 0) {
        return rvd_inventory_render(rvd_inventory_current(), protocol, buf, capacity);
    }
    if (strcmp(command, "reload-inventory") == 0) {
        return rvd_inventory_reload((unsigned)geteuid(), protocol, buf, capacity);
    }
    if (strcmp(command, "daemon-capabilities") == 0) {
        put(&out, "{\"protocol\":2,\"compartmentKinds\":[\"ROOTLESS_PODMAN\",\"LIBVIRT_QEMU_SESSION\","
                  "\"LIBVIRT_QEMU_SYSTEM\",\"INTEGRATED_CONTAINER\"]}");
        return out.used;
    }
    if (strcmp(command, "managed-container") == 0) {
        put(&out, "{\"id\":null}");
        return out.used;
    }
    if (word_is(command, "resource-policy-preview")) {
        return policy_preview(command, &out);
    }
    if (starts_with(command, "desktop-")) {
        return desktop(command, &out);
    }
    if (exact_read(command) || starts_with(command, "compartment-")) {
        return RVD_COMPAT_NOT_PORTED;
    }
    return legacy(command, &out);
}
