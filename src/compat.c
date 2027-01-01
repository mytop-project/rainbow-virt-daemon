#define _GNU_SOURCE

#include "rvd_compat.h"
#include "rvd_hostinfo.h"
#include "rvd_inventory.h"
#include "rvd_lifecycle.h"
#include "rvd_observe.h"
#include "rvd_resourceplans.h"
#include "rvd_vmpreview.h"
#include "rvd_clientverbs.h"
#include "rvd_providers.h"

#include <errno.h>
#include <pthread.h>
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

static int desktop_snapshot(int protocol, const char *since_text, output *out);
static int desktop_isolation(const char *id, const char *instance, int protocol, output *out);

static int desktop(const char *command, int desktop_protocol, output *out)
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
        return desktop_isolation(args[0], args[1], desktop_protocol, out);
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
        return desktop_snapshot(desktop_protocol, count > 0 ? args[0] : NULL, out);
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


/* ----- compartment states and lifecycle checks (Kotlin compartmentStatuses, compartmentLifecycle) ----- */

static int is_podman(rvd_kind kind)
{
    return kind == RVD_KIND_ROOTLESS_PODMAN || kind == RVD_KIND_INTEGRATED_CONTAINER;
}

static const char *libvirt_uri(rvd_kind kind)
{
    return kind == RVD_KIND_LIBVIRT_QEMU_SYSTEM ? "qemu:///system" : "qemu:///session";
}

/* The current state of every compartment a client of `protocol` may see, in inventory order; NULL where unknown. */
static void observe_states(int protocol, const char *states[RVD_INVENTORY_MAX])
{
    const rvd_inventory *inventory = rvd_inventory_current();
    static rvd_state groups[4][RVD_STATE_MAX];
    size_t counts[4] = {0, 0, 0, 0};
    for (size_t i = 0; i < inventory->count; i++) {
        const rvd_compartment *c = &inventory->entries[i];
        states[i] = NULL;
        if (rvd_kind_min_protocol(c->kind) > protocol || counts[c->kind] >= RVD_STATE_MAX) {
            continue;
        }
        rvd_state *slot = &groups[c->kind][counts[c->kind]++];
        memset(slot, 0, sizeof *slot);
        strcpy(slot->instance, c->instance);
    }
    rvd_podman_states(groups[RVD_KIND_ROOTLESS_PODMAN], counts[RVD_KIND_ROOTLESS_PODMAN]);
    rvd_podman_states(groups[RVD_KIND_INTEGRATED_CONTAINER], counts[RVD_KIND_INTEGRATED_CONTAINER]);
    rvd_libvirt_states("qemu:///session", groups[RVD_KIND_LIBVIRT_QEMU_SESSION], counts[RVD_KIND_LIBVIRT_QEMU_SESSION]);
    rvd_libvirt_states("qemu:///system", groups[RVD_KIND_LIBVIRT_QEMU_SYSTEM], counts[RVD_KIND_LIBVIRT_QEMU_SYSTEM]);
    for (size_t i = 0; i < inventory->count; i++) {
        const rvd_compartment *c = &inventory->entries[i];
        for (size_t k = 0; k < counts[c->kind]; k++) {
            if (strcmp(groups[c->kind][k].instance, c->instance) == 0 && groups[c->kind][k].state[0] != '\0') {
                states[i] = groups[c->kind][k].state;
            }
        }
    }
}

/* One overview at a time: the provider listing and the event journal are shared. */
static pthread_mutex_t overview_lock = PTHREAD_MUTEX_INITIALIZER;

static int statuses_locked(int protocol, output *out);

static int statuses(int protocol, output *out)
{
    pthread_mutex_lock(&overview_lock);
    int length = statuses_locked(protocol, out);
    pthread_mutex_unlock(&overview_lock);
    return length;
}

static int statuses_locked(int protocol, output *out)
{
    const rvd_inventory *inventory = rvd_inventory_current();
    const char *states[RVD_INVENTORY_MAX];
    observe_states(protocol, states);
    put(out, "[");
    const char *separator = "";
    for (size_t i = 0; i < inventory->count; i++) {
        const rvd_compartment *c = &inventory->entries[i];
        if (rvd_kind_min_protocol(c->kind) > protocol) {
            continue;
        }
        put(out, "%s{\"id\":", separator);
        put_string(out, c->id);
        put(out, ",\"name\":");
        put_string(out, c->name);
        put(out, ",\"runtime\":{\"backend\":\"%s\",\"instanceId\":\"%s\"},\"state\":", rvd_kind_name(c->kind), c->instance);
        if (states[i] != NULL) {
            put(out, "\"%s\"}", states[i]);
        } else {
            put(out, "null}");
        }
        separator = ",";
    }
    put(out, "]");
    return out->used;
}

/* ----- desktop-snapshot and its event journal (Kotlin DesktopApi.kt, DesktopEvents.kt) ----- */

#define JOURNAL_CAPACITY 256

typedef struct {
    long long seq;
    char id[65];
    char name[512];
    const char *kind; /* APPEARED, REMOVED, STATE_CHANGED, OPERATION_FAILED */
    char from[33];
    char to[33];
    char message[1216];
    int has_from, has_to, has_message;
} journal_event;

typedef struct {
    char id[65];
    char name[512];
    rvd_kind kind;
    char instance[65];
    char state[33]; /* empty when not known */
} known_workload;

static journal_event journal[JOURNAL_CAPACITY];
static size_t journal_count;
static size_t journal_first;
static long long journal_last = -1;
static known_workload known[RVD_INVENTORY_MAX];
static size_t known_count;
static int known_valid;

static void journal_add(const char *id, const char *name, const char *kind, const char *from, const char *to,
                        const char *message)
{
    journal_last = journal_last < 0 ? 1 : journal_last + 1;
    size_t slot = (journal_first + journal_count) % JOURNAL_CAPACITY;
    if (journal_count == JOURNAL_CAPACITY) {
        journal_first = (journal_first + 1) % JOURNAL_CAPACITY;
    } else {
        journal_count++;
    }
    journal_event *e = &journal[slot];
    memset(e, 0, sizeof *e);
    e->seq = journal_last;
    snprintf(e->id, sizeof e->id, "%s", id);
    snprintf(e->name, sizeof e->name, "%s", name);
    e->kind = kind;
    if (from != NULL) {
        e->has_from = 1;
        snprintf(e->from, sizeof e->from, "%s", from);
    }
    if (to != NULL) {
        e->has_to = 1;
        snprintf(e->to, sizeof e->to, "%s", to);
    }
    if (message != NULL) {
        e->has_message = 1;
        snprintf(e->message, sizeof e->message, "%.300s", message); /* Kotlin kept 300 characters; close enough in bytes */
    }
}


void rvd_compat_record_failure(const char *id, const char *name, const char *message)
{
    pthread_mutex_lock(&overview_lock);
    journal_add(id, name, "OPERATION_FAILED", NULL, NULL, message);
    pthread_mutex_unlock(&overview_lock);
}

typedef struct {
    const rvd_compartment *c;
    const char *state; /* NULL when unavailable */
} observed;

static void journal_observe(const observed *now, size_t count)
{
    const char *before_state[RVD_INVENTORY_MAX];
    if (known_valid) {
        for (size_t i = 0; i < count; i++) {
            const known_workload *was = NULL;
            for (size_t k = 0; k < known_count; k++) {
                if (strcmp(known[k].id, now[i].c->id) == 0) {
                    was = &known[k];
                }
            }
            const char *state = now[i].state;
            if (was == NULL) {
                journal_add(now[i].c->id, now[i].c->name, "APPEARED", NULL, state, NULL);
            } else if (was->kind != now[i].c->kind || strcmp(was->instance, now[i].c->instance) != 0) {
                journal_add(now[i].c->id, was->name, "REMOVED", was->state[0] ? was->state : NULL, NULL, NULL);
                journal_add(now[i].c->id, now[i].c->name, "APPEARED", NULL, state, NULL);
            } else if (was->state[0] != '\0' && state != NULL && strcmp(was->state, state) != 0) {
                journal_add(now[i].c->id, now[i].c->name, "STATE_CHANGED", was->state, state, NULL);
            }
        }
        for (size_t k = 0; k < known_count; k++) {
            int still = 0;
            for (size_t i = 0; i < count; i++) {
                still |= strcmp(known[k].id, now[i].c->id) == 0;
            }
            if (!still) {
                journal_add(known[k].id, known[k].name, "REMOVED", known[k].state[0] ? known[k].state : NULL, NULL, NULL);
            }
        }
    }
    /* Keep the last known state through a gap, only for the same runtime instance. */
    static known_workload next[RVD_INVENTORY_MAX];
    for (size_t i = 0; i < count; i++) {
        before_state[i] = NULL;
        for (size_t k = 0; known_valid && k < known_count; k++) {
            if (strcmp(known[k].id, now[i].c->id) == 0 && known[k].kind == now[i].c->kind &&
                strcmp(known[k].instance, now[i].c->instance) == 0 && known[k].state[0] != '\0') {
                before_state[i] = known[k].state;
            }
        }
        known_workload *w = &next[i];
        memset(w, 0, sizeof *w);
        strcpy(w->id, now[i].c->id);
        strcpy(w->name, now[i].c->name);
        w->kind = now[i].c->kind;
        strcpy(w->instance, now[i].c->instance);
        const char *keep = now[i].state != NULL ? now[i].state : before_state[i];
        if (keep != NULL) {
            snprintf(w->state, sizeof w->state, "%s", keep);
        }
    }
    memcpy(known, next, count * sizeof next[0]);
    known_count = count;
    known_valid = 1;
}

static void put_nullable(output *out, int present, const char *text)
{
    if (present) {
        put_string(out, text);
    } else {
        put(out, "null");
    }
}

static void put_actions(output *out, rvd_kind kind, const char *state)
{
    const char *list = "";
    if (state == NULL) {
        list = "";
    } else if (strcmp(state, "running") == 0) {
        list = "\"STOP\",\"PAUSE\"";
    } else if (strcmp(state, "paused") == 0) {
        list = "\"RESUME\"";
    } else if (strcmp(state, "suspended") == 0) {
        list = "\"RESUME\",\"STOP\"";
    } else if (strcmp(state, "exited") == 0 || strcmp(state, "stopped") == 0 || strcmp(state, "shutoff") == 0 ||
               strcmp(state, "created") == 0 || strcmp(state, "configured") == 0 || strcmp(state, "crashed") == 0) {
        list = "\"START\"";
    }
    int force = !is_podman(kind) && state != NULL &&
                (strcmp(state, "running") == 0 || strcmp(state, "paused") == 0 || strcmp(state, "shutting-down") == 0 ||
                 strcmp(state, "blocked") == 0 || strcmp(state, "suspended") == 0);
    put(out, "[%s%s%s]", list, force && list[0] ? "," : "", force ? "\"FORCE_STOP\"" : "");
}

static int desktop_snapshot_locked(int protocol, const char *since_text, output *out);

static int desktop_snapshot(int protocol, const char *since_text, output *out)
{
    pthread_mutex_lock(&overview_lock);
    int length = desktop_snapshot_locked(protocol, since_text, out);
    pthread_mutex_unlock(&overview_lock);
    return length;
}

static int desktop_snapshot_locked(int protocol, const char *since_text, output *out)
{
    const rvd_inventory *inventory = rvd_inventory_current();
    const char *states[RVD_INVENTORY_MAX];
    observe_states(protocol, states);
    observed now[RVD_INVENTORY_MAX];
    size_t count = 0;
    for (size_t i = 0; i < inventory->count; i++) {
        if (rvd_kind_min_protocol(inventory->entries[i].kind) <= protocol) {
            now[count].c = &inventory->entries[i];
            now[count].state = states[i];
            count++;
        }
    }
    journal_observe(now, count);
    long long newest = journal_last < 0 ? 0 : journal_last;
    int have_since = 0;
    long long since = 0;
    if (since_text != NULL && since_text[0] != '\0') {
        char *end;
        errno = 0;
        since = strtoll(since_text, &end, 10);
        have_since = *end == '\0' && errno == 0 && (since_text[0] == '-' || (since_text[0] >= '0' && since_text[0] <= '9'));
    }
    int reset = 0;
    if (have_since) {
        long long oldest = journal_count ? journal[journal_first].seq : -1;
        reset = since > newest || (journal_count && oldest > since + 1);
    }
    put(out, "{\"cursor\":%lld,\"reset\":%s,\"workloads\":[", newest, reset ? "true" : "false");
    for (size_t i = 0; i < count; i++) {
        const rvd_compartment *c = now[i].c;
        const char *state = now[i].state != NULL ? now[i].state : "unavailable";
        int vm_running = !is_podman(c->kind) && strcmp(state, "running") == 0;
        put(out, "%s{\"id\":", i ? "," : "");
        put_string(out, c->id);
        put(out, ",\"name\":");
        put_string(out, c->name);
        put(out, ",\"kind\":\"%s\",\"instanceId\":\"%s\",\"group\":", rvd_kind_name(c->kind), c->instance);
        put_nullable(out, c->group[0] != '\0', c->group);
        put(out, ",\"state\":\"%s\",\"actions\":", state);
        put_actions(out, c->kind, strcmp(state, "unavailable") == 0 ? NULL : state);
        put(out, ",\"display\":%s,\"console\":%s,\"exportable\":false}", vm_running ? "true" : "false",
            vm_running ? "true" : "false");
    }
    put(out, "],\"events\":[");
    const char *separator = "";
    for (size_t k = 0; have_since && !reset && k < journal_count; k++) {
        const journal_event *e = &journal[(journal_first + k) % JOURNAL_CAPACITY];
        if (e->seq <= since) {
            continue;
        }
        put(out, "%s{\"seq\":%lld,\"id\":", separator, e->seq);
        put_string(out, e->id);
        put(out, ",\"name\":");
        put_string(out, e->name);
        put(out, ",\"kind\":\"%s\",\"from\":", e->kind);
        put_nullable(out, e->has_from, e->from);
        put(out, ",\"to\":");
        put_nullable(out, e->has_to, e->to);
        put(out, ",\"message\":");
        put_nullable(out, e->has_message, e->message);
        put(out, "}");
        separator = ",";
    }
    put(out, "]}");
    return out->used;
}

static void lifecycle_invalid(output *out, const char *reason)
{
    put(out, "{\"type\":\"invalid\",\"reason\":");
    put_string(out, reason);
    put(out, "}");
}

static void lifecycle_failed(output *out, const char *reason, int code)
{
    put(out, "{\"type\":\"failed\",\"reason\":");
    put_string(out, reason);
    if (code >= 0) {
        put(out, ",\"exitCode\":%d}", code);
    } else {
        put(out, ",\"exitCode\":null}");
    }
}

static void observe(const rvd_compartment *c, const char *expected, rvd_observation *obs)
{
    if (c->kind == RVD_KIND_ROOTLESS_PODMAN) {
        rvd_observe_podman(c->instance, obs);
    } else if (c->kind == RVD_KIND_INTEGRATED_CONTAINER) {
        rvd_observe_integrated(c->instance, obs);
    } else {
        rvd_observe_vm(libvirt_uri(c->kind), c->instance, expected, obs);
    }
}

/* compartment-inspect: the provider's own inspect, as the Kotlin backends' execute(Inspect) did. */
static void inspect_compartment(const rvd_compartment *c, output *out)
{
    rvd_observation obs;
    if (rvd_operation_begin(c->instance) != 0) {
        const char *busy = is_podman(c->kind) ? "A Podman operation is already running. Try again after it completes"
                                              : "A libvirt QEMU operation is already running. Try again after it completes";
        lifecycle_failed(out, busy, -1);
        rvd_compat_record_failure(c->id, c->name, busy);
        return;
    }
    if (is_podman(c->kind)) {
        rvd_observe_podman(c->instance, &obs); /* an integrated container's lifecycle is plain Podman's */
    } else {
        rvd_observe_vm(libvirt_uri(c->kind), c->instance, NULL, &obs);
    }
    rvd_operation_end(c->instance);
    if (obs.reply == RVD_OBS_UNAVAILABLE) {
        put(out, "{\"type\":\"unavailable\",\"reason\":");
        put_string(out, obs.reason);
        put(out, "}");
        rvd_compat_record_failure(c->id, c->name, obs.reason);
    } else if (obs.reply == RVD_OBS_FAILED) {
        lifecycle_failed(out, obs.reason, obs.code);
        rvd_compat_record_failure(c->id, c->name, obs.reason);
    } else {
        put(out, "{\"type\":\"completed\",\"operation\":\"inspect\",\"containerId\":\"%s\",\"state\":\"%s\"}",
            c->instance, obs.state);
    }
}

/* ----- acting on a workload (Kotlin compartmentLifecycle, RootlessPodman, LibvirtQemuSession) ----- */

static int compare_names(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static int guarantee_required(const rvd_compartment *c, int guarantee);

/* Writes a lifecycle reply, recording a failure in the desktop journal as the Kotlin daemon did. */
static void lifecycle_reply(const rvd_compartment *c, output *out, rvd_lifecycle_kind kind, int code, const char *reason)
{
    if (kind == RVD_LIFECYCLE_FAILED) {
        lifecycle_failed(out, reason, code);
    } else {
        put(out, "{\"type\":\"unavailable\",\"reason\":");
        put_string(out, reason);
        put(out, "}");
    }
    rvd_compat_record_failure(c->id, c->name, reason);
}

static void completed(output *out, const char *operation, const char *instance, const char *state)
{
    put(out, "{\"type\":\"completed\",\"operation\":\"%s\",\"containerId\":\"%s\",\"state\":", operation, instance);
    if (state != NULL) {
        put(out, "\"%s\"}", state);
    } else {
        put(out, "null}");
    }
}

static int begin_operation(const rvd_compartment *c, output *out)
{
    if (rvd_operation_begin(c->instance) == 0) {
        return 0;
    }
    lifecycle_reply(c, out, RVD_LIFECYCLE_FAILED, -1,
                    is_podman(c->kind) ? "A Podman operation is already running. Try again after it completes"
                                       : "A libvirt QEMU operation is already running. Try again after it completes");
    return -1;
}

static void podman_action(const rvd_compartment *c, const char *operation, output *out)
{
    if (begin_operation(c, out) != 0) {
        return;
    }
    rvd_lifecycle_reply r;
    rvd_podman_action(c->instance, operation, &r);
    rvd_operation_end(c->instance);
    if (r.kind == RVD_LIFECYCLE_COMPLETED) {
        completed(out, operation, c->instance, NULL);
    } else {
        lifecycle_reply(c, out, r.kind, r.code, r.reason);
    }
}

/* Kotlin failureWithReason: the provider's own words when it gave them. */
static void with_reason(char *buf, size_t size, const char *prefix, const char *text, const char *fallback)
{
    if (text == NULL || text[0] == '\0') {
        snprintf(buf, size, "%s", fallback);
        return;
    }
    char cleaned[256];
    size_t o = 0;
    for (size_t i = 0; text[i] && o < 200; i++) {
        if ((unsigned char)text[i] >= 0x20 && text[i] != 0x7f) {
            cleaned[o++] = text[i];
        }
    }
    cleaned[o] = '\0';
    char *start = cleaned;
    while (*start == ' ' || *start == '\t') {
        start++;
    }
    size_t n = strlen(start);
    while (n > 0 && (start[n - 1] == ' ' || start[n - 1] == '\t' || start[n - 1] == '.')) {
        n--;
    }
    if (n == 0 && start[0] == '\0') {
        snprintf(buf, size, "%s", fallback);
        return;
    }
    snprintf(buf, size, "%s: %.*s.", prefix, (int)n, start);
}

#define EXECUTION_CHANGED_EXIT 84

/* Kotlin activationFailure: a start or resume that libvirt refused. */
static void activation_failure(const rvd_compartment *c, int code, const char *text, output *out)
{
    const char *unavailable = NULL;
    switch (code) {
    case 77:
        unavailable = "Unmet guarantee: SEPARATE_KERNEL. The enrolled domain lacks verified full-system QEMU or KVM "
                      "configuration.";
        break;
    case 78:
        unavailable = "Unmet guarantee: MEDIATED_FILES. The enrolled VM directly maps a host directory outside Mytop file "
                      "mediation.";
        break;
    case 79:
        unavailable = "Unmet guarantee: MEDIATED_FILES. Mytop has no verified file mediation for the enrolled VM.";
        break;
    case 80:
        unavailable = "Unmet guarantee: MEDIATED_FILES. The enrolled VM uses an external filesystem service outside "
                      "verified Mytop file mediation.";
        break;
    case 81:
        unavailable = "The enrolled VM is no longer paused or suspended. Refresh its status.";
        break;
    default:
        break;
    }
    if (unavailable != NULL) {
        lifecycle_reply(c, out, RVD_LIFECYCLE_UNAVAILABLE, -1, unavailable);
        return;
    }
    char reason[600];
    with_reason(reason, sizeof reason, "Libvirt could not start the VM", text,
                "Libvirt could not activate the enrolled VM. Check the service log and refresh its state.");
    lifecycle_reply(c, out, RVD_LIFECYCLE_FAILED, code, reason);
}

static const char *connection_hint(rvd_kind kind)
{
    return kind == RVD_KIND_LIBVIRT_QEMU_SYSTEM
               ? "Check that python3-libvirt is installed and that libvirt's own authorization lets this user open "
                 "qemu:///system (polkit, or membership of the group that owns /run/libvirt/libvirt-sock). Nothing is run "
                 "as root for you."
               : "Check that python3-libvirt is installed and the service user can open qemu:///session.";
}

/* A VM operation that is not bound to an execution. */
static void vm_action(const rvd_compartment *c, const char *operation, int kernel, int files, output *out)
{
    if (begin_operation(c, out) != 0) {
        return;
    }
    char text[256];
    const char *uri = libvirt_uri(c->kind);
    int code = rvd_vm_action(uri, c->instance, operation, kernel, files, -1, text, sizeof text);
    rvd_operation_end(c->instance);
    if (code == 0) {
        int stop = strcmp(operation, "stop") == 0;
        if (stop) {
            rvd_vm_forget_execution(uri, c->instance);
        }
        completed(out, operation, c->instance, stop ? "shutoff" : NULL);
        return;
    }
    const char *message = code == 85 ? text : NULL;
    char reason[600];
    if (strcmp(operation, "start") == 0 || strcmp(operation, "resume") == 0) {
        activation_failure(c, code, message, out);
    } else if (strcmp(operation, "pause") == 0) {
        if (code == 82) {
            lifecycle_reply(c, out, RVD_LIFECYCLE_UNAVAILABLE, -1, "The enrolled VM is no longer running. Refresh its status.");
        } else {
            with_reason(reason, sizeof reason, "Libvirt could not pause the VM", message,
                        "Libvirt could not pause the enrolled VM. Check the service log and refresh its state.");
            lifecycle_reply(c, out, RVD_LIFECYCLE_FAILED, code, reason);
        }
    } else if (code == 87) {
        lifecycle_reply(c, out, RVD_LIFECYCLE_FAILED, -1,
                        "Shutdown was requested, but the VM did not confirm it stopped. Refresh its status.");
    } else if (code == 86) {
        lifecycle_reply(c, out, RVD_LIFECYCLE_FAILED, -1,
                        "The VM crashed before a clean shutdown could be confirmed. Refresh its status.");
    } else if (code == 83 || code == EXECUTION_CHANGED_EXIT) {
        lifecycle_reply(c, out, RVD_LIFECYCLE_UNAVAILABLE, -1,
                        "The enrolled VM is no longer active or its execution changed. Refresh its status.");
    } else {
        char fallback[400];
        snprintf(fallback, sizeof fallback, "The libvirt QEMU operation failed. %s Check that the domain UUID exists",
                 connection_hint(c->kind));
        with_reason(reason, sizeof reason, "Libvirt could not stop the VM", message, fallback);
        lifecycle_reply(c, out, RVD_LIFECYCLE_FAILED, code, reason);
    }
}

/* Kotlin mutateObserved: an operation bound to the execution the caller saw. */
static void vm_observed(const rvd_compartment *c, const char *operation, int kernel, int files, const char *execution,
                        output *out)
{
    if (begin_operation(c, out) != 0) {
        return;
    }
    const char *uri = libvirt_uri(c->kind);
    char current[65];
    int domain_id = 0;
    rvd_vm_execution(uri, c->instance, current, &domain_id);
    if (current[0] == '\0' || strcmp(current, execution) != 0) {
        rvd_operation_end(c->instance);
        lifecycle_reply(c, out, RVD_LIFECYCLE_UNAVAILABLE, -1, RVD_EXECUTION_CHANGED);
        return;
    }
    char text[256];
    int code = rvd_vm_action(uri, c->instance, operation, kernel, files, domain_id, text, sizeof text);
    rvd_operation_end(c->instance);
    int stop = strcmp(operation, "stop") == 0, force = strcmp(operation, "force-stop") == 0;
    if (code == 0) {
        if (stop || force) {
            rvd_vm_forget_execution(uri, c->instance);
        }
        completed(out, operation, c->instance, stop ? "shutoff" : NULL);
        return;
    }
    const char *message = code == 85 ? text : NULL;
    char reason[600], prefix[64], fallback[96];
    if (code == EXECUTION_CHANGED_EXIT) {
        lifecycle_reply(c, out, RVD_LIFECYCLE_UNAVAILABLE, -1, RVD_EXECUTION_CHANGED);
    } else if (stop && code == 87) {
        lifecycle_reply(c, out, RVD_LIFECYCLE_FAILED, -1,
                        "Shutdown was requested, but the VM did not confirm it stopped. Refresh its status.");
    } else if (stop && code == 86) {
        lifecycle_reply(c, out, RVD_LIFECYCLE_FAILED, -1,
                        "The VM crashed before a clean shutdown could be confirmed. Refresh its status.");
    } else if (strcmp(operation, "resume") == 0) {
        activation_failure(c, code, message, out);
    } else {
        snprintf(prefix, sizeof prefix, "Libvirt could not %s the VM", operation);
        snprintf(fallback, sizeof fallback, "Libvirt could not %s the selected VM. Refresh its status.", operation);
        with_reason(reason, sizeof reason, prefix, message, fallback);
        lifecycle_reply(c, out, RVD_LIFECYCLE_FAILED, code, reason);
    }
}

/* compartment-VERB ID [RUNTIME [EXECUTION]]: the Kotlin checks, in its order, then inspect; the verbs that act are J4c. */
static int compartment_lifecycle(const char *command, int protocol, output *out)
{
    const char *space = strchr(command, ' ');
    const char *rest = space ? space + 1 : "";
    char fields[3][232];
    size_t n = 0;
    /* split(' ', limit = 3): the third field keeps any further spaces */
    while (n < 3) {
        const char *next = n < 2 ? strchr(rest, ' ') : NULL;
        size_t length = next ? (size_t)(next - rest) : strlen(rest);
        if (length >= sizeof fields[n]) {
            length = sizeof fields[n] - 1;
        }
        memcpy(fields[n], rest, length);
        fields[n][length] = '\0';
        n++;
        if (next == NULL) {
            break;
        }
        rest = next + 1;
    }
    char verb[64];
    size_t verb_length = (size_t)(space ? space - command : (long)strlen(command)) - strlen("compartment-");
    if (verb_length >= sizeof verb) {
        verb_length = sizeof verb - 1;
    }
    memcpy(verb, command + strlen("compartment-"), verb_length);
    verb[verb_length] = '\0';
    const rvd_compartment *c = rvd_inventory_find(fields[0], protocol);
    if (c == NULL) {
        lifecycle_invalid(out, "Unknown compartment ID");
        return out->used;
    }
    if (n > 1 && strcmp(fields[1], c->instance) != 0) {
        lifecycle_invalid(out, "The selected workload differs from the enrolled runtime. Refresh the compartment list.");
        return out->used;
    }
    int vm = !is_podman(c->kind);
    int bindable = strcmp(verb, "pause") == 0 || strcmp(verb, "resume") == 0 || strcmp(verb, "stop") == 0 ||
                   strcmp(verb, "force-stop") == 0;
    if (n > 2 && (!vm || !bindable || !full_container_id(fields[2]))) {
        lifecycle_invalid(out, "Execution binding is available only for VM pause, resume, and stop");
        return out->used;
    }
    if (strcmp(verb, "inspect") != 0 && n < 2) {
        char reason[128];
        snprintf(reason, sizeof reason, "%s requires the expected runtime ID", verb);
        lifecycle_invalid(out, reason);
        return out->used;
    }
    const char *execution = n > 2 ? fields[2] : NULL;
    if (execution != NULL && vm && strcmp(verb, "resume") != 0) {
        vm_observed(c, verb, 0, 0, execution, out);
        return out->used;
    }
    if (strcmp(verb, "pause") == 0) {
        if (vm) {
            vm_action(c, "pause", 0, 0, out);
        } else {
            podman_action(c, "pause", out);
        }
        return out->used;
    }
    int start = strcmp(verb, "start") == 0;
    if (strcmp(verb, "resume") == 0 || start) {
        /* A VM checks its kernel and file mediation as it starts; anything else required is unmet before it starts. */
        int kernel = vm && guarantee_required(c, 0), files = vm && guarantee_required(c, 2);
        const char *names[RVD_GUARANTEES];
        size_t unmet = 0;
        for (size_t i = 0; i < c->guarantee_count; i++) {
            int g = c->guarantees[i];
            if (!((g == 0 && kernel) || (g == 2 && files))) {
                names[unmet++] = rvd_guarantee_name(g);
            }
        }
        if (unmet > 0) {
            qsort(names, unmet, sizeof names[0], compare_names);
            char reason[256] = "Unmet guarantees: ";
            for (size_t i = 0; i < unmet; i++) {
                snprintf(reason + strlen(reason), sizeof reason - strlen(reason), "%s%s", i ? ", " : "", names[i]);
            }
            lifecycle_reply(c, out, RVD_LIFECYCLE_UNAVAILABLE, -1, reason);
            return out->used;
        }
        if (!start) {
            if (execution != NULL && vm) {
                vm_observed(c, "resume", kernel, files, execution, out);
            } else if (vm) {
                vm_action(c, "resume", kernel, files, out);
            } else {
                podman_action(c, "resume", out);
            }
            return out->used;
        }
        if (vm) {
            vm_action(c, "start", kernel, files, out);
        } else {
            podman_action(c, "start", out);
        }
        return out->used;
    }
    if (strcmp(verb, "stop") == 0) {
        if (vm) {
            vm_action(c, "stop", 0, 0, out);
        } else {
            podman_action(c, "stop", out);
        }
        return out->used;
    }
    if (strcmp(verb, "inspect") == 0) {
        inspect_compartment(c, out);
        return out->used;
    }
    lifecycle_invalid(out, "Expected compartment-start, compartment-inspect, compartment-stop, compartment-pause, or "
                           "compartment-resume");
    return out->used;
}

/* ----- per-workload reads (Kotlin Main.kt: compartmentCapabilities, forSelectedVm, compartmentEnter, ...) ----- */

/* Splits `text` on single spaces like Kotlin's split(' ', limit). Returns the field count. */
static size_t split_fields(const char *text, char fields[][232], size_t limit)
{
    size_t n = 0;
    const char *rest = text;
    while (n < limit) {
        const char *next = n + 1 < limit ? strchr(rest, ' ') : NULL;
        size_t length = next ? (size_t)(next - rest) : strlen(rest);
        if (length >= 232) {
            length = 231;
        }
        memcpy(fields[n], rest, length);
        fields[n][length] = '\0';
        n++;
        if (next == NULL) {
            break;
        }
        rest = next + 1;
    }
    return n;
}

/* The words after the request name, as Kotlin's substringAfter(' '). */
static const char *arguments_of(const char *command)
{
    const char *space = strchr(command, ' ');
    return space ? space + 1 : command;
}

static int compartment_id_text(const char *text)
{
    size_t length = strlen(text);
    if (length < 1 || length > 64 || text[0] < 'a' || text[0] > 'z') {
        return 0;
    }
    for (const char *p = text; *p; p++) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '-')) {
            return 0;
        }
    }
    return 1;
}

static void unavailable_reply(output *out, const char *reason)
{
    put(out, "{\"type\":\"unavailable\",\"reason\":");
    put_string(out, reason);
    put(out, "}");
}

typedef struct {
    const rvd_compartment *c;
    const char *refusal;          /* the Unavailable reason, when there is no report */
    rvd_observation obs;
    int separate_kernel;          /* effective */
    rvd_residuals residual;       /* effective */
    const char *unavailable;      /* runtimeUnavailableReason */
} capability_report;

static void put_guarantees_from(output *out, const int *items, size_t count)
{
    put(out, "[");
    for (size_t i = 0; i < count; i++) {
        put(out, "%s\"%s\"", i ? "," : "", rvd_guarantee_name(items[i]));
    }
    put(out, "]");
}

static void put_residuals(output *out, const rvd_residuals *set)
{
    put(out, "[");
    for (int i = 0; i < set->count; i++) {
        put(out, "%s\"%s\"", i ? "," : "", rvd_residual_name(set->items[i]));
    }
    put(out, "]");
}

/* The Kotlin compartmentCapabilities for "ID INSTANCE [EXECUTION]". */
static void capabilities_for(const char *arguments, int protocol, capability_report *r)
{
    memset(r, 0, sizeof *r);
    char fields[3][232];
    size_t n = split_fields(arguments, fields, 3);
    r->c = rvd_inventory_find(fields[0], protocol);
    if (r->c == NULL) {
        r->refusal = "Unknown compartment ID";
        return;
    }
    if (n < 2 || strcmp(fields[1], r->c->instance) != 0) {
        r->refusal = "The selected workload differs from the enrolled runtime. Refresh the compartment list.";
        return;
    }
    int vm = !is_podman(r->c->kind);
    const char *expected = n > 2 ? fields[2] : NULL;
    if (expected != NULL && (!vm || !full_container_id(expected))) {
        r->refusal = RVD_EXECUTION_CHANGED;
        return;
    }
    if (rvd_operation_begin(r->c->instance) != 0) {
        memset(&r->obs, 0, sizeof r->obs);
        r->obs.reply = RVD_OBS_FAILED;
        r->obs.code = -1;
        snprintf(r->obs.reason, sizeof r->obs.reason, "%s",
                 vm ? "A libvirt QEMU operation is already running. Try again after it completes"
                    : "A Podman operation is already running. Try again after it completes");
    } else {
        observe(r->c, expected, &r->obs);
        rvd_operation_end(r->c->instance);
    }
    const char *execution = r->obs.observed && r->obs.execution[0] ? r->obs.execution : NULL;
    if (expected != NULL && (execution == NULL || strcmp(execution, expected) != 0)) {
        r->refusal = RVD_EXECUTION_CHANGED;
        return;
    }
    if (!vm) {
        rvd_residuals_add(&r->residual, RVD_SHARED_HOST_KERNEL);
    }
    if (r->obs.observed && (!vm || execution != NULL)) {
        r->separate_kernel = r->obs.separate_kernel;
        for (int i = 0; i < r->obs.residual.count; i++) {
            rvd_residuals_add(&r->residual, r->obs.residual.items[i]);
        }
    }
    if (r->obs.reply != RVD_OBS_COMPLETED) {
        r->unavailable = r->obs.reason;
    } else if (vm && r->obs.domain_id > 0 && execution == NULL) {
        r->unavailable = RVD_EXECUTION_CHANGED;
    }
}

static int guarantee_required(const rvd_compartment *c, int guarantee)
{
    for (size_t i = 0; i < c->guarantee_count; i++) {
        if (c->guarantees[i] == guarantee) {
            return 1;
        }
    }
    return 0;
}

static int compartment_capabilities(const char *command, int protocol, output *out)
{
    capability_report r;
    capabilities_for(arguments_of(command), protocol, &r);
    if (r.refusal != NULL) {
        unavailable_reply(out, r.refusal);
        return out->used;
    }
    const rvd_compartment *c = r.c;
    put(out, "{\"type\":\"report\",\"compartmentId\":\"%s\",\"capabilities\":{\"runtime\":{\"backend\":\"%s\","
             "\"instanceId\":\"%s\"},\"effectiveGuarantees\":%s,\"residualAuthority\":",
        c->id, rvd_kind_name(c->kind), c->instance, r.separate_kernel ? "[\"SEPARATE_KERNEL\"]" : "[]");
    put_residuals(out, &r.residual);
    put(out, "},\"requiredGuarantees\":");
    put_guarantees_from(out, c->guarantees, c->guarantee_count);
    int unmet[RVD_GUARANTEES];
    size_t unmet_count = 0;
    for (size_t i = 0; i < c->guarantee_count; i++) {
        if (!(c->guarantees[i] == 0 && r.separate_kernel)) {
            unmet[unmet_count++] = c->guarantees[i];
        }
    }
    put(out, ",\"unmetGuarantees\":");
    put_guarantees_from(out, unmet, unmet_count);
    put(out, ",\"runtimeState\":");
    put_nullable(out, r.obs.observed, r.obs.state);
    put(out, ",\"runtimeUnavailableReason\":");
    put_nullable(out, r.unavailable != NULL, r.unavailable);
    put(out, ",\"plannedGuarantees\":%s,\"plannedResidualAuthority\":",
        r.obs.observed && r.obs.planned_separate_kernel ? "[\"SEPARATE_KERNEL\"]" : "[]");
    if (r.obs.observed) {
        put_residuals(out, &r.obs.planned_residual);
    } else {
        put(out, "[]");
    }
    put(out, ",\"executionId\":");
    put_nullable(out, r.obs.observed && r.obs.execution[0], r.obs.execution);
    put(out, "}");
    return out->used;
}

/* desktop-isolation ID INSTANCE: the Kotlin isolationPanel over the capability report. */
static int desktop_isolation(const char *id, const char *instance, int protocol, output *out)
{
    char arguments[464];
    snprintf(arguments, sizeof arguments, "%s %s", id, instance);
    capability_report r;
    capabilities_for(arguments, protocol, &r);
    if (r.refusal != NULL) {
        unavailable_reply(out, r.refusal);
        return out->used;
    }
    const rvd_compartment *c = r.c;
    int observed = r.obs.observed && r.unavailable == NULL;
    put(out, "{\"type\":\"panel\",\"compartmentId\":\"%s\",\"kind\":\"%s\",\"runtimeState\":", c->id, rvd_kind_name(c->kind));
    put_nullable(out, r.obs.observed, r.obs.state);
    put(out, ",\"claims\":[");
    int proven_set[RVD_GUARANTEES] = {0};
    for (int g = 0; g < RVD_GUARANTEES; g++) {
        int proven = observed && g == 0 && r.separate_kernel;
        proven_set[g] = proven;
        int planned = g == 0 && r.obs.observed && r.obs.planned_separate_kernel;
        char evidence[600];
        if (proven) {
            if (r.obs.execution[0]) {
                snprintf(evidence, sizeof evidence, "Observed on the running instance (execution %.12s)", r.obs.execution);
            } else {
                snprintf(evidence, sizeof evidence, "Observed on the running instance");
            }
        } else if (planned) {
            snprintf(evidence, sizeof evidence, "Planned for the next start; not enforced yet");
        } else if (!observed) {
            snprintf(evidence, sizeof evidence, "%s", r.unavailable ? r.unavailable : "The workload was not observed");
        } else {
            snprintf(evidence, sizeof evidence, "No evidence from the daemon");
        }
        put(out, "%s{\"guarantee\":\"%s\",\"required\":%s,\"verdict\":\"%s\",\"evidence\":", g ? "," : "",
            rvd_guarantee_name(g), guarantee_required(c, g) ? "true" : "false", proven ? "PROVEN" : "NOT_PROVEN");
        put_string(out, evidence);
        put(out, "}");
    }
    put(out, "],\"residual\":[");
    const char *separator = "";
    for (int a = 0; a < RVD_RESIDUALS; a++) {
        if (rvd_residuals_has(&r.residual, a)) {
            put(out, "%s{\"authority\":\"%s\",\"planned\":false,\"text\":", separator, rvd_residual_name(a));
            put_string(out, rvd_residual_text(a));
            put(out, "}");
            separator = ",";
        }
    }
    for (int a = 0; r.obs.observed && a < RVD_RESIDUALS; a++) {
        if (rvd_residuals_has(&r.obs.planned_residual, a) && !rvd_residuals_has(&r.residual, a)) {
            put(out, "%s{\"authority\":\"%s\",\"planned\":true,\"text\":", separator, rvd_residual_name(a));
            put_string(out, rvd_residual_text(a));
            put(out, "}");
            separator = ",";
        }
    }
    put(out, "],\"unmet\":[");
    separator = "";
    for (size_t i = 0; i < c->guarantee_count; i++) {
        if (!proven_set[c->guarantees[i]]) {
            put(out, "%s\"%s\"", separator, rvd_guarantee_name(c->guarantees[i]));
            separator = ",";
        }
    }
    put(out, "],\"note\":\"Only guarantees the daemon observed are marked proven. A guarantee that is not proven is not "
             "claimed, even if it may hold.\"}");
    return out->used;
}

/* The Kotlin forSelectedVm. Returns the compartment, or NULL with the refusal in *refusal. */
static const rvd_compartment *selected_vm(const char *arguments, int protocol, const char **expected, char fields[3][232],
                                          const char **refusal)
{
    size_t n = split_fields(arguments, fields, 3);
    const rvd_compartment *c = rvd_inventory_find(fields[0], protocol);
    *expected = NULL;
    if (c == NULL) {
        *refusal = "Unknown compartment ID";
        return NULL;
    }
    if (is_podman(c->kind)) {
        *refusal = "A VM is required";
        return NULL;
    }
    if (n < 2 || strcmp(fields[1], c->instance) != 0) {
        *refusal = "The selected VM differs from the enrolled UUID. Refresh the compartment list.";
        return NULL;
    }
    if (n > 2) {
        if (!full_container_id(fields[2])) {
            *refusal = RVD_EXECUTION_CHANGED;
            return NULL;
        }
        *expected = fields[2];
    }
    return c;
}

static int vm_config(const char *command, int protocol, output *out)
{
    char fields[3][232];
    const char *expected, *refusal = NULL;
    const rvd_compartment *c = selected_vm(arguments_of(command), protocol, &expected, fields, &refusal);
    if (c == NULL) {
        unavailable_reply(out, refusal);
        return out->used;
    }
    if (expected != NULL) {
        unavailable_reply(out, "Specify only the selected enrolled VM UUID.");
        return out->used;
    }
    int length = rvd_vm_config(libvirt_uri(c->kind), c->id, c->instance, out->buf, out->capacity);
    out->used = length;
    return length;
}

/* compartment-display and compartment-console (LibvirtDisplayPreview.kt, LibvirtSerialConsole.kt): a capture bound to
 * the VM's activation, in one of the two preview slots and the runtime's operation slot. */
static int vm_preview(const char *command, int protocol, output *out)
{
    int display = starts_with(command, "compartment-display ");
    if (rvd_preview_acquire() != 0) {
        unavailable_reply(out, "Two VM captures are in progress. Wait a moment and try again.");
        return out->used;
    }
    char fields[3][232];
    const char *expected, *refusal = NULL;
    const rvd_compartment *c = selected_vm(arguments_of(command), protocol, &expected, fields, &refusal);
    if (c == NULL) {
        unavailable_reply(out, refusal);
        rvd_preview_release();
        return out->used;
    }
    if (rvd_operation_begin(c->instance) != 0) {
        unavailable_reply(out, "A libvirt QEMU operation is already running. Try again after it completes");
        rvd_preview_release();
        return out->used;
    }
    const char *uri = libvirt_uri(c->kind);
    char execution[65], after[65];
    int domain_id, after_id;
    rvd_vm_execution(uri, c->instance, execution, &domain_id);
    char reason[200] = "";
    if (execution[0] == '\0') {
        snprintf(reason, sizeof reason, "Could not verify the active VM execution. Refresh its status.");
    } else if (expected != NULL && strcmp(expected, execution) != 0) {
        snprintf(reason, sizeof reason, "%s", RVD_EXECUTION_CHANGED);
    }
    rvd_vm_image image = {{0}, NULL, 0};
    char console[1024];
    size_t console_length = 0;
    int code = RVD_PREVIEW_FAILED;
    if (reason[0] == '\0') {
        code = display ? rvd_vm_screenshot(uri, c->instance, domain_id, &image, reason, sizeof reason)
                       : rvd_vm_console(uri, c->instance, domain_id, console, &console_length, reason, sizeof reason);
        if (code == RVD_PREVIEW_EXECUTION_CHANGED) {
            snprintf(reason, sizeof reason, "%s", RVD_EXECUTION_CHANGED);
        } else if (code == RVD_PREVIEW_OK) {
            rvd_vm_execution(uri, c->instance, after, &after_id);
            if (strcmp(after, execution) != 0 || after_id != domain_id) {
                code = RVD_PREVIEW_EXECUTION_CHANGED;
                snprintf(reason, sizeof reason, "%s", RVD_EXECUTION_CHANGED);
            }
        }
    }
    rvd_operation_end(c->instance);
    rvd_preview_release();
    if (code != RVD_PREVIEW_OK) {
        free(image.data);
        unavailable_reply(out, reason);
        return out->used;
    }
    char *encoded = display ? rvd_base64(image.data, image.length) : rvd_base64((unsigned char *)console, console_length);
    free(image.data);
    if (encoded == NULL) {
        unavailable_reply(out, display ? "Could not capture the active VM display. See the service log."
                                       : "Could not read a safe serial console from the active VM. See the service log.");
        return out->used;
    }
    /* the image is asked once, into the whole reply limit (workers.c); one that still does not fit is refused, as the
     * Kotlin daemon refused one over its own limit */
    if (strlen(encoded) + 1024 > out->capacity) {
        free(encoded);
        unavailable_reply(out, "The VM display exceeded the 8 MiB preview limit");
        return out->used;
    }
    put(out, "{\"type\":\"captured\",\"compartmentId\":");
    put_string(out, c->id);
    put(out, ",\"instanceId\":");
    put_string(out, c->instance);
    if (display) {
        put(out, ",\"mimeType\":");
        put_string(out, image.mime);
        put(out, ",\"imageBase64\":\"%s\"", encoded);
    } else {
        put(out, ",\"outputBase64\":\"%s\"", encoded);
    }
    put(out, ",\"executionId\":");
    put_string(out, execution);
    put(out, "}");
    free(encoded);
    return out->used;
}

static int execution_current(const char *command, int protocol, output *out)
{
    char fields[3][232];
    const char *expected, *refusal = NULL;
    const rvd_compartment *c = selected_vm(arguments_of(command), protocol, &expected, fields, &refusal);
    int current = 0;
    if (c != NULL && expected != NULL) {
        char execution[65];
        int domain_id;
        rvd_vm_execution(libvirt_uri(c->kind), c->instance, execution, &domain_id);
        current = execution[0] != '\0' && strcmp(execution, expected) == 0 &&
                  rvd_inventory_find(c->id, protocol) == c;
    }
    put(out, current ? "current" : "unavailable");
    return out->used;
}

static int distrobox_name(const char *name)
{
    size_t length = strlen(name);
    if (length < 1 || length > 64 || !((name[0] >= 'A' && name[0] <= 'Z') || (name[0] >= 'a' && name[0] <= 'z') ||
                                       (name[0] >= '0' && name[0] <= '9'))) {
        return 0;
    }
    for (const char *p = name; *p; p++) {
        if (!((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '_' ||
              *p == '.' || *p == '-')) {
            return 0;
        }
    }
    return 1;
}

static int enter(const char *command, int protocol, output *out)
{
    char fields[3][232];
    /* Kotlin split on every space and wanted exactly two words */
    size_t n = split_fields(arguments_of(command), fields, 3);
    if (n != 2) {
        unavailable_reply(out, "Specify a compartment ID and its runtime ID");
        return out->used;
    }
    const rvd_compartment *c = rvd_inventory_find(fields[0], protocol);
    if (c == NULL) {
        unavailable_reply(out, "Unknown compartment ID");
        return out->used;
    }
    if (strcmp(fields[1], c->instance) != 0) {
        unavailable_reply(out, "The selected workload differs from the enrolled runtime. Refresh the compartment list.");
        return out->used;
    }
    char reason[700];
    if (!is_podman(c->kind)) {
        snprintf(reason, sizeof reason, "%s has no terminal. A virtual machine has a console and a display instead.", c->name);
        unavailable_reply(out, reason);
        return out->used;
    }
    rvd_box_facts facts;
    if (rvd_inspect_box(c->instance, &facts) != 0) {
        snprintf(reason, sizeof reason, "Podman cannot find %s. It may have been deleted outside this window.", c->name);
        unavailable_reply(out, reason);
        return out->used;
    }
    char found[4200];
    const char *distrobox = rvd_find_distrobox(found, sizeof found);
    if (facts.distrobox && distrobox != NULL && distrobox_name(facts.name)) {
        put(out, "{\"type\":\"command\",\"argv\":[");
        put_string(out, distrobox);
        put(out, ",\"enter\",\"--name\",\"%s\"],\"via\":\"distrobox\"}", facts.name);
        return out->used;
    }
    if (strcmp(facts.state, "running") != 0) {
        snprintf(reason, sizeof reason, "%s is not running. Start it to open a terminal.", c->name);
        unavailable_reply(out, reason);
        return out->used;
    }
    put(out, "{\"type\":\"command\",\"argv\":[\"/usr/bin/podman\",\"exec\",\"-it\",\"--\",\"%s\",\"sh\",\"-c\","
             "\"command -v bash >/dev/null 2>&1 && exec bash -l || exec sh\"],\"via\":\"podman\"}",
        c->instance);
    return out->used;
}

/* compartment-distrobox: the refusals; the operations are J4d. */
/* ----- Distrobox operations (Kotlin DistroboxOperations.kt) ----- */

/* Only strict literal guest desktop paths: Distrobox's own name search is fuzzy. */
static int desktop_path(const char *path)
{
    size_t n = strlen(path);
    if (n > 4096 || n < 9 || path[0] != '/' || strcmp(path + n - 8, ".desktop") != 0 ||
        strspn(path, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./-") != n) {
        return 0;
    }
    for (const char *p = path; *p;) {
        size_t len = strcspn(p, "/");
        if ((len == 1 && p[0] == '.') || (len == 2 && p[0] == '.' && p[1] == '.')) {
            return 0;
        }
        p += len + (p[len] == '/');
    }
    return 1;
}

static int box_name_ok(const char *name)
{
    size_t n = strlen(name);
    return n >= 1 && n <= 64 && ((name[0] >= 'A' && name[0] <= 'Z') || (name[0] >= 'a' && name[0] <= 'z') ||
                                 (name[0] >= '0' && name[0] <= '9')) &&
           strspn(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") == n;
}

static void trim_text(char *text)
{
    char *start = text;
    while (*start == ' ' || *start == '\n' || *start == '\t' || *start == '\r') {
        start++;
    }
    size_t n = strlen(start);
    while (n > 0 && (start[n - 1] == ' ' || start[n - 1] == '\n' || start[n - 1] == '\t' || start[n - 1] == '\r')) {
        n--;
    }
    memmove(text, start, n);
    text[n] = '\0';
}

/* The box named in a generated launcher's Exec line: `distrobox-enter ... -n NAME` (Kotlin's owner pattern). */
static int launcher_owner(const char *exec, char *owner, size_t size)
{
    char *tokens[256];
    size_t count = 0;
    char copy[4096];
    snprintf(copy, sizeof copy, "%s", exec);
    for (char *t = strtok(copy, " \t\r"); t != NULL && count < 256; t = strtok(NULL, " \t\r")) {
        tokens[count++] = t;
    }
    for (size_t i = 0; i < count; i++) {
        const char *base = strrchr(tokens[i], '/');
        if (strcmp(base ? base + 1 : tokens[i], "distrobox-enter") != 0) {
            continue;
        }
        for (size_t k = i + 1; k + 1 < count; k++) {
            if ((strcmp(tokens[k], "-n") == 0 || strcmp(tokens[k], "--name") == 0) && tokens[k + 1][0] != '\0' &&
                strspn(tokens[k + 1], "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") == strlen(tokens[k + 1])) {
                snprintf(owner, size, "%s", tokens[k + 1]);
                return 1;
            }
        }
    }
    return 0;
}

static void put_exported_apps(output *out, char *listing, const char *name)
{
    const char *home_env = getenv("HOME");
    char home[4097] = "";
    if (home_env != NULL) {
        snprintf(home, sizeof home, "%s", home_env);
        size_t n = strlen(home);
        while (n > 0 && home[n - 1] == '/') {
            home[--n] = '\0';
        }
    }
    put(out, "{\"type\":\"apps\",\"apps\":[");
    char seen[64][300];
    size_t seen_count = 0;
    int first = 1;
    for (char *line = listing; home_env != NULL && *line;) {
        size_t length = strcspn(line, "\n");
        int last = line[length] == '\0';
        line[length] = '\0';
        char *split = NULL;
        for (char *p = strstr(line, " | "); p != NULL; p = strstr(p + 1, " | ")) {
            split = p;
        }
        if (split != NULL) {
            char label[1024], file[4400];
            snprintf(label, sizeof label, "%.*s", (int)(split - line < 1023 ? split - line : 1023), line);
            snprintf(file, sizeof file, "%.4300s", split + 3);
            trim_text(label);
            trim_text(file);
            const char *base = strrchr(file, '/');
            base = base ? base + 1 : file;
            char expected[4400], prefix[80];
            snprintf(expected, sizeof expected, "/run/host%.4096s/.local/share/applications/%.200s", home, base);
            snprintf(prefix, sizeof prefix, "%s-", name);
            size_t base_length = strlen(base), prefix_length = strlen(prefix);
            int label_ok = label[0] != '\0';
            for (const unsigned char *q = (const unsigned char *)label; *q; q++) {
                label_ok &= *q >= 0x20 && *q != 0x7f;
            }
            const char *id = base + prefix_length;
            size_t id_length = base_length > prefix_length ? base_length - prefix_length : 0;
            int ok = strcmp(file, expected) == 0 && strncmp(file, "/run/host/", 10) == 0 && label_ok &&
                     strncmp(base, prefix, prefix_length) == 0 && base_length > 8 && strcmp(base + base_length - 8, ".desktop") == 0 &&
                     id_length > 8 && strspn(id, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") == id_length;
            if (ok) {
                /* list-apps filters by substring: the launcher's own Exec line must name this box */
                FILE *f = fopen(file + 9, "re");
                char entry[8192];
                size_t got = f ? fread(entry, 1, sizeof entry - 1, f) : 0;
                if (f != NULL) {
                    fclose(f);
                }
                entry[got] = '\0';
                char owner[300] = "";
                ok = 0;
                for (char *e = entry; f != NULL && *e;) {
                    size_t n = strcspn(e, "\n");
                    if (strncmp(e, "Exec=", 5) == 0) {
                        char exec[4096];
                        snprintf(exec, sizeof exec, "%.*s", (int)(n - 5 < sizeof exec - 1 ? n - 5 : sizeof exec - 1), e + 5);
                        ok = launcher_owner(exec, owner, sizeof owner) && strcmp(owner, name) == 0;
                        break;
                    }
                    e += n + (e[n] == '\n');
                }
            }
            for (size_t k = 0; ok && k < seen_count; k++) {
                ok = strcmp(seen[k], id) != 0;
            }
            if (ok && seen_count < 64) {
                snprintf(seen[seen_count++], sizeof seen[0], "%.299s", id);
                put(out, "%s{\"name\":", first ? "" : ",");
                put_string(out, label);
                put(out, ",\"desktopId\":");
                put_string(out, id);
                put(out, "}");
                first = 0;
            }
        }
        if (last) {
            break;
        }
        line += length + 1;
    }
    put(out, "]}");
}

static int distrobox_operation(const rvd_compartment *c, const char *operation, const char *app, const char *tool, output *out)
{
    int needs_app = strcmp(operation, "export-app") == 0 || strcmp(operation, "unexport-app") == 0;
    int known = needs_app || strcmp(operation, "check") == 0 || strcmp(operation, "upgrade") == 0 ||
                strcmp(operation, "list-apps") == 0;
    if (!known || (needs_app && (app == NULL || !desktop_path(app))) || (!needs_app && app != NULL)) {
        unavailable_reply(out, "Choose a supported Distrobox operation and, for export or removal, an exact guest desktop file.");
        return out->used;
    }
    rvd_box_facts facts;
    if (rvd_inspect_box(c->instance, &facts) != 0) {
        unavailable_reply(out, "Podman cannot find the selected Distrobox. Refresh the compartment list.");
        return out->used;
    }
    if (!facts.distrobox || !box_name_ok(facts.name)) {
        unavailable_reply(out, "The selected workload is not a Distrobox box.");
        return out->used;
    }
    /* Distrobox works by name: the name must still resolve to the enrolled runtime. */
    char *identity[] = {"/usr/bin/podman", "--remote=false", "container", "inspect", "--format", "{{.Id}}", "--",
                        facts.name, NULL};
    static _Thread_local char text[64 * 1024 + 1];
    size_t used = 0;
    int code = -1;
    if (rvd_run(identity, 20000, text, 64 * 1024, &used, &code) != RVD_RUN_OK) {
        unavailable_reply(out, "Could not verify the current Distrobox identity.");
        return out->used;
    }
    text[used] = '\0';
    trim_text(text);
    if (code != 0 || strcmp(text, c->instance) != 0) {
        unavailable_reply(out, "The Distrobox name no longer identifies the selected runtime. Refresh the list.");
        return out->used;
    }
    if (strcmp(operation, "check") == 0) {
        put(out, "{\"type\":\"completed\",\"operation\":\"check\"}");
        return out->used;
    }
    if (strcmp(operation, "unexport-app") == 0) {
        const char *home = getenv("HOME");
        if (home == NULL || home[0] != '/') {
            unavailable_reply(out, "Cannot verify the host applications folder.");
            return out->used;
        }
        char launcher[8400];
        size_t n = strlen(home);
        while (n > 1 && home[n - 1] == '/') {
            n--;
        }
        const char *base = strrchr(app, '/');
        snprintf(launcher, sizeof launcher, "%.*s/.local/share/applications/%s", (int)n, home, base ? base + 1 : app);
        if (access(launcher, F_OK) == 0) {
            unavailable_reply(out, "A separate host launcher has the same filename. Distrobox would remove it too.");
            return out->used;
        }
    }
    if (strcmp(operation, "upgrade") == 0) {
        put(out, "{\"type\":\"command\",\"argv\":[");
        put_string(out, tool);
        put(out, ",\"upgrade\",");
        put_string(out, facts.name);
        put(out, "],\"via\":\"distrobox\"}");
        return out->used;
    }
    if (needs_app) {
        char *test[] = {(char *)tool, "enter", "--no-tty", "--name", facts.name, "--", "test", "-f", (char *)app, NULL};
        int run = rvd_run(test, 20000, text, 64 * 1024, &used, &code);
        if (run != RVD_RUN_OK) {
            unavailable_reply(out, "Could not verify the application's guest desktop file.");
            return out->used;
        }
        if (code != 0) {
            unavailable_reply(out, "The application's guest desktop file was not found.");
            return out->used;
        }
    }
    char *argv[12] = {(char *)tool, "enter", "--no-tty", "--name", facts.name, "--", "distrobox-export"};
    int argc = 7;
    if (strcmp(operation, "list-apps") == 0) {
        argv[argc++] = "--list-apps";
    } else {
        argv[argc++] = "--app";
        argv[argc++] = (char *)app;
        if (strcmp(operation, "unexport-app") == 0) {
            argv[argc++] = "--delete";
        }
    }
    argv[argc] = NULL;
    if (rvd_run(argv, 20000, text, 64 * 1024, &used, &code) != RVD_RUN_OK) {
        unavailable_reply(out, "Distrobox did not confirm the operation. Refresh before retrying.");
        return out->used;
    }
    if (code != 0) {
        char reason[80];
        snprintf(reason, sizeof reason, "Distrobox returned exit code %d.", code);
        unavailable_reply(out, reason);
        return out->used;
    }
    text[used] = '\0';
    if (strcmp(operation, "list-apps") == 0) {
        put_exported_apps(out, text, facts.name);
    } else {
        put(out, "{\"type\":\"completed\",\"operation\":\"%s\"}", operation);
    }
    return out->used;
}

static int distrobox(const char *command, int protocol, output *out)
{
    char fields[5][232];
    size_t n = split_fields(arguments_of(command), fields, 5);
    if (n < 3 || n > 4) {
        unavailable_reply(out, "Specify an enrolled Distrobox ID, runtime ID and operation.");
        return out->used;
    }
    const rvd_compartment *c = rvd_inventory_find(fields[0], protocol);
    if (c == NULL) {
        unavailable_reply(out, "Unknown compartment ID");
        return out->used;
    }
    if (strcmp(fields[1], c->instance) != 0) {
        unavailable_reply(out, "The selected workload changed. Refresh the compartment list.");
        return out->used;
    }
    char found[4200];
    rvd_distrobox_engine engine;
    rvd_find_distrobox_engine(&engine);
    if (c->kind != RVD_KIND_INTEGRATED_CONTAINER || rvd_find_distrobox(found, sizeof found) == NULL ||
        strcmp(engine.manager, "podman") != 0 || !engine.rootless) {
        unavailable_reply(out, "This workload is not managed by rootless Distrobox here.");
        return out->used;
    }
    return distrobox_operation(c, fields[2], n == 4 ? fields[3] : NULL, found, out);
}

static void rejected(output *out, const char *reason)
{
    put(out, "{\"type\":\"rejected\",\"reason\":\"%s\"}", reason);
}

/* compartment-resource-observations ID: execution-bound cgroup readings of an enrolled Podman container. */
static int resource_observations(const char *command, int protocol, output *out)
{
    char fields[3][232];
    size_t n = split_fields(command, fields, 3);
    const rvd_compartment *c = NULL;
    if (n == 2 && strcmp(fields[0], "compartment-resource-observations") == 0 && compartment_id_text(fields[1])) {
        c = rvd_inventory_find(fields[1], protocol);
    }
    if (c == NULL) {
        unavailable_reply(out, "COMPARTMENT_NOT_VISIBLE");
        return out->used;
    }
    if (c->kind != RVD_KIND_ROOTLESS_PODMAN) {
        unavailable_reply(out, "BACKEND_NOT_SUPPORTED");
        return out->used;
    }
    out->used = rvd_box_resources_reply(c, out->buf, out->capacity);
    return out->used;
}

/* compartment-cpu-plan/-apply and compartment-memory-plan/-apply: parsing and the refusals before any reading. */
static int persistent_plan(const char *command, int protocol, int memory, output *out)
{
    const char *plan = memory ? "compartment-memory-plan" : "compartment-cpu-plan";
    const char *apply = memory ? "compartment-memory-apply" : "compartment-cpu-apply";
    const char *confirmation = memory ? "CONFIRM_PERSISTENT_MEMORY_INCREASE" : "CONFIRM_PERSISTENT_CPU_SHARES";
    char fields[6][232];
    size_t n = split_fields(command, fields, 6);
    int valid = (n == 3 || n == 5) && compartment_id_text(fields[1]);
    long long amount = 0;
    if (valid) {
        char *end;
        amount = strtoll(fields[2], &end, 10);
        char canonical[32];
        snprintf(canonical, sizeof canonical, "%lld", amount);
        valid = *end == '\0' && strcmp(canonical, fields[2]) == 0;
        if (memory) {
            valid = valid && amount >= 64 && amount <= 65536;
        } else {
            valid = valid && (amount == 128 || amount == 256 || amount == 512 || amount == 1024 || amount == 2048 ||
                              amount == 4096);
        }
    }
    int applying = 0;
    if (valid) {
        if (strcmp(fields[0], plan) == 0 && n == 3) {
            applying = 0;
        } else if (strcmp(fields[0], apply) == 0 && n == 5 && strlen(fields[3]) == 32 &&
                   strspn(fields[3], "0123456789abcdef") == 32 && strcmp(fields[4], confirmation) == 0) {
            applying = 1;
        } else {
            valid = 0;
        }
    }
    if (!valid) {
        rejected(out, "INVALID_REQUEST");
        return out->used;
    }
    const rvd_compartment *c = rvd_inventory_find(fields[1], protocol);
    if (c == NULL) {
        rejected(out, "COMPARTMENT_NOT_VISIBLE");
        return out->used;
    }
    if (c->kind != RVD_KIND_ROOTLESS_PODMAN) {
        rejected(out, "BACKEND_NOT_SUPPORTED");
        return out->used;
    }
    if (memory) {
        out->used = applying ? rvd_box_memory_apply(c, (int)amount, fields[3], out->buf, out->capacity)
                             : rvd_box_memory_plan(c, (int)amount, out->buf, out->capacity);
    } else {
        out->used = applying ? rvd_box_cpu_apply(c, (int)amount, fields[3], out->buf, out->capacity)
                             : rvd_box_cpu_plan(c, (int)amount, out->buf, out->capacity);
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
        strcmp(command, "compartment-statuses") == 0 || word_is(command, "compartment-inspect") ||
        strcmp(command, "info") == 0 || strcmp(command, "host-capabilities") == 0 ||
        strcmp(command, "libvirt-capabilities") == 0 || strcmp(command, "libvirt-capabilities-system") == 0 ||
        strcmp(command, "providers") == 0 || strcmp(command, "resource-observations") == 0 ||
        word_is(command, "resource-policy-preview") || starts_with(command, "compartment-capabilities ") ||
        starts_with(command, "compartment-vm-config ") || starts_with(command, "compartment-enter ") ||
        starts_with(command, "compartment-execution-current ")) {
        return 1;
    }
    /* desktop-snapshot is ported with the inventory; the other desktop requests answer here, if only with a refusal */
    return starts_with(command, "desktop-") || rvd_client_verb(command);
}

static int compat_reply(const char *command, int protocol, char *buf, size_t capacity);

/* Requests run on worker threads. The inventory is replaced only by reload-inventory, which waits for the others. */
static pthread_rwlock_t inventory_lock = PTHREAD_RWLOCK_INITIALIZER;

int rvd_compat_reply(const char *command, int protocol, char *buf, size_t capacity)
{
    int reload = strcmp(command, "reload-inventory") == 0;
    if (reload) {
        pthread_rwlock_wrlock(&inventory_lock);
    } else {
        pthread_rwlock_rdlock(&inventory_lock);
    }
    int length = compat_reply(command, protocol, buf, capacity);
    pthread_rwlock_unlock(&inventory_lock);
    return length;
}

static int compat_reply(const char *command, int protocol, char *buf, size_t capacity)
{
    output out = {buf, capacity, 0};
    if (rvd_client_verb(command)) {
        return rvd_client_verb_reply(command, buf, capacity);
    }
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
    if (strcmp(command, "info") == 0) {
        return rvd_info_reply(protocol, buf, capacity);
    }
    if (strcmp(command, "host-capabilities") == 0) {
        return rvd_host_capabilities_reply(buf, capacity);
    }
    if (strcmp(command, "libvirt-capabilities") == 0 || strcmp(command, "libvirt-capabilities-system") == 0) {
        return rvd_libvirt_capabilities_reply(strcmp(command, "libvirt-capabilities-system") == 0, buf, capacity);
    }
    if (strcmp(command, "providers") == 0) {
        return rvd_providers_reply(buf, capacity);
    }
    if (strcmp(command, "resource-observations") == 0) {
        return rvd_resource_observations_reply(buf, capacity);
    }
    if (word_is(command, "resource-policy-preview")) {
        return policy_preview(command, &out);
    }
    if (starts_with(command, "desktop-")) {
        return desktop(command, protocol, &out);
    }
    if (strcmp(command, "compartment-statuses") == 0) {
        return statuses(protocol, &out);
    }
    if (word_is(command, "compartment-memory-plan") || word_is(command, "compartment-memory-apply")) {
        return persistent_plan(command, protocol, 1, &out);
    }
    if (word_is(command, "compartment-cpu-plan") || word_is(command, "compartment-cpu-apply")) {
        return persistent_plan(command, protocol, 0, &out);
    }
    if (word_is(command, "compartment-resource-observations")) {
        return resource_observations(command, protocol, &out);
    }
    /* The rest needed their arguments: without a space Kotlin read the request as a lifecycle verb. */
    if (starts_with(command, "compartment-display ") || starts_with(command, "compartment-console ")) {
        return vm_preview(command, protocol, &out);
    }
    if (starts_with(command, "compartment-execution-current ")) {
        return execution_current(command, protocol, &out);
    }
    if (starts_with(command, "compartment-distrobox ")) {
        return distrobox(command, protocol, &out);
    }
    if (starts_with(command, "compartment-enter ")) {
        return enter(command, protocol, &out);
    }
    if (starts_with(command, "compartment-vm-config ")) {
        return vm_config(command, protocol, &out);
    }
    if (starts_with(command, "compartment-capabilities ")) {
        return compartment_capabilities(command, protocol, &out);
    }
    if (starts_with(command, "compartment-") && strcmp(command, "compartment-statuses") != 0) {
        return compartment_lifecycle(command, protocol, &out);
    }
    if (exact_read(command) || starts_with(command, "compartment-")) {
        return RVD_COMPAT_NOT_PORTED;
    }
    return legacy(command, &out);
}
