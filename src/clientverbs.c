#define _GNU_SOURCE

#include "rvd_clientverbs.h"
#include "rvd_inventory.h"
#include "rvd_observe.h"
#include "rvd_providers.h"

#include <json-c/json.h>
#include <libvirt/libvirt.h>
#include <libvirt/virterror.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Ports of Main.kt's command-line branches, WorkloadDiscovery.kt and ContainerDeletion.kt from the frozen Kotlin
 * daemon. */

#define MAX_ARGS 40
#define MAX_WORKLOADS 128
#define MAX_PROVIDER_BYTES (256 * 1024)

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

static void put_string(output *out, const char *text)
{
    put(out, "\"");
    for (const unsigned char *p = (const unsigned char *)text; *p != '\0' && out->used >= 0; p++) {
        if (*p == '"' || *p == '\\') {
            put(out, "\\%c", *p);
        } else if (*p == '\n') {
            put(out, "\\n");
        } else if (*p == '\r') {
            put(out, "\\r");
        } else if (*p == '\t') {
            put(out, "\\t");
        } else if (*p < 0x20) {
            put(out, "\\u%04x", *p);
        } else {
            put(out, "%c", *p);
        }
    }
    put(out, "\"");
}

static void put_nullable(output *out, const char *text)
{
    if (text == NULL || text[0] == '\0') {
        put(out, "null");
    } else {
        put_string(out, text);
    }
}

static int failed(output *out, const char *format, ...)
{
    char reason[1200];
    va_list args;
    va_start(args, format);
    vsnprintf(reason, sizeof reason, format, args);
    va_end(args);
    out->used = 0;
    put(out, "{\"type\":\"failed\",\"reason\":");
    put_string(out, reason);
    put(out, "}");
    return out->used;
}

/* ----- arguments ----- */

typedef struct {
    json_object *root;
    const char *argv[MAX_ARGS + 1];
    size_t argc;
} arguments;

/* Splits `VERB [JSON array]` into argv with the verb at [0], as the Kotlin client's args were. */
static int parse_arguments(const char *command, arguments *a)
{
    memset(a, 0, sizeof *a);
    static _Thread_local char verb[64];
    size_t n = strcspn(command, " ");
    if (n == 0 || n >= sizeof verb) {
        return -1;
    }
    memcpy(verb, command, n);
    verb[n] = '\0';
    a->argv[a->argc++] = verb;
    if (command[n] == '\0') {
        return 0;
    }
    enum json_tokener_error error;
    a->root = json_tokener_parse_verbose(command + n + 1, &error);
    if (a->root == NULL || !json_object_is_type(a->root, json_type_array) ||
        json_object_array_length(a->root) > MAX_ARGS) {
        return -1;
    }
    for (size_t i = 0; i < json_object_array_length(a->root); i++) {
        json_object *item = json_object_array_get_idx(a->root, i);
        if (!json_object_is_type(item, json_type_string) ||
            strlen(json_object_get_string(item)) != (size_t)json_object_get_string_len(item)) {
            return -1;
        }
        a->argv[a->argc++] = json_object_get_string(item);
    }
    return 0;
}

/* Kotlin inventoryEditingUser. Returns NULL, or the reason the inventory can't be edited. */
static const char *editing_user(void)
{
    if (getuid() == 0) {
        return "Edit the compartment inventory as the non-root session user";
    }
    if (getenv("MYTOP_PODMAN_CONTAINER_ID") != NULL) {
        return "Remove the legacy MYTOP_PODMAN_CONTAINER_ID setting before editing compartments";
    }
    return NULL;
}

static const char *const GUARANTEE_NAMES[] = {"SEPARATE_KERNEL", "MEDIATED_CLIPBOARD", "MEDIATED_FILES",
                                              "MEDIATED_SERVICES", "TRUSTED_WINDOW_ORIGIN"};

static int guarantee_index(const char *name)
{
    for (int i = 0; i < RVD_GUARANTEES; i++) {
        if (strcmp(name, GUARANTEE_NAMES[i]) == 0) {
            return i;
        }
    }
    return -1;
}

typedef struct {
    int items[RVD_GUARANTEES];
    size_t count;
} guarantee_set;

static void set_add(guarantee_set *set, int g)
{
    for (size_t i = 0; i < set->count; i++) {
        if (set->items[i] == g) {
            return;
        }
    }
    set->items[set->count++] = g;
}

/* Kotlin parseRequirements: pairs of --require GUARANTEE. Returns 0, or -1 with the reason. */
static int parse_requirements(const char *const *flags, size_t count, guarantee_set *set, char *reason, size_t size)
{
    memset(set, 0, sizeof *set);
    for (size_t i = 0; i + 1 < count; i += 2) {
        if (strcmp(flags[i], "--require") != 0) {
            snprintf(reason, size, "Expected --require GUARANTEE after the runtime ID");
            return -1;
        }
        int g = guarantee_index(flags[i + 1]);
        if (g < 0) {
            snprintf(reason, size, "Unknown isolation guarantee: %s", flags[i + 1]);
            return -1;
        }
        set_add(set, g);
    }
    return 0;
}

static int podman_family(rvd_kind kind)
{
    return kind == RVD_KIND_ROOTLESS_PODMAN || kind == RVD_KIND_INTEGRATED_CONTAINER;
}

static int edit_reply(output *out, const char *id, const char *instance)
{
    put(out, "{\"compartmentId\":\"%s\",\"instanceId\":\"%s\",\"restartRequired\":true}", id, instance);
    return out->used;
}

/* ----- enroll, unenroll, set-requirements ----- */

typedef struct {
    rvd_compartment compartment;
    const char *id;
    rvd_kind kind;
    const char *instance;
    int mode;            /* 0 replace, 1 add, 2 remove */
    guarantee_set rules;
} edit_request;

static int enroll_edit(rvd_inventory *inventory, void *context, char *reason, size_t size)
{
    const rvd_compartment *c = &((edit_request *)context)->compartment;
    for (size_t i = 0; i < inventory->count; i++) {
        if (strcmp(inventory->entries[i].id, c->id) == 0) {
            snprintf(reason, size, "Compartment ID %s is already enrolled", c->id);
            return -1;
        }
    }
    for (size_t i = 0; i < inventory->count; i++) {
        const rvd_compartment *e = &inventory->entries[i];
        if (e->kind == c->kind && strcmp(e->instance, c->instance) == 0) {
            snprintf(reason, size, "This runtime is already enrolled as %s", e->id);
            return -1;
        }
    }
    for (size_t i = 0; i < inventory->count; i++) {
        const rvd_compartment *e = &inventory->entries[i];
        if (podman_family(c->kind) && podman_family(e->kind) && strcmp(e->instance, c->instance) == 0) {
            snprintf(reason, size, "This container is already enrolled as %s with another kind", e->id);
            return -1;
        }
    }
    if (inventory->count >= RVD_INVENTORY_MAX) {
        snprintf(reason, size, "Compartment configuration exceeds 8 KiB");
        return -1;
    }
    inventory->entries[inventory->count++] = *c;
    return 0;
}

static rvd_compartment *find_bound(rvd_inventory *inventory, const edit_request *r, const char *action, char *reason,
                                   size_t size)
{
    for (size_t i = 0; i < inventory->count; i++) {
        rvd_compartment *e = &inventory->entries[i];
        if (strcmp(e->id, r->id) == 0) {
            if (e->kind != r->kind || strcmp(e->instance, r->instance) != 0) {
                snprintf(reason, size,
                         "Compartment %s is bound to a different runtime. Refresh the compartment list before %s.", r->id,
                         action);
                return NULL;
            }
            return e;
        }
    }
    snprintf(reason, size, "Compartment ID %s is not enrolled", r->id);
    return NULL;
}

static int unenroll_edit(rvd_inventory *inventory, void *context, char *reason, size_t size)
{
    rvd_compartment *e = find_bound(inventory, context, "removing it", reason, size);
    if (e == NULL) {
        return -1;
    }
    size_t index = (size_t)(e - inventory->entries);
    memmove(e, e + 1, (inventory->count - index - 1) * sizeof *e);
    inventory->count--;
    return 0;
}

static int requirements_edit(rvd_inventory *inventory, void *context, char *reason, size_t size)
{
    const edit_request *r = context;
    rvd_compartment *e = find_bound(inventory, r, "changing its requirements", reason, size);
    if (e == NULL) {
        return -1;
    }
    guarantee_set now = {{0}, 0};
    if (r->mode == 0) {
        now = r->rules;
    } else {
        for (size_t i = 0; i < e->guarantee_count; i++) {
            if (r->mode == 1 || e->guarantees[i] != r->rules.items[0]) {
                set_add(&now, e->guarantees[i]);
            }
        }
        if (r->mode == 1) {
            set_add(&now, r->rules.items[0]);
        }
    }
    memcpy(e->guarantees, now.items, sizeof e->guarantees);
    e->guarantee_count = now.count;
    return 0;
}

/* A Podman inspect or libvirt state read, as the Kotlin client's execute(Inspect) for enroll. Returns NULL or why not. */
static const char *verify_workload(rvd_kind kind, const char *instance, char *reason, size_t size)
{
    rvd_observation obs;
    if (podman_family(kind)) {
        rvd_observe_podman(instance, &obs);
    } else {
        rvd_observe_vm(kind == RVD_KIND_LIBVIRT_QEMU_SYSTEM ? "qemu:///system" : "qemu:///session", instance, NULL, &obs);
    }
    if (obs.reply == RVD_OBS_COMPLETED) {
        return NULL;
    }
    snprintf(reason, size, "%s", obs.reason);
    return reason;
}

static int enroll(const arguments *a, output *out)
{
    if (a->argc < 5 || (a->argc - 5) % 2 != 0) {
        return failed(out, "Usage: rainbow-virtd enroll ID NAME BACKEND INSTANCE [--require GUARANTEE]...");
    }
    char reason[1100];
    edit_request r;
    memset(&r, 0, sizeof r);
    if (parse_requirements(a->argv + 5, a->argc - 5, &r.rules, reason, sizeof reason) != 0) {
        return failed(out, "%s", reason);
    }
    const char *refusal = editing_user();
    if (refusal != NULL) {
        return failed(out, "%s", refusal);
    }
    rvd_kind kind;
    if (rvd_inventory_runtime(a->argv[3], a->argv[4], &kind, reason, sizeof reason) != 0) {
        return failed(out, "%s", reason);
    }
    if (!rvd_inventory_valid_id(a->argv[1])) {
        return failed(out, "Use a lowercase compartment ID of up to 64 characters");
    }
    if (!rvd_inventory_valid_name(a->argv[2])) {
        return failed(out, "Provide a compartment name of up to 128 printable characters");
    }
    rvd_compartment *c = &r.compartment;
    snprintf(c->id, sizeof c->id, "%s", a->argv[1]);
    snprintf(c->name, sizeof c->name, "%s", a->argv[2]);
    c->kind = kind;
    snprintf(c->instance, sizeof c->instance, "%s", a->argv[4]);
    memcpy(c->guarantees, r.rules.items, sizeof c->guarantees);
    c->guarantee_count = r.rules.count;
    char why[700];
    if (verify_workload(kind, c->instance, why, sizeof why) != NULL) {
        return failed(out, "Could not verify the workload: %s", why);
    }
    if (rvd_inventory_update(getuid(), 1, enroll_edit, &r, reason, sizeof reason) != 0) {
        return failed(out, "%s", reason);
    }
    return edit_reply(out, c->id, c->instance);
}

static int set_requirements(const arguments *a, output *out)
{
    if (a->argc < 4 || (a->argc - 4) % 2 != 0) {
        return failed(out, "Usage: rainbow-virtd set-requirements ID BACKEND INSTANCE [--require GUARANTEE]...");
    }
    if (!rvd_inventory_valid_id(a->argv[1])) {
        return failed(out, "Use a lowercase compartment ID of up to 64 characters");
    }
    char reason[1100];
    edit_request r;
    memset(&r, 0, sizeof r);
    if (rvd_inventory_runtime(a->argv[2], a->argv[3], &r.kind, reason, sizeof reason) != 0) {
        return failed(out, "%s", reason);
    }
    const char *flag = a->argc > 4 ? a->argv[4] : "";
    if (strcmp(flag, "--add") == 0 || strcmp(flag, "--remove") == 0) {
        if (a->argc != 6) {
            return failed(out, "Specify exactly one rule with --add or --remove");
        }
        int g = guarantee_index(a->argv[5]);
        if (g < 0) {
            return failed(out, "Unknown isolation guarantee: %s", a->argv[5]);
        }
        r.mode = strcmp(flag, "--add") == 0 ? 1 : 2;
        r.rules.items[0] = g;
        r.rules.count = 1;
    } else if (parse_requirements(a->argv + 4, a->argc - 4, &r.rules, reason, sizeof reason) != 0) {
        return failed(out, "%s", reason);
    }
    const char *refusal = editing_user();
    if (refusal != NULL) {
        return failed(out, "%s", refusal);
    }
    r.id = a->argv[1];
    r.instance = a->argv[3];
    if (rvd_inventory_update(getuid(), 0, requirements_edit, &r, reason, sizeof reason) != 0) {
        return failed(out, "%s", reason);
    }
    return edit_reply(out, r.id, r.instance);
}

/* Takes the entry out of the file. Returns NULL, or the reason (in `reason`). */
static const char *unenroll_entry(const char *id, rvd_kind kind, const char *instance, char *reason, size_t size)
{
    edit_request r;
    memset(&r, 0, sizeof r);
    r.id = id;
    r.kind = kind;
    r.instance = instance;
    return rvd_inventory_update(getuid(), 0, unenroll_edit, &r, reason, size) == 0 ? NULL : reason;
}

static int unenroll(const arguments *a, output *out)
{
    if (a->argc != 4) {
        return failed(out, "Usage: rainbow-virtd unenroll ID BACKEND INSTANCE");
    }
    const char *refusal = editing_user();
    if (refusal != NULL) {
        return failed(out, "%s", refusal);
    }
    if (!rvd_inventory_valid_id(a->argv[1])) {
        return failed(out, "Use a lowercase compartment ID of up to 64 characters");
    }
    char reason[1100];
    rvd_kind kind;
    if (rvd_inventory_runtime(a->argv[2], a->argv[3], &kind, reason, sizeof reason) != 0) {
        return failed(out, "%s", reason);
    }
    if (unenroll_entry(a->argv[1], kind, a->argv[3], reason, sizeof reason) != NULL) {
        return failed(out, "%s", reason);
    }
    return edit_reply(out, a->argv[1], a->argv[3]);
}

/* check-inventory: what the Kotlin client printed as "Inventory valid: N compartments." */
static int check_inventory(const arguments *a, output *out)
{
    if (a->argc != 1) {
        return failed(out, "Usage: rainbow-virtd check-inventory");
    }
    rvd_inventory *inventory = calloc(1, sizeof *inventory);
    char reason[1100];
    if (inventory == NULL) {
        return failed(out, "Could not read the compartment inventory");
    }
    if (getenv("MYTOP_PODMAN_CONTAINER_ID") != NULL && getenv("MYTOP_COMPARTMENTS_FILE") != NULL) {
        free(inventory);
        return failed(out, "Configure either compartments or a legacy managed container");
    }
    int ok = getenv("MYTOP_PODMAN_CONTAINER_ID") != NULL || rvd_inventory_read(getuid(), 0, inventory, reason, sizeof reason) == 0;
    size_t count = inventory->count;
    free(inventory);
    if (!ok) {
        return failed(out, "%s", reason);
    }
    put(out, "{\"type\":\"valid\",\"compartments\":%zu}", count);
    return out->used;
}

/* ----- discover (Kotlin WorkloadDiscovery.kt) ----- */

typedef struct {
    char instance[65];
    char name[520];
    char enrolled[65];
    int distrobox;
} workload;

static int decode_utf8(const unsigned char **p, uint32_t *cp)
{
    const unsigned char *s = *p;
    if (s[0] < 0x80) {
        *cp = s[0];
        *p += 1;
        return 1;
    }
    int n = (s[0] & 0xE0) == 0xC0 ? 2 : (s[0] & 0xF0) == 0xE0 ? 3 : (s[0] & 0xF8) == 0xF0 ? 4 : 0;
    if (n == 0) {
        return 0;
    }
    uint32_t v = s[0] & (0x7F >> n);
    for (int i = 1; i < n; i++) {
        if ((s[i] & 0xC0) != 0x80) {
            return 0;
        }
        v = (v << 6) | (s[i] & 0x3F);
    }
    if ((n == 2 && v < 0x80) || (n == 3 && v < 0x800) || (n == 4 && v < 0x10000) || v > 0x10FFFF ||
        (v >= 0xD800 && v <= 0xDFFF)) {
        return 0;
    }
    *cp = v;
    *p += n;
    return 1;
}

static int valid_utf8(const char *text)
{
    const unsigned char *p = (const unsigned char *)text;
    uint32_t cp;
    while (*p) {
        if (!decode_utf8(&p, &cp)) {
            return 0;
        }
    }
    return 1;
}

static void encode_utf8(uint32_t cp, char *out, size_t *used, size_t size)
{
    unsigned char b[4];
    int n;
    if (cp < 0x80) {
        b[0] = (unsigned char)cp;
        n = 1;
    } else if (cp < 0x800) {
        b[0] = (unsigned char)(0xC0 | (cp >> 6));
        b[1] = (unsigned char)(0x80 | (cp & 0x3F));
        n = 2;
    } else if (cp < 0x10000) {
        b[0] = (unsigned char)(0xE0 | (cp >> 12));
        b[1] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
        b[2] = (unsigned char)(0x80 | (cp & 0x3F));
        n = 3;
    } else {
        b[0] = (unsigned char)(0xF0 | (cp >> 18));
        b[1] = (unsigned char)(0x80 | ((cp >> 12) & 0x3F));
        b[2] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
        b[3] = (unsigned char)(0x80 | (cp & 0x3F));
        n = 4;
    }
    if (*used + (size_t)n < size) {
        memcpy(out + *used, b, (size_t)n);
        *used += (size_t)n;
    }
}

/* Unicode format characters (category Cf), which the Kotlin label turned into spaces. */
static int format_char(uint32_t c)
{
    return c == 0xAD || (c >= 0x600 && c <= 0x605) || c == 0x61C || c == 0x6DD || c == 0x70F || c == 0x890 ||
           c == 0x891 || c == 0x8E2 || c == 0x180E || (c >= 0x200B && c <= 0x200F) || (c >= 0x202A && c <= 0x202E) ||
           (c >= 0x2060 && c <= 0x2064) || (c >= 0x2066 && c <= 0x206F) || c == 0xFEFF || (c >= 0xFFF9 && c <= 0xFFFB) ||
           c == 0x110BD || c == 0x110CD || (c >= 0x13430 && c <= 0x1343F) || (c >= 0x1BCA0 && c <= 0x1BCA3) ||
           (c >= 0x1D173 && c <= 0x1D17A) || c == 0xE0001 || (c >= 0xE0020 && c <= 0xE007F);
}

/* Kotlin Char.isWhitespace. */
static int whitespace(uint32_t c)
{
    return (c >= 0x09 && c <= 0x0D) || (c >= 0x1C && c <= 0x20) || c == 0x85 || c == 0xA0 || c == 0x1680 ||
           (c >= 0x2000 && c <= 0x200A) || c == 0x2028 || c == 0x2029 || c == 0x202F || c == 0x205F || c == 0x3000;
}

/* The Kotlin label: controls and format characters as spaces, the first 128 UTF-16 units, trimmed, or the ID. */
static void label(const char *name, const char *id, char *out, size_t size)
{
    uint32_t cps[260];
    size_t n = 0, units = 0;
    const unsigned char *p = (const unsigned char *)name;
    uint32_t cp;
    while (*p && decode_utf8(&p, &cp)) {
        if (cp < 0x20 || (cp >= 0x7F && cp <= 0x9F) || format_char(cp) || cp == 0x2028 || cp == 0x2029) {
            cp = ' ';
        }
        size_t width = cp >= 0x10000 ? 2 : 1;
        if (units + width > 128) {
            break; /* a pair cut in half loses its high surrogate */
        }
        units += width;
        cps[n++] = cp;
    }
    size_t start = 0, end = n;
    while (start < end && whitespace(cps[start])) {
        start++;
    }
    while (end > start && whitespace(cps[end - 1])) {
        end--;
    }
    if (start == end) {
        snprintf(out, size, "%s", id);
        return;
    }
    size_t used = 0;
    for (size_t i = start; i < end; i++) {
        encode_utf8(cps[i], out, &used, size);
    }
    out[used] = '\0';
}

static int ascii_lower_compare(const char *a, const char *b)
{
    for (;; a++, b++) {
        unsigned char x = (unsigned char)*a, y = (unsigned char)*b;
        if (x >= 'A' && x <= 'Z') {
            x = (unsigned char)(x - 'A' + 'a');
        }
        if (y >= 'A' && y <= 'Z') {
            y = (unsigned char)(y - 'A' + 'a');
        }
        if (x != y || x == '\0') {
            return (x > y) - (x < y);
        }
    }
}

static int compare_workloads(const void *pa, const void *pb)
{
    const workload *a = pa, *b = pb;
    int c = ascii_lower_compare(a->name, b->name);
    return c != 0 ? c : strcmp(a->instance, b->instance);
}

static int valid_hex(const char *text, size_t length)
{
    return strlen(text) == length && strspn(text, "0123456789abcdef") == length;
}

static int valid_uuid_text(const char *t)
{
    if (strlen(t) != 36) {
        return 0;
    }
    for (int i = 0; i < 36; i++) {
        int dash = i == 8 || i == 13 || i == 18 || i == 23;
        if (dash ? t[i] != '-' : !((t[i] >= '0' && t[i] <= '9') || (t[i] >= 'a' && t[i] <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

/* Lists "ID NAME" lines from libvirt as the Kotlin discovery script did. Returns 0, or -1. */
static int libvirt_lines(const char *uri, char *text, size_t capacity)
{
    virConnectPtr conn = virConnectOpenReadOnly(uri);
    if (conn == NULL) {
        return -1;
    }
    int result = -1;
    const char *type = virConnectGetType(conn);
    char *actual = virConnectGetURI(conn);
    virDomainPtr *domains = NULL;
    int count = -1;
    if (type != NULL && strcmp(type, "QEMU") == 0 && actual != NULL && strcmp(actual, uri) == 0) {
        count = virConnectListAllDomains(conn, &domains, 0);
    }
    if (count >= 0) {
        size_t used = 0;
        int found = 0;
        result = 0;
        for (int i = 0; i < count && found <= MAX_WORKLOADS; i++) {
            char uuid[VIR_UUID_STRING_BUFLEN];
            const char *name = virDomainGetName(domains[i]);
            if (name == NULL || virDomainGetUUIDString(domains[i], uuid) != 0) {
                continue;
            }
            /* the first 128 characters, newlines as spaces */
            char shown[520];
            size_t shown_used = 0, chars = 0;
            const unsigned char *p = (const unsigned char *)name;
            uint32_t cp;
            while (*p && chars < 128 && decode_utf8(&p, &cp)) {
                encode_utf8(cp == '\n' || cp == '\r' ? ' ' : cp, shown, &shown_used, sizeof shown);
                chars++;
            }
            shown[shown_used] = '\0';
            int n = snprintf(text + used, capacity - used, "%s %s\n", uuid, shown);
            if (n < 0 || (size_t)n >= capacity - used) {
                result = -1;
                break;
            }
            used += (size_t)n;
            found++;
        }
        for (int i = 0; i < count; i++) {
            virDomainFree(domains[i]);
        }
        free(domains);
    }
    free(actual);
    virConnectClose(conn);
    return result;
}

static void quiet(void *data, virErrorPtr error)
{
    (void)data;
    (void)error;
}

static int discover(const arguments *a, output *out)
{
    if (a->argc != 2) {
        return failed(out, "Usage: rainbow-virtd discover BACKEND");
    }
    const char *refusal = editing_user();
    if (refusal != NULL) {
        return failed(out, "%s", refusal);
    }
    static const char *const BACKENDS[] = {"ROOTLESS_PODMAN", "LIBVIRT_QEMU_SESSION", "LIBVIRT_QEMU_SYSTEM",
                                           "INTEGRATED_CONTAINER"};
    int kind = -1;
    for (int i = 0; i < 4; i++) {
        if (strcmp(a->argv[1], BACKENDS[i]) == 0) {
            kind = i;
        }
    }
    if (kind < 0) {
        return failed(out, "Use ROOTLESS_PODMAN, LIBVIRT_QEMU_SESSION or LIBVIRT_QEMU_SYSTEM as the backend");
    }
    const char *backend = BACKENDS[kind];
    int podman = podman_family((rvd_kind)kind);
    char reason[1100];
    rvd_inventory *inventory = calloc(1, sizeof *inventory);
    char *text = malloc(MAX_PROVIDER_BYTES + 2);
    workload *found = calloc(MAX_WORKLOADS + 1, sizeof *found);
    int length = -1;
    if (inventory == NULL || text == NULL || found == NULL) {
        length = failed(out, "Could not read the %s workload lookup results", backend);
        goto done;
    }
    if (rvd_inventory_read_present(getuid(), inventory, reason, sizeof reason) != 0) {
        length = failed(out, "%s", reason);
        goto done;
    }
    if (podman) {
        char *argv[] = {"/usr/bin/podman", "--remote=false", "container", "ps", "--last", "129", "--no-trunc", "--format",
                        "{{.ID}} {{.Names}}", NULL};
        size_t used = 0;
        int code = -1;
        int run = rvd_run(argv, 5000, text, MAX_PROVIDER_BYTES + 1, &used, &code);
        if (run == RVD_RUN_NOT_STARTED || run == RVD_RUN_FAILED) {
            length = failed(out, "Could not launch the %s workload provider", backend);
            goto done;
        }
        if (run == RVD_RUN_TIMED_OUT) {
            length = failed(out, "%s workload lookup timed out", backend);
            goto done;
        }
        if (run == RVD_RUN_TOO_LONG || used > MAX_PROVIDER_BYTES) {
            length = failed(out, "%s workload lookup exceeded the reply limit", backend);
            goto done;
        }
        if (code != 0) {
            length = failed(out, "%s could not list local workloads. Check that the provider is installed and available.", backend);
            goto done;
        }
        text[used] = '\0';
    } else {
        virSetErrorFunc(NULL, quiet);
        if (libvirt_lines(kind == RVD_KIND_LIBVIRT_QEMU_SYSTEM ? "qemu:///system" : "qemu:///session", text,
                          MAX_PROVIDER_BYTES + 1) != 0) {
            length = failed(out, "%s could not list local workloads. Check that the provider is installed and available.", backend);
            goto done;
        }
    }
    if (!valid_utf8(text)) {
        length = failed(out, "Could not read the %s workload lookup results", backend);
        goto done;
    }
    size_t count = 0;
    for (char *line = text; *line && count <= MAX_WORKLOADS;) {
        char *end = line + strcspn(line, "\n");
        int last = *end == '\0';
        *end = '\0';
        int blank = 1;
        for (char *q = line; *q; q++) {
            blank &= *q == ' ' || *q == '\t' || *q == '\r';
        }
        if (!blank) {
            char *space = strchr(line, ' ');
            const char *fields = space ? space + 1 : "";
            if (space) {
                *space = '\0';
            }
            int valid = podman ? valid_hex(line, 64) : valid_uuid_text(line);
            int duplicate = 0;
            for (size_t i = 0; valid && i < count; i++) {
                duplicate |= strcmp(found[i].instance, line) == 0;
            }
            if (valid && !duplicate) {
                workload *w = &found[count++];
                snprintf(w->instance, sizeof w->instance, "%s", line);
                char name[MAX_PROVIDER_BYTES < 4096 ? MAX_PROVIDER_BYTES : 4096];
                snprintf(name, sizeof name, "%s", fields);
                if (podman) {
                    const char *rest = strchr(fields, ' ');
                    w->distrobox = rest != NULL && strcmp(rest + 1, "distrobox") == 0;
                    name[strcspn(name, " ")] = '\0';
                }
                label(name, w->instance, w->name, sizeof w->name);
                for (size_t i = 0; i < inventory->count; i++) {
                    const rvd_compartment *c = &inventory->entries[i];
                    int match = podman ? podman_family(c->kind) : (int)c->kind == kind;
                    if (match && strcmp(c->instance, w->instance) == 0) {
                        snprintf(w->enrolled, sizeof w->enrolled, "%s", c->id);
                    }
                }
            }
        }
        if (last) {
            break;
        }
        line = end + 1;
    }
    int truncated = count > MAX_WORKLOADS;
    size_t shown = truncated ? MAX_WORKLOADS : count;
    qsort(found, shown, sizeof *found, compare_workloads);
    if (podman && shown > 0) {
        /* Podman filters the labels: label text never enters a line-based record. */
        char *argv[] = {"/usr/bin/podman", "--remote=false", "container", "ps", "--all", "--no-trunc", "--filter",
                        "label=manager=distrobox", "--format", "{{.ID}}", NULL};
        size_t used = 0;
        int code = -1;
        if (rvd_run(argv, 5000, text, MAX_PROVIDER_BYTES + 1, &used, &code) != RVD_RUN_OK || code != 0 ||
            used > MAX_PROVIDER_BYTES) {
            length = failed(out, "Podman could not identify Distrobox containers. Refresh the list.");
            goto done;
        }
        text[used] = '\0';
        for (size_t i = 0; i < shown; i++) {
            found[i].distrobox = 0;
            for (char *line = text; *line;) {
                size_t n = strcspn(line, "\n");
                char id[80];
                size_t start = 0, stop = n;
                while (start < stop && (line[start] == ' ' || line[start] == '\t' || line[start] == '\r')) {
                    start++;
                }
                while (stop > start && (line[stop - 1] == ' ' || line[stop - 1] == '\t' || line[stop - 1] == '\r')) {
                    stop--;
                }
                if (stop - start == 64) {
                    memcpy(id, line + start, 64);
                    id[64] = '\0';
                    if (valid_hex(id, 64) && strcmp(id, found[i].instance) == 0) {
                        found[i].distrobox = 1;
                    }
                }
                line += n + (line[n] == '\n');
            }
        }
    }
    put(out, "{\"backend\":\"%s\",\"workloads\":[", backend);
    for (size_t i = 0; i < shown; i++) {
        put(out, "%s{\"instanceId\":\"%s\",\"name\":", i ? "," : "", found[i].instance);
        put_string(out, found[i].name);
        put(out, ",\"enrolledCompartmentId\":");
        put_nullable(out, found[i].enrolled);
        put(out, ",\"manager\":%s}", found[i].distrobox ? "\"distrobox\"" : "null");
    }
    put(out, "],\"truncated\":%s}", truncated ? "true" : "false");
    length = out->used;
done:
    free(inventory);
    free(text);
    free(found);
    return length;
}

/* ----- container-delete (Kotlin ContainerDeletion.kt) ----- */

#define DELETE_REPLY "dev.droidtop.shared.containers.agent.ContainerDeleteReply."

static int delete_refused(output *out, const char *reason)
{
    out->used = 0;
    put(out, "{\"type\":\"" DELETE_REPLY "Refused\",\"reasons\":[");
    put_string(out, reason);
    put(out, "]}");
    return out->used;
}

static int delete_failed(output *out, const char *reason, int removed)
{
    out->used = 0;
    put(out, "{\"type\":\"" DELETE_REPLY "Failed\",\"reason\":");
    put_string(out, reason);
    put(out, ",\"removed\":%s}", removed ? "true" : "false");
    return out->used;
}

static int valid_box_name(const char *name)
{
    size_t n = strlen(name);
    if (n < 1 || n > 64 || !((name[0] >= 'A' && name[0] <= 'Z') || (name[0] >= 'a' && name[0] <= 'z') ||
                             (name[0] >= '0' && name[0] <= '9'))) {
        return 0;
    }
    return strspn(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") == n;
}

static int container_delete(const arguments *a, output *out)
{
    if (a->argc != 4) {
        return failed(out, "Usage: rainbow-virtd container-delete ID BACKEND INSTANCE");
    }
    const char *refusal = editing_user();
    if (refusal != NULL) {
        return failed(out, "%s", refusal);
    }
    if (!rvd_inventory_valid_id(a->argv[1])) {
        return failed(out, "Use a lowercase compartment ID of up to 64 characters");
    }
    char reason[1100];
    rvd_kind kind;
    if (rvd_inventory_runtime(a->argv[2], a->argv[3], &kind, reason, sizeof reason) != 0) {
        return failed(out, "%s", reason);
    }
    if (!podman_family(kind)) {
        return failed(out, "Only containers can be deleted here; a VM is removed from the list and its disks are kept.");
    }
    const char *id = a->argv[3];
    char text[4097];
    size_t used = 0;
    int code = -1;
    char *inspect[] = {"/usr/bin/podman", "--remote=false", "container", "inspect", "--format", "{{.State.Status}}", "--",
                       (char *)id, NULL};
    int run = rvd_run(inspect, 120000, text, 4096, &used, &code);
    if (run != RVD_RUN_OK) {
        return delete_failed(out, "Podman could not be asked about the container.", 0);
    }
    if (code != 0) {
        return delete_refused(out, "Podman cannot find this container. It may already be deleted.");
    }
    text[used] = '\0';
    char *state = text;
    while (*state == ' ' || *state == '\n' || *state == '\t' || *state == '\r') {
        state++;
    }
    size_t end = strlen(state);
    while (end > 0 && (state[end - 1] == ' ' || state[end - 1] == '\n' || state[end - 1] == '\t' || state[end - 1] == '\r')) {
        state[--end] = '\0';
    }
    if (strcmp(state, "running") == 0 || strcmp(state, "paused") == 0 || strcmp(state, "stopping") == 0 ||
        strcmp(state, "restarting") == 0 || strcmp(state, "removing") == 0) {
        char why[4200];
        snprintf(why, sizeof why, "Stop the container first. It is %s.", state);
        return delete_refused(out, why);
    }
    /* A Distrobox box goes through Distrobox, which also removes what it added to the host. It is stopped, so --yes
     * only answers Distrobox's own question; nothing is forced. */
    char distrobox[4200];
    rvd_box_facts box;
    int is_box = rvd_find_distrobox(distrobox, sizeof distrobox) != NULL && rvd_inspect_box(id, &box) == 0 &&
                 box.distrobox && valid_box_name(box.name);
    char *by_distrobox[] = {distrobox, "rm", "--yes", box.name, NULL};
    char *by_podman[] = {"/usr/bin/podman", "--remote=false", "container", "rm", "--", (char *)id, NULL};
    const char *tool = is_box ? "Distrobox" : "Podman";
    run = rvd_run(is_box ? by_distrobox : by_podman, 120000, text, 4096, &used, &code);
    if (run != RVD_RUN_OK || code != 0) {
        snprintf(reason, sizeof reason, "%s could not delete the container.", tool);
        return delete_failed(out, reason, 0);
    }
    char why[1100], still[1300];
    if (unenroll_entry(a->argv[1], kind, id, why, sizeof why) != NULL) {
        snprintf(still, sizeof still, "The container is deleted but is still in the list: %s", why);
        return delete_failed(out, still, 1);
    }
    put(out, "{\"type\":\"" DELETE_REPLY "Deleted\",\"compartmentId\":\"%s\",\"containerId\":\"%s\",\"notes\":["
             "\"Folders and volumes shared with the container were not touched.\"",
        a->argv[1], id);
    if (is_box) {
        char note[400];
        snprintf(note, sizeof note, "Distrobox also removed the apps and programs %s had added to your menu.", box.name);
        put(out, ",");
        put_string(out, note);
    }
    put(out, "]}");
    return out->used;
}

/* ----- the table ----- */

typedef int (*verb_handler)(const arguments *, output *);

static const struct {
    const char *name;
    verb_handler handler;
} VERBS[] = {
    {"enroll", enroll},
    {"unenroll", unenroll},
    {"set-requirements", set_requirements},
    {"check-inventory", check_inventory},
    {"discover", discover},
    {"container-delete", container_delete},
};

static verb_handler find_verb(const char *command)
{
    size_t n = strcspn(command, " ");
    for (size_t i = 0; i < sizeof VERBS / sizeof VERBS[0]; i++) {
        if (strlen(VERBS[i].name) == n && strncmp(command, VERBS[i].name, n) == 0) {
            return VERBS[i].handler;
        }
    }
    return NULL;
}

int rvd_client_verb(const char *command)
{
    return find_verb(command) != NULL;
}

int rvd_client_verb_reply(const char *command, char *buf, size_t capacity)
{
    output out = {buf, capacity, 0};
    verb_handler handler = find_verb(command);
    if (handler == NULL) {
        return failed(&out, "Unknown command");
    }
    arguments a;
    int length;
    if (parse_arguments(command, &a) != 0) {
        length = failed(&out, "Send the command-line arguments as a JSON array of strings");
    } else {
        length = handler(&a, &out);
    }
    json_object_put(a.root);
    return length;
}
