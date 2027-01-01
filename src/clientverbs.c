#define _GNU_SOURCE

#include "rvd_clientverbs.h"
#include "rvd_hostinfo.h"
#include "rvd_environments.h"
#include "rvd_inventory.h"
#include "rvd_observe.h"
#include "rvd_providers.h"
#include "rvd_vmdefine.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <openssl/evp.h>
#include <limits.h>
#include <pwd.h>
#include <sys/stat.h>
#include <libvirt/libvirt.h>
#include <libvirt/virterror.h>
#include <libxml/parser.h>
#include <libxml/tree.h>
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

static void trim_in_place(char *text)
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

/* ----- image trust (Kotlin ImageTrust.kt) ----- */

typedef struct {
    const char *verdict;     /* SIGNATURE_REQUIRED, ACCEPT_ANYTHING, REJECTED or UNKNOWN */
    char scope[512];         /* empty when the default applied or nothing matched */
    char detail[900];
} image_trust;

/* The policy file Podman would read for the user: their own first, then the system's. NULL when none can be read. */
static char *read_policy(void)
{
    char paths[3][4200];
    size_t n = 0;
    const char *config = getenv("XDG_CONFIG_HOME"), *home = getenv("HOME");
    if (config != NULL && config[0] == '/') {
        snprintf(paths[n++], sizeof paths[0], "%.4000s/containers/policy.json", config);
    }
    if (home != NULL && home[0] == '/') {
        snprintf(paths[n++], sizeof paths[0], "%.4000s/.config/containers/policy.json", home);
    }
    snprintf(paths[n++], sizeof paths[0], "/etc/containers/policy.json");
    for (size_t i = 0; i < n; i++) {
        FILE *f = fopen(paths[i], "re");
        if (f == NULL) {
            continue;
        }
        char *text = malloc(1 << 20);
        size_t used = text ? fread(text, 1, (1 << 20) - 1, f) : 0;
        int too_big = text != NULL && used == (1 << 20) - 1 && fgetc(f) != EOF;
        int failed_read = ferror(f);
        fclose(f);
        if (text == NULL || too_big || failed_read) {
            free(text);
            continue;
        }
        text[used] = '\0';
        return text;
    }
    return NULL;
}

/* `registry/ns/repo:tag@sha256:...` as the scopes a policy may name, most specific first (Kotlin policyScopes). */
static size_t policy_scopes(const char *reference, char scopes[][512], size_t max)
{
    char no_digest[512], without_tag[512];
    snprintf(no_digest, sizeof no_digest, "%.*s", (int)strcspn(reference, "@"), reference);
    const char *slash = strrchr(no_digest, '/'), *colon = strrchr(no_digest, ':');
    size_t cut = colon != NULL && (slash == NULL || colon > slash) ? (size_t)(colon - no_digest) : strlen(no_digest);
    snprintf(without_tag, sizeof without_tag, "%.*s", (int)cut, no_digest);
    size_t n = 0;
#define ADD_SCOPE(text)                                                                                                \
    do {                                                                                                               \
        int seen = 0;                                                                                                  \
        for (size_t k = 0; k < n; k++) {                                                                               \
            seen |= strcmp(scopes[k], (text)) == 0;                                                                    \
        }                                                                                                              \
        if (!seen && n < max) {                                                                                        \
            snprintf(scopes[n++], 512, "%s", (text));                                                                  \
        }                                                                                                              \
    } while (0)
    if (strcmp(reference, without_tag) != 0) {
        ADD_SCOPE(reference);
    }
    if (strcmp(no_digest, without_tag) != 0 && strcmp(no_digest, reference) != 0) {
        ADD_SCOPE(no_digest);
    }
    char current[512];
    snprintf(current, sizeof current, "%s", without_tag);
    for (;;) {
        ADD_SCOPE(current);
        char *last = strrchr(current, '/');
        if (last == NULL) {
            break;
        }
        *last = '\0';
    }
#undef ADD_SCOPE
    return n;
}

static void evaluate_trust(const char *reference, const char *policy, image_trust *t)
{
    memset(t, 0, sizeof *t);
    t->verdict = "UNKNOWN";
    if (policy == NULL) {
        snprintf(t->detail, sizeof t->detail, "No containers policy.json could be read");
        return;
    }
    json_object *root = json_tokener_parse(policy);
    if (root == NULL || !json_object_is_type(root, json_type_object)) {
        json_object_put(root);
        snprintf(t->detail, sizeof t->detail, "The containers policy.json is not valid");
        return;
    }
    json_object *transports = NULL, *docker = NULL, *rules = NULL;
    if (json_object_object_get_ex(root, "transports", &transports) && json_object_is_type(transports, json_type_object) &&
        json_object_object_get_ex(transports, "docker", &docker) && !json_object_is_type(docker, json_type_object)) {
        docker = NULL;
    }
    char scopes[64][512];
    size_t count = policy_scopes(reference, scopes, 64);
    for (size_t i = 0; docker != NULL && i < count && t->scope[0] == '\0'; i++) {
        if (json_object_object_get_ex(docker, scopes[i], NULL)) {
            size_t n = strnlen(scopes[i], sizeof scopes[i] - 1);
            if (n >= sizeof t->scope) {
                n = sizeof t->scope - 1;
            }
            memcpy(t->scope, scopes[i], n);
            t->scope[n] = '\0';
        }
    }
    if (t->scope[0] != '\0') {
        json_object_object_get_ex(docker, t->scope, &rules);
    } else {
        json_object_object_get_ex(root, "default", &rules);
    }
    if (rules == NULL || !json_object_is_type(rules, json_type_array)) {
        snprintf(t->detail, sizeof t->detail, "The policy has no usable rule for this image");
        json_object_put(root);
        return;
    }
    const char *where = t->scope[0] ? t->scope : "default";
    size_t n = json_object_array_length(rules);
    int reject = 0, all_insecure = 1, all_signed = 1;
    char types[400] = "";
    for (size_t i = 0; i < n; i++) {
        json_object *rule = json_object_array_get_idx(rules, i), *type = NULL;
        const char *name = json_object_is_type(rule, json_type_object) && json_object_object_get_ex(rule, "type", &type) &&
                                   !json_object_is_type(type, json_type_object) && !json_object_is_type(type, json_type_array) &&
                                   !json_object_is_type(type, json_type_null)
                               ? json_object_get_string(type)
                               : NULL;
        reject |= name != NULL && strcmp(name, "reject") == 0;
        all_insecure &= name != NULL && strcmp(name, "insecureAcceptAnything") == 0;
        int signature = name != NULL && (strcmp(name, "signedBy") == 0 || strcmp(name, "sigstoreSigned") == 0);
        all_signed &= signature;
        if (signature && strstr(types, name) == NULL) {
            size_t used = strlen(types);
            snprintf(types + used, sizeof types - used, "%s%s", used ? ", " : "", name);
        }
    }
    if (n == 0) {
        snprintf(t->detail, sizeof t->detail, "The rule for %s lists no requirements", where);
    } else if (reject) {
        t->verdict = "REJECTED";
        snprintf(t->detail, sizeof t->detail, "The policy rejects %s", where);
    } else if (all_insecure) {
        t->verdict = "ACCEPT_ANYTHING";
        snprintf(t->detail, sizeof t->detail, "The policy for %s accepts any image without a check", where);
    } else if (all_signed) {
        t->verdict = "SIGNATURE_REQUIRED";
        snprintf(t->detail, sizeof t->detail, "The policy for %s requires a signature: %s", where, types);
    } else {
        snprintf(t->detail, sizeof t->detail, "The policy for %s mixes requirements this check does not evaluate", where);
    }
    json_object_put(root);
}

static int may_fetch(const image_trust *t, int accept_unverified)
{
    return strcmp(t->verdict, "SIGNATURE_REQUIRED") == 0 || (accept_unverified && strcmp(t->verdict, "REJECTED") != 0);
}

static int image_trust_verb(const arguments *a, output *out)
{
    if (a->argc != 2) {
        return failed(out, "Usage: rainbow-virtd image-trust IMAGE");
    }
    char *policy = read_policy();
    image_trust t;
    evaluate_trust(a->argv[1], policy, &t);
    free(policy);
    put(out, "{\"reference\":");
    put_string(out, a->argv[1]);
    put(out, ",\"verdict\":\"%s\",\"matchedScope\":", t.verdict);
    put_nullable(out, t.scope);
    put(out, ",\"detail\":");
    put_string(out, t.detail);
    put(out, "}");
    return out->used;
}

/* ----- integrated containers (Kotlin IntegratedCreate.kt, QuadletUnit.kt) ----- */

typedef struct {
    char host[4097];
    char container[4097];
    int read_only;
} shared_folder;

typedef struct {
    char name[65];
    char image[256];
    int pull_missing;
    int home;                 /* 0 none, 1 read-only, 2 read-write */
    shared_folder folders[16];
    size_t folder_count;
    int display, audio;
    int gpu;                  /* 0 none, 1 DRI, 2 NVIDIA_CDI, 3 DRI_AND_NVIDIA_CDI */
    char devices[16][129];
    size_t device_count;
    int network;              /* 0 default, 1 host, 2 none */
    long long memory_mib;     /* -1 when unset */
    double cpus;              /* <= 0 when unset */
    long long pids;           /* -1 when unset */
    char *command[65];
    size_t command_count;
    int accept_unverified;
    json_object *root;
} integrated_spec;

static int box_name_text(const char *name)
{
    return valid_box_name(name);
}

static int image_text(const char *image)
{
    size_t n = strlen(image);
    return n >= 1 && n <= 255 && ((image[0] >= 'a' && image[0] <= 'z') || (image[0] >= '0' && image[0] <= '9')) &&
           strspn(image, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/@:-") == n;
}

static int control_free(const char *text)
{
    const unsigned char *p = (const unsigned char *)text;
    uint32_t cp;
    while (*p) {
        if (!decode_utf8(&p, &cp) || cp < 0x20 || (cp >= 0x7F && cp <= 0x9F)) {
            return 0;
        }
    }
    return 1;
}

/* Kotlin requireSafeMountPath. */
static int safe_mount_path(const char *path)
{
    size_t n = strlen(path);
    if (path[0] != '/' || n > 4096 || !control_free(path) || strchr(path, ':') != NULL || strchr(path, ',') != NULL) {
        return 0;
    }
    char joined[4200];
    snprintf(joined, sizeof joined, "%s/", path);
    return strstr(joined, "/../") == NULL;
}

static int pick_name(json_object *value, const char *const *names, size_t count, int *out)
{
    if (!json_object_is_type(value, json_type_string)) {
        return 0;
    }
    for (size_t i = 0; i < count; i++) {
        if (strcmp(json_object_get_string(value), names[i]) == 0) {
            *out = (int)i;
            return 1;
        }
    }
    return 0;
}

static int whole(json_object *value, long long *out)
{
    if (!json_object_is_type(value, json_type_int)) {
        return 0;
    }
    *out = json_object_get_int64(value);
    return 1;
}

/* Reads a staged spec file: a regular file of at most 64 KiB owned by the user in $XDG_RUNTIME_DIR/rainbow-virtd/specs.
 * Returns the text (to free), or NULL with the reason. */
static char *read_spec(const char *path, char *reason, size_t size)
{
    const char *runtime = getenv("XDG_RUNTIME_DIR");
    char specs[4200], real_specs[PATH_MAX], real_path[PATH_MAX];
    if (runtime == NULL || runtime[0] != '/') {
        snprintf(reason, size, "XDG_RUNTIME_DIR is required");
        return NULL;
    }
    snprintf(specs, sizeof specs, "%.4000s/rainbow-virtd/specs", runtime);
    size_t length;
    if (realpath(specs, real_specs) == NULL || realpath(path, real_path) == NULL ||
        strncmp(real_path, real_specs, (length = strlen(real_specs))) != 0 || real_path[length] != '/') {
        snprintf(reason, size, "Stage the spec file in $XDG_RUNTIME_DIR/rainbow-virtd/specs");
        return NULL;
    }
    FILE *f = fopen(real_path, "re");
    struct stat info;
    if (f == NULL || fstat(fileno(f), &info) != 0 || !S_ISREG(info.st_mode) || info.st_size > 64 * 1024 ||
        info.st_uid != getuid()) {
        if (f != NULL) {
            fclose(f);
        }
        snprintf(reason, size, "Use a spec file of at most 64 KiB");
        return NULL;
    }
    char *text = malloc((size_t)info.st_size + 1);
    size_t got = text ? fread(text, 1, (size_t)info.st_size, f) : 0;
    fclose(f);
    if (text == NULL || got != (size_t)info.st_size) {
        free(text);
        snprintf(reason, size, "Use a spec file of at most 64 KiB");
        return NULL;
    }
    text[got] = '\0';
    return text;
}

/* Kotlin IntegratedSpec decoding and its checks. Returns 0, or -1 with the reason. */
static int parse_integrated_spec(const char *text, integrated_spec *s, char *reason, size_t size)
{
    memset(s, 0, sizeof *s);
    s->memory_mib = -1;
    s->pids = -1;
    s->root = json_tokener_parse(text);
    if (s->root == NULL || !json_object_is_type(s->root, json_type_object)) {
        snprintf(reason, size, "The spec is not a JSON object");
        return -1;
    }
    static const char *const KEYS[] = {"name", "image", "pull", "home", "folders", "display", "audio", "gpu", "devices",
                                       "network", "limits", "command", "acceptUnverifiedImage"};
    json_object_object_foreach(s->root, key, value)
    {
        int known = 0;
        for (size_t i = 0; i < sizeof KEYS / sizeof KEYS[0]; i++) {
            known |= strcmp(key, KEYS[i]) == 0;
        }
        if (!known) {
            snprintf(reason, size, "The spec has an unknown field: %.200s", key);
            return -1;
        }
        (void)value;
    }
    json_object *v;
    if (!json_object_object_get_ex(s->root, "name", &v) || !json_object_is_type(v, json_type_string) ||
        !json_object_object_get_ex(s->root, "image", NULL)) {
        snprintf(reason, size, "The spec needs a name and an image");
        return -1;
    }
    snprintf(s->name, sizeof s->name, "%.64s", json_object_get_string(v));
    const char *name = json_object_get_string(v);
    json_object_object_get_ex(s->root, "image", &v);
    if (!json_object_is_type(v, json_type_string)) {
        snprintf(reason, size, "The spec needs a name and an image");
        return -1;
    }
    const char *image = json_object_get_string(v);
    static const char *const PULLS[] = {"NEVER", "MISSING"};
    static const char *const HOMES[] = {"NONE", "READ_ONLY", "READ_WRITE"};
    static const char *const GPUS[] = {"NONE", "DRI", "NVIDIA_CDI", "DRI_AND_NVIDIA_CDI"};
    static const char *const NETWORKS[] = {"DEFAULT", "HOST", "NONE"};
    if ((json_object_object_get_ex(s->root, "pull", &v) && !pick_name(v, PULLS, 2, &s->pull_missing)) ||
        (json_object_object_get_ex(s->root, "home", &v) && !pick_name(v, HOMES, 3, &s->home)) ||
        (json_object_object_get_ex(s->root, "gpu", &v) && !pick_name(v, GPUS, 4, &s->gpu)) ||
        (json_object_object_get_ex(s->root, "network", &v) && !pick_name(v, NETWORKS, 3, &s->network))) {
        snprintf(reason, size, "The spec names an unknown choice");
        return -1;
    }
    const char *flags[] = {"display", "audio", "acceptUnverifiedImage"};
    int *targets[] = {&s->display, &s->audio, &s->accept_unverified};
    for (int i = 0; i < 3; i++) {
        if (json_object_object_get_ex(s->root, flags[i], &v)) {
            if (!json_object_is_type(v, json_type_boolean)) {
                snprintf(reason, size, "The spec's %s must be true or false", flags[i]);
                return -1;
            }
            *targets[i] = json_object_get_boolean(v);
        }
    }
    /* limits: ResourceLimits checks come when it is built, before the spec's own */
    if (json_object_object_get_ex(s->root, "limits", &v)) {
        if (!json_object_is_type(v, json_type_object)) {
            snprintf(reason, size, "The spec's limits must be an object");
            return -1;
        }
        json_object *x;
        json_object_object_foreach(v, lkey, lvalue)
        {
            if (strcmp(lkey, "memoryMiB") != 0 && strcmp(lkey, "cpus") != 0 && strcmp(lkey, "pidsLimit") != 0) {
                snprintf(reason, size, "The spec has an unknown field: limits.%.200s", lkey);
                return -1;
            }
            (void)lvalue;
        }
        if (json_object_object_get_ex(v, "memoryMiB", &x) && !json_object_is_type(x, json_type_null) &&
            (!whole(x, &s->memory_mib) || s->memory_mib < 16 || s->memory_mib > 4194304)) {
            snprintf(reason, size, "Use 16 MiB to 4 TiB of memory");
            return -1;
        }
        if (json_object_object_get_ex(v, "cpus", &x) && !json_object_is_type(x, json_type_null)) {
            if (!json_object_is_type(x, json_type_double) && !json_object_is_type(x, json_type_int)) {
                snprintf(reason, size, "Use more than 0 and at most 1024 CPUs");
                return -1;
            }
            s->cpus = json_object_get_double(x);
            if (!(s->cpus > 0.0 && s->cpus <= 1024.0)) {
                snprintf(reason, size, "Use more than 0 and at most 1024 CPUs");
                return -1;
            }
        }
        if (json_object_object_get_ex(v, "pidsLimit", &x) && !json_object_is_type(x, json_type_null) &&
            (!whole(x, &s->pids) || s->pids < 1 || s->pids > 4194304)) {
            snprintf(reason, size, "Use a process limit of 1 to 4194304");
            return -1;
        }
    }
    if (json_object_object_get_ex(s->root, "folders", &v)) {
        if (!json_object_is_type(v, json_type_array)) {
            snprintf(reason, size, "The spec's folders must be a list");
            return -1;
        }
        for (size_t i = 0; i < json_object_array_length(v); i++) {
            json_object *f = json_object_array_get_idx(v, i), *h = NULL, *c = NULL, *r = NULL;
            if (!json_object_is_type(f, json_type_object) || !json_object_object_get_ex(f, "hostPath", &h) ||
                !json_object_object_get_ex(f, "containerPath", &c) || !json_object_is_type(h, json_type_string) ||
                !json_object_is_type(c, json_type_string) ||
                (json_object_object_get_ex(f, "readOnly", &r) && !json_object_is_type(r, json_type_boolean))) {
                snprintf(reason, size, "Each shared folder needs a hostPath and a containerPath");
                return -1;
            }
            if (!safe_mount_path(json_object_get_string(h))) {
                snprintf(reason, size, "Host folder must be an absolute path without colons, commas, control characters or .. segments");
                return -1;
            }
            if (!safe_mount_path(json_object_get_string(c))) {
                snprintf(reason, size,
                         "Container folder must be an absolute path without colons, commas, control characters or .. segments");
                return -1;
            }
            if (s->folder_count < 16) {
                shared_folder *sf = &s->folders[s->folder_count];
                snprintf(sf->host, sizeof sf->host, "%s", json_object_get_string(h));
                snprintf(sf->container, sizeof sf->container, "%s", json_object_get_string(c));
                sf->read_only = r == NULL || json_object_get_boolean(r);
            }
            s->folder_count++;
        }
    }
    size_t devices = 0;
    int devices_ok = 1;
    if (json_object_object_get_ex(s->root, "devices", &v)) {
        if (!json_object_is_type(v, json_type_array)) {
            snprintf(reason, size, "The spec's devices must be a list");
            return -1;
        }
        devices = json_object_array_length(v);
        for (size_t i = 0; i < devices; i++) {
            json_object *d = json_object_array_get_idx(v, i);
            if (!json_object_is_type(d, json_type_string)) {
                snprintf(reason, size, "The spec's devices must be a list of paths");
                return -1;
            }
            const char *path = json_object_get_string(d);
            size_t n = strlen(path);
            devices_ok &= strncmp(path, "/dev/", 5) == 0 && n <= 128 &&
                          strspn(path, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./-") == n &&
                          strstr(path, "..") == NULL;
            if (i < 16) {
                snprintf(s->devices[i], sizeof s->devices[i], "%.128s", path);
            }
        }
        s->device_count = devices < 16 ? devices : 16;
    }
    int command_given = json_object_object_get_ex(s->root, "command", &v);
    size_t command_count = 0;
    int command_ok = 1;
    if (command_given) {
        if (!json_object_is_type(v, json_type_array)) {
            snprintf(reason, size, "The spec's command must be a list");
            return -1;
        }
        command_count = json_object_array_length(v);
        for (size_t i = 0; i < command_count; i++) {
            json_object *c = json_object_array_get_idx(v, i);
            if (!json_object_is_type(c, json_type_string)) {
                snprintf(reason, size, "The spec's command must be a list of strings");
                return -1;
            }
            const char *arg = json_object_get_string(c);
            command_ok &= strlen(arg) <= 1024 * 4 && control_free(arg);
            if (i < 64) {
                s->command[i] = (char *)arg;
            }
        }
    } else {
        static char sleep_word[] = "sleep", infinity[] = "infinity";
        s->command[0] = sleep_word;
        s->command[1] = infinity;
        command_count = 2;
    }
    s->command_count = command_count < 64 ? command_count : 64;
    /* The IntegratedSpec init checks, in their order. */
    if (!box_name_text(name)) {
        snprintf(reason, size, "Use a container name of 1 to 64 letters, digits, dots, dashes or underscores");
        return -1;
    }
    if (!image_text(image)) {
        snprintf(reason, size, "Use a plain image reference");
        return -1;
    }
    snprintf(s->image, sizeof s->image, "%s", image);
    if (s->folder_count > 16 || devices > 16) {
        snprintf(reason, size, "Share at most 16 folders and 16 devices");
        return -1;
    }
    if (!devices_ok) {
        snprintf(reason, size, "Use device nodes under /dev");
        return -1;
    }
    if (command_count == 0 || command_count > 64 || !command_ok) {
        snprintf(reason, size, "Use a command of up to 64 arguments");
        return -1;
    }
    return 0;
}

/* The session facts the container is wired to (Kotlin SessionFacts). */
typedef struct {
    char home[4097];
    char runtime[4097];
    char wayland[64];        /* empty when no single Wayland socket is known */
} session_facts;

static void session(session_facts *f)
{
    memset(f, 0, sizeof *f);
    struct passwd *pw = getpwuid(getuid());
    snprintf(f->home, sizeof f->home, "%s", pw && pw->pw_dir ? pw->pw_dir : "");
    const char *runtime = getenv("XDG_RUNTIME_DIR");
    char real[PATH_MAX];
    snprintf(f->runtime, sizeof f->runtime, "%s", runtime && realpath(runtime, real) ? real : (runtime ? runtime : ""));
    /* The Kotlin client used its caller's WAYLAND_DISPLAY. The daemon uses its own, or else the one wayland-N socket in
     * the runtime directory; with several it does not guess. */
    const char *wayland = getenv("WAYLAND_DISPLAY");
    if (wayland != NULL && strchr(wayland, '/') == NULL) {
        snprintf(f->wayland, sizeof f->wayland, "%.60s", wayland);
        return;
    }
    DIR *dir = runtime ? opendir(runtime) : NULL;
    int found = 0;
    struct dirent *e;
    while (dir != NULL && (e = readdir(dir)) != NULL) {
        size_t n = strlen(e->d_name);
        if (n > 8 && n < 40 && strncmp(e->d_name, "wayland-", 8) == 0 && strspn(e->d_name + 8, "0123456789") == n - 8) {
            found++;
            snprintf(f->wayland, sizeof f->wayland, "%.60s", e->d_name);
        }
    }
    if (dir != NULL) {
        closedir(dir);
    }
    if (found != 1) {
        f->wayland[0] = '\0';
    }
}

static int wayland_name(const char *name)
{
    size_t n = strlen(name);
    return n > 8 && strncmp(name, "wayland-", 8) == 0 && strspn(name + 8, "0123456789") == n - 8;
}

/* Java's Double.toString for the CPU count: the shortest form that reads back, with ".0" for a whole number. */
static void java_double(double value, char *out, size_t size)
{
    for (int precision = 1; precision <= 17; precision++) {
        snprintf(out, size, "%.*g", precision, value);
        if (strtod(out, NULL) == value) {
            break;
        }
    }
    if (strchr(out, 'e') == NULL && strchr(out, '.') == NULL) {
        size_t n = strlen(out);
        snprintf(out + n, size - n, ".0");
    }
}

typedef struct {
    char *argv[200];
    size_t argc;
    char storage[64][8400];
    size_t used;
} podman_args;

static void arg(podman_args *p, const char *text)
{
    if (p->argc < 199) {
        p->argv[p->argc++] = (char *)text;
    }
}

static const char *own(podman_args *p, const char *format, ...)
{
    if (p->used >= 64) {
        return "";
    }
    va_list args;
    va_start(args, format);
    vsnprintf(p->storage[p->used], sizeof p->storage[0], format, args);
    va_end(args);
    return p->storage[p->used++];
}

/* Kotlin integratedCreateArguments. Problems go into `problems` (one per line). */
static void create_arguments(const integrated_spec *s, const session_facts *f, podman_args *p, char *problems, size_t size)
{
    problems[0] = '\0';
    p->argc = 0;
    p->used = 0;
    arg(p, "/usr/bin/podman");
    arg(p, "--remote=false");
    arg(p, "container");
    arg(p, "create");
    arg(p, "--name");
    arg(p, s->name);
    arg(p, s->pull_missing ? "--pull=missing" : "--pull=never");
    arg(p, "--userns=keep-id");
    arg(p, "--label");
    arg(p, "io.mytop.kind=integrated");
    arg(p, "--security-opt");
    arg(p, "no-new-privileges");
    if (s->network == 1) {
        arg(p, "--network");
        arg(p, "host");
    } else if (s->network == 2) {
        arg(p, "--network");
        arg(p, "none");
    }
    if (s->home != 0) {
        arg(p, "-v");
        arg(p, s->home == 1 ? own(p, "%s:%s:ro", f->home, f->home) : own(p, "%s:%s", f->home, f->home));
    }
    for (size_t i = 0; i < s->folder_count; i++) {
        arg(p, "-v");
        arg(p, own(p, "%s:%s%s", s->folders[i].host, s->folders[i].container, s->folders[i].read_only ? ":ro" : ""));
    }
    if (s->display) {
        if (!wayland_name(f->wayland)) {
            snprintf(problems, size, "display: no Wayland socket name (WAYLAND_DISPLAY) is available in this session");
        } else {
            arg(p, "-v");
            arg(p, own(p, "%s/%s:%s/%s", f->runtime, f->wayland, f->runtime, f->wayland));
            arg(p, "-e");
            arg(p, own(p, "WAYLAND_DISPLAY=%s", f->wayland));
            arg(p, "-e");
            arg(p, own(p, "XDG_RUNTIME_DIR=%s", f->runtime));
            arg(p, "-v");
            arg(p, "/tmp/.X11-unix:/tmp/.X11-unix");
        }
    }
    if (s->audio) {
        arg(p, "-v");
        arg(p, own(p, "%s/pipewire-0:%s/pipewire-0", f->runtime, f->runtime));
        arg(p, "-e");
        arg(p, own(p, "XDG_RUNTIME_DIR=%s", f->runtime));
    }
    if (s->gpu == 1 || s->gpu == 3) {
        arg(p, "--device");
        arg(p, "/dev/dri");
    }
    if (s->gpu == 2 || s->gpu == 3) {
        arg(p, "--device");
        arg(p, "nvidia.com/gpu=all");
    }
    for (size_t i = 0; i < s->device_count; i++) {
        arg(p, "--device");
        arg(p, s->devices[i]);
    }
    if (s->memory_mib >= 0) {
        arg(p, "--memory");
        arg(p, own(p, "%lldm", s->memory_mib));
    }
    if (s->cpus > 0) {
        char cpus[40];
        java_double(s->cpus, cpus, sizeof cpus);
        arg(p, "--cpus");
        arg(p, own(p, "%s", cpus));
    }
    if (s->pids >= 0) {
        arg(p, "--pids-limit");
        arg(p, own(p, "%lld", s->pids));
    }
    arg(p, "--");
    arg(p, s->image);
    for (size_t i = 0; i < s->command_count; i++) {
        arg(p, s->command[i]);
    }
    p->argv[p->argc] = NULL;
}

static void put_list_item(output *out, int *first, const char *text)
{
    put(out, "%s", *first ? "" : ",");
    put_string(out, text);
    *first = 0;
}

/* Kotlin declaredShares. */
static void put_declared_shares(output *out, const integrated_spec *s)
{
    int first = 1;
    put(out, "[");
    put_list_item(out, &first, "SHARED_HOST_KERNEL");
    if (s->home != 0) {
        put_list_item(out, &first, "SHARED_HOME_DIRECTORY");
    }
    if (s->folder_count > 0) {
        put_list_item(out, &first, "HOST_FILESYSTEM_PASSTHROUGH");
    }
    if (s->display) {
        put_list_item(out, &first, "SHARED_DISPLAY_SOCKET");
    }
    if (s->audio) {
        put_list_item(out, &first, "SHARED_AUDIO_SOCKET");
    }
    if (s->gpu == 1 || s->gpu == 3) {
        put_list_item(out, &first, "HOST_GPU_DRI");
    }
    if (s->gpu == 2 || s->gpu == 3) {
        put_list_item(out, &first, "HOST_GPU_NVIDIA");
    }
    if (s->gpu != 0 || s->device_count > 0) {
        put_list_item(out, &first, "HOST_DEVICE_NODES");
    }
    if (s->network == 1) {
        put_list_item(out, &first, "HOST_NAMESPACES");
    }
    put(out, "]");
}

/* The host facilities the spec relies on (Kotlin integratedHostRequirements and integratedDeviceProblems), appended
 * to `problems` one per line. */
static void host_problems(const integrated_spec *s, char *problems, size_t size)
{
    size_t used = strlen(problems);
#define PROBLEM(...)                                                                                                   \
    do {                                                                                                               \
        if (used < size) {                                                                                             \
            int n_ = snprintf(problems + used, size - used, "%s", used ? "\n" : "");                                  \
            used += n_ > 0 ? (size_t)n_ : 0;                                                                           \
            n_ = used < size ? snprintf(problems + used, size - used, __VA_ARGS__) : 0;                               \
            used += n_ > 0 ? (size_t)n_ : 0;                                                                           \
        }                                                                                                              \
    } while (0)
    if (s->pull_missing) {
        char *policy = read_policy();
        image_trust t;
        evaluate_trust(s->image, policy, &t);
        free(policy);
        if (!may_fetch(&t, s->accept_unverified)) {
            PROBLEM("Image %s: %s. Set acceptUnverifiedImage to fetch it anyway, or pull a signed image first.", s->image,
                    t.detail);
        }
    }
    size_t capacity = 1 << 20;
    char *report = malloc(capacity);
    int length = report ? rvd_host_capabilities_reply(report, capacity) : -1;
    json_object *root = length > 0 ? json_tokener_parse(report) : NULL;
    free(report);
    json_object *videos = NULL, *usb = NULL, *evidence = NULL;
    if (root != NULL) {
        json_object_object_get_ex(root, "videoNodes", &videos);
        json_object_object_get_ex(root, "usbNodes", &usb);
        json_object_object_get_ex(root, "evidence", &evidence);
    }
    for (size_t i = 0; i < s->device_count; i++) {
        const char *path = s->devices[i];
        int video = strncmp(path, "/dev/video", 10) == 0 && path[10] != '\0' && strspn(path + 10, "0123456789") == strlen(path + 10);
        int usb_node = strlen(path) == 20 && strncmp(path, "/dev/bus/usb/", 13) == 0 && strspn(path + 13, "0123456789") == 3 &&
                       path[16] == '/' && strspn(path + 17, "0123456789") == 3;
        json_object *list = video ? videos : usb_node ? usb : NULL;
        int seen = 0;
        for (size_t k = 0; list != NULL && json_object_is_type(list, json_type_array) && k < json_object_array_length(list); k++) {
            seen |= strcmp(json_object_get_string(json_object_array_get_idx(list, k)), path) == 0;
        }
        if (video && !seen) {
            PROBLEM("Video device no longer accessible: %s", path);
        } else if (usb_node && !seen) {
            PROBLEM("USB device no longer accessible: %s", path);
        } else if (!video && !usb_node && (strncmp(path, "/dev/video", 10) == 0 || strncmp(path, "/dev/bus/usb", 12) == 0)) {
            PROBLEM("Device is not an observed camera or USB node: %s", path);
        }
    }
    const char *needed[4];
    size_t need = 0;
    if (s->audio) {
        needed[need++] = "PIPEWIRE_SOCKET";
    }
    if (s->gpu == 1 || s->gpu == 3) {
        needed[need++] = "DRI_RENDER_NODE";
    }
    if (s->gpu == 2 || s->gpu == 3) {
        needed[need++] = "NVIDIA_CDI";
        needed[need++] = "NVIDIA_DEVICE_NODES";
    }
    for (size_t i = 0; i < need; i++) {
        const char *status = NULL, *detail = NULL;
        for (size_t k = 0; evidence != NULL && json_object_is_type(evidence, json_type_array) && k < json_object_array_length(evidence); k++) {
            json_object *e = json_object_array_get_idx(evidence, k), *c = NULL, *st = NULL, *d = NULL;
            if (json_object_object_get_ex(e, "capability", &c) && strcmp(json_object_get_string(c), needed[i]) == 0) {
                json_object_object_get_ex(e, "status", &st);
                json_object_object_get_ex(e, "detail", &d);
                status = st ? json_object_get_string(st) : NULL;
                detail = d ? json_object_get_string(d) : NULL;
                break;
            }
        }
        if (status == NULL || strcmp(status, "AVAILABLE") != 0) {
            PROBLEM("%s: %s", needed[i], detail ? detail : "not probed");
        }
    }
    json_object_put(root);
#undef PROBLEM
}

#define CREATE_REPLY "dev.droidtop.shared.containers.agent.IntegratedCreateReply."

static int put_reasons(output *out, const char *type, const char *lines)
{
    out->used = 0;
    put(out, "{\"type\":\"%s\",\"reasons\":[", type);
    int first = 1;
    for (const char *line = lines; *line;) {
        size_t n = strcspn(line, "\n");
        char item[1400];
        snprintf(item, sizeof item, "%.*s", (int)(n < sizeof item - 1 ? n : sizeof item - 1), line);
        put_list_item(out, &first, item);
        line += n + (line[n] == '\n');
    }
    put(out, "]}");
    return out->used;
}

static int create_failed(output *out, const char *reason)
{
    out->used = 0;
    put(out, "{\"type\":\"" CREATE_REPLY "Failed\",\"reason\":");
    put_string(out, reason);
    put(out, "}");
    return out->used;
}

/* Enrolls a container the daemon just made or found, after Podman confirms it. Returns NULL or the reason. */
static const char *enroll_container(const char *id, const char *name, rvd_kind kind, const char *instance,
                                    const char *unverified, char *reason, size_t size)
{
    char why[700];
    if (verify_workload(kind, instance, why, sizeof why) != NULL) {
        snprintf(reason, size, "%s", unverified);
        return reason;
    }
    edit_request r;
    memset(&r, 0, sizeof r);
    snprintf(r.compartment.id, sizeof r.compartment.id, "%s", id);
    snprintf(r.compartment.name, sizeof r.compartment.name, "%s", name);
    r.compartment.kind = kind;
    snprintf(r.compartment.instance, sizeof r.compartment.instance, "%s", instance);
    return rvd_inventory_update(getuid(), 1, enroll_edit, &r, reason, size) == 0 ? NULL : reason;
}

static void remove_container(const char *id)
{
    char *argv[] = {"/usr/bin/podman", "--remote=false", "container", "rm", "--force", "--", (char *)id, NULL};
    char text[4097];
    size_t used;
    int code;
    rvd_run(argv, 120000, text, 4096, &used, &code);
}

/* A provider's reply as the Kotlin runProvider failures named it. */
static const char *run_failure(int run, const char *program)
{
    static _Thread_local char text[200];
    if (run == RVD_RUN_TIMED_OUT) {
        snprintf(text, sizeof text, "%s timed out", program);
    } else if (run == RVD_RUN_TOO_LONG) {
        snprintf(text, sizeof text, "%s printed too much", program);
    } else {
        snprintf(text, sizeof text, "Could not launch %s", program);
    }
    return text;
}

/* The last line of a provider's output, trimmed. */
static void last_line(char *text, char *out, size_t size)
{
    size_t n = strlen(text);
    while (n > 0 && (text[n - 1] == '\n' || text[n - 1] == ' ' || text[n - 1] == '\t' || text[n - 1] == '\r')) {
        text[--n] = '\0';
    }
    char *line = strrchr(text, '\n');
    line = line ? line + 1 : text;
    while (*line == ' ' || *line == '\t' || *line == '\r') {
        line++;
    }
    snprintf(out, size, "%s", line);
}

static int integrated_create(const arguments *a, output *out)
{
    if (a->argc != 3) {
        return failed(out, "Usage: rainbow-virtd integrated-create SPEC.json COMPARTMENT_ID");
    }
    const char *refusal = editing_user();
    if (refusal != NULL) {
        return failed(out, "%s", refusal);
    }
    char reason[1400];
    char *text = read_spec(a->argv[1], reason, sizeof reason);
    if (text == NULL) {
        return failed(out, "%s", reason);
    }
    integrated_spec *s = calloc(1, sizeof *s);
    session_facts *f = calloc(1, sizeof *f);
    podman_args *p = calloc(1, sizeof *p);
    char *problems = malloc(16384);
    int length;
    if (s == NULL || f == NULL || p == NULL || problems == NULL) {
        length = failed(out, "Could not read the spec");
        goto done;
    }
    if (parse_integrated_spec(text, s, reason, sizeof reason) != 0) {
        length = failed(out, "%s", reason);
        goto done;
    }
    session(f);
    create_arguments(s, f, p, problems, 16384);
    host_problems(s, problems, 16384);
    if (problems[0] != '\0') {
        length = put_reasons(out, CREATE_REPLY "Refused", problems);
        goto done;
    }
    char output_text[4097];
    size_t used = 0;
    int code = -1;
    int run = rvd_run(p->argv, 120000, output_text, 4096, &used, &code);
    if (run != RVD_RUN_OK) {
        length = create_failed(out, run_failure(run, "/usr/bin/podman"));
        goto done;
    }
    if (code != 0) {
        length = create_failed(out, "Podman could not create the container. Check the image, its name and your rootless Podman setup.");
        goto done;
    }
    output_text[used] = '\0';
    char id[200];
    last_line(output_text, id, sizeof id);
    if (!valid_hex(id, 64)) {
        length = create_failed(out, "Podman did not return a container ID");
        goto done;
    }
    if (!rvd_inventory_valid_id(a->argv[2])) {
        remove_container(id);
        length = put_reasons(out, CREATE_REPLY "Refused", "Use a lowercase compartment ID of up to 64 characters");
        goto done;
    }
    char why[1200];
    if (enroll_container(a->argv[2], s->name, RVD_KIND_INTEGRATED_CONTAINER, id, "Could not verify the new container.", why,
                         sizeof why) != NULL) {
        remove_container(id);
        char message[1300];
        snprintf(message, sizeof message, "%s The new container was removed.", why);
        length = create_failed(out, message);
        goto done;
    }
    put(out, "{\"type\":\"" CREATE_REPLY "Created\",\"compartmentId\":\"%s\",\"containerId\":\"%s\",\"shares\":", a->argv[2], id);
    put_declared_shares(out, s);
    put(out, ",\"notes\":[");
    if (s->memory_mib >= 0 || s->cpus > 0 || s->pids >= 0) {
        put(out, "\"Limits bind only if your user cgroup has those controllers delegated; check `info`.\",");
    }
    put(out, "\"Isolation: shares the host kernel and what the report lists; no guarantee is claimed.\"]}");
    length = out->used;
done:
    if (s != NULL) {
        json_object_put(s->root);
    }
    free(text);
    free(s);
    free(f);
    free(p);
    free(problems);
    return length;
}

/* systemd expands % in every value, so a literal percent sign is doubled (Kotlin unitValue). */
static void unit_value(const char *in, char *out, size_t size)
{
    size_t used = 0;
    for (const char *c = in; *c && used + 2 < size; c++) {
        out[used++] = *c;
        if (*c == '%') {
            out[used++] = '%';
        }
    }
    out[used] = '\0';
}

/* One Exec= argument with systemd quoting and $ doubled (Kotlin execArgument). */
static void exec_argument(const char *in, char *out, size_t size)
{
    char value[8400], escaped[17000];
    unit_value(in, value, sizeof value);
    size_t used = 0;
    int quote = value[0] == '\0';
    for (const char *c = value; *c && used + 3 < sizeof escaped; c++) {
        if (*c == '\\' || *c == '"') {
            escaped[used++] = '\\';
            escaped[used++] = *c;
        } else if (*c == '$') {
            escaped[used++] = '$';
            escaped[used++] = '$';
        } else {
            escaped[used++] = *c;
        }
        quote |= *c == ' ' || *c == '\t' || *c == '\'' || *c == '"' || *c == ';';
    }
    escaped[used] = '\0';
    if (quote) {
        snprintf(out, size, "\"%s\"", escaped);
    } else {
        snprintf(out, size, "%s", escaped);
    }
}

typedef struct {
    char *text;
    size_t used, capacity;
} text_buffer;

static void append(text_buffer *b, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    int n = vsnprintf(b->text + b->used, b->capacity - b->used, format, args);
    va_end(args);
    if (n > 0) {
        b->used = b->used + (size_t)n < b->capacity ? b->used + (size_t)n : b->capacity - 1;
    }
}

/* Kotlin renderQuadletContainer. */
static void render_quadlet(const integrated_spec *s, const session_facts *f, text_buffer *b, char *problems, size_t size)
{
    char v1[8400], v2[8400];
    problems[0] = '\0';
    append(b, "# Written by rainbow-virtd. Edit the spec and generate again rather than changing this by hand.\n[Unit]\n");
    unit_value(s->name, v1, sizeof v1);
    append(b, "Description=Mytop integrated container %s\n\n[Container]\n", v1);
    append(b, "ContainerName=%s\n", s->name);
    unit_value(s->image, v1, sizeof v1);
    append(b, "Image=%s\nPull=%s\nUserNS=keep-id\nLabel=io.mytop.kind=integrated\nNoNewPrivileges=true\n", v1,
           s->pull_missing ? "missing" : "never");
    if (s->network == 1) {
        append(b, "Network=host\n");
    } else if (s->network == 2) {
        append(b, "Network=none\n");
    }
    if (s->home != 0) {
        unit_value(f->home, v1, sizeof v1);
        append(b, "Volume=%s:%s%s\n", v1, v1, s->home == 1 ? ":ro" : "");
    }
    for (size_t i = 0; i < s->folder_count; i++) {
        unit_value(s->folders[i].host, v1, sizeof v1);
        unit_value(s->folders[i].container, v2, sizeof v2);
        append(b, "Volume=%s:%s%s\n", v1, v2, s->folders[i].read_only ? ":ro" : "");
    }
    if (s->display) {
        if (!wayland_name(f->wayland)) {
            snprintf(problems, size, "display: no Wayland socket name (WAYLAND_DISPLAY) is available in this session");
        } else {
            append(b, "Volume=%s/%s:%s/%s\nVolume=/tmp/.X11-unix:/tmp/.X11-unix\nEnvironment=WAYLAND_DISPLAY=%s\n"
                      "Environment=XDG_RUNTIME_DIR=%s\n",
                   f->runtime, f->wayland, f->runtime, f->wayland, f->wayland, f->runtime);
        }
    }
    if (s->audio) {
        append(b, "Volume=%s/pipewire-0:%s/pipewire-0\n", f->runtime, f->runtime);
        if (!s->display) {
            append(b, "Environment=XDG_RUNTIME_DIR=%s\n", f->runtime);
        }
    }
    if (s->gpu == 1 || s->gpu == 3) {
        append(b, "AddDevice=/dev/dri\n");
    }
    if (s->gpu == 2 || s->gpu == 3) {
        append(b, "AddDevice=nvidia.com/gpu=all\n");
    }
    for (size_t i = 0; i < s->device_count; i++) {
        append(b, "AddDevice=%s\n", s->devices[i]);
    }
    if (s->memory_mib >= 0) {
        append(b, "PodmanArgs=--memory %lldm\n", s->memory_mib);
    }
    if (s->cpus > 0) {
        char cpus[40];
        java_double(s->cpus, cpus, sizeof cpus);
        append(b, "PodmanArgs=--cpus %s\n", cpus);
    }
    if (s->pids >= 0) {
        append(b, "PidsLimit=%lld\n", s->pids);
    }
    append(b, "Exec=");
    for (size_t i = 0; i < s->command_count; i++) {
        char quoted[17100];
        exec_argument(s->command[i], quoted, sizeof quoted);
        append(b, "%s%s", i ? " " : "", quoted);
    }
    append(b, "\n\n[Service]\nRestart=on-failure\nTimeoutStartSec=300\n\n[Install]\nWantedBy=default.target\n");
}

#define QUADLET_REPLY "dev.droidtop.shared.containers.agent.QuadletReply."

/* Creates `path` with its missing parents (owner-only), failing when it exists. Returns 0, or -1 with errno. */
static int create_new_file(const char *path, const char *content)
{
    char dir[4500];
    if (strlen(path) >= sizeof dir) {
        errno = ENAMETOOLONG;
        return -1;
    }
    snprintf(dir, sizeof dir, "%s", path);
    for (char *slash = strchr(dir + 1, '/'); slash != NULL; slash = strchr(slash + 1, '/')) {
        *slash = '\0';
        if (mkdir(dir, 0700) != 0 && errno != EEXIST) {
            return -1;
        }
        *slash = '/';
    }
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0644);
    if (fd < 0) {
        return -1;
    }
    size_t length = strlen(content), written = 0;
    while (written < length) {
        ssize_t n = write(fd, content + written, length - written);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        written += (size_t)n;
    }
    return close(fd);
}

static int integrated_quadlet(const arguments *a, output *out)
{
    if (!(a->argc == 2 || (a->argc == 3 && strcmp(a->argv[2], "--install") == 0))) {
        return failed(out, "Usage: rainbow-virtd integrated-quadlet SPEC.json [--install]");
    }
    const char *refusal = editing_user();
    if (refusal != NULL) {
        return failed(out, "%s", refusal);
    }
    char reason[1400];
    char *text = read_spec(a->argv[1], reason, sizeof reason);
    if (text == NULL) {
        return failed(out, "%s", reason);
    }
    integrated_spec *s = calloc(1, sizeof *s);
    session_facts *f = calloc(1, sizeof *f);
    char *problems = malloc(16384);
    text_buffer unit = {calloc(1, 1 << 20), 0, 1 << 20};
    int length;
    if (s == NULL || f == NULL || problems == NULL || unit.text == NULL) {
        length = failed(out, "Could not read the spec");
        goto done;
    }
    if (parse_integrated_spec(text, s, reason, sizeof reason) != 0) {
        length = failed(out, "%s", reason);
        goto done;
    }
    session(f);
    render_quadlet(s, f, &unit, problems, 16384);
    host_problems(s, problems, 16384);
    if (problems[0] != '\0') {
        length = put_reasons(out, QUADLET_REPLY "Refused", problems);
        goto done;
    }
    if (a->argc == 2) {
        put(out, "{\"type\":\"" QUADLET_REPLY "Rendered\",\"unit\":");
        put_string(out, unit.text);
        put(out, "}");
        length = out->used;
        goto done;
    }
    const char *config = getenv("XDG_CONFIG_HOME");
    char target[4400];
    if (config != NULL && config[0] == '/') {
        snprintf(target, sizeof target, "%.4000s/containers/systemd/%s.container", config, s->name);
    } else {
        snprintf(target, sizeof target, "%.4000s/.config/containers/systemd/%s.container", f->home, s->name);
    }
    char problem[4700];
    FILE *existing = fopen(target, "re");
    if (existing != NULL) {
        char *old = malloc(unit.used + 2);
        size_t got = old ? fread(old, 1, unit.used + 1, existing) : 0;
        fclose(existing);
        int same = old != NULL && got == unit.used && memcmp(old, unit.text, unit.used) == 0;
        free(old);
        if (!same) {
            snprintf(problem, sizeof problem, "%s already exists with different content; it was not changed", target);
            length = put_reasons(out, QUADLET_REPLY "Refused", problem);
            goto done;
        }
    } else if (create_new_file(target, unit.text) != 0) {
        snprintf(problem, sizeof problem, "Could not write %s: %s", target, strerror(errno));
        length = put_reasons(out, QUADLET_REPLY "Refused", problem);
        goto done;
    }
    char *reload[] = {"/usr/bin/systemctl", "--user", "daemon-reload", NULL};
    char ignored[4097];
    size_t used = 0;
    int code = -1;
    int run = rvd_run(reload, 20000, ignored, 4096, &used, &code);
    if (run != RVD_RUN_OK) {
        snprintf(problem, sizeof problem, "The unit was written but systemd could not be reloaded: %s",
                 run_failure(run, "/usr/bin/systemctl"));
        length = put_reasons(out, QUADLET_REPLY "Refused", problem);
        goto done;
    }
    if (code != 0) {
        length = put_reasons(out, QUADLET_REPLY "Refused", "The unit was written but `systemctl --user daemon-reload` failed");
        goto done;
    }
    put(out, "{\"type\":\"" QUADLET_REPLY "Installed\",\"unitPath\":");
    put_string(out, target);
    put(out, ",\"startCommand\":\"systemctl --user start %s.service\",\"adoptCommand\":\"rainbow-virtd integrated-adopt %s COMPARTMENT_ID\"}",
        s->name, s->name);
    length = out->used;
done:
    if (s != NULL) {
        json_object_put(s->root);
    }
    free(text);
    free(s);
    free(f);
    free(problems);
    free(unit.text);
    return length;
}

static int integrated_adopt(const arguments *a, output *out)
{
    if (a->argc != 3) {
        return failed(out, "Usage: rainbow-virtd integrated-adopt NAME COMPARTMENT_ID");
    }
    const char *refusal = editing_user();
    if (refusal != NULL) {
        return failed(out, "%s", refusal);
    }
    const char *name = a->argv[1];
    if (!valid_box_name(name)) {
        return failed(out, "Use a container name of letters, digits, dots, dashes or underscores");
    }
    char *argv[] = {"/usr/bin/podman", "--remote=false", "container", "inspect", "--format",
                    "{{.ID}} {{index .Config.Labels \"io.mytop.kind\"}}", "--", (char *)name, NULL};
    char text[4097];
    size_t used = 0;
    int code = -1;
    int run = rvd_run(argv, 20000, text, 4096, &used, &code);
    if (run != RVD_RUN_OK) {
        return create_failed(out, run_failure(run, "/usr/bin/podman"));
    }
    char message[1400];
    if (code != 0) {
        snprintf(message, sizeof message, "No container named %s. Start its unit first.", name);
        return create_failed(out, message);
    }
    text[used] = '\0';
    char *line = text;
    while (*line == ' ' || *line == '\n' || *line == '\t' || *line == '\r') {
        line++;
    }
    line[strcspn(line, "\n")] = '\0';
    char *space = strchr(line, ' ');
    const char *label = "";
    if (space != NULL) {
        *space = '\0';
        label = space + 1;
    }
    char trimmed[200];
    snprintf(trimmed, sizeof trimmed, "%s", label);
    size_t n = strlen(trimmed);
    while (n > 0 && (trimmed[n - 1] == ' ' || trimmed[n - 1] == '\r' || trimmed[n - 1] == '\t')) {
        trimmed[--n] = '\0';
    }
    if (!valid_hex(line, 64)) {
        return create_failed(out, "Podman returned an unexpected reply");
    }
    if (strcmp(trimmed, "integrated") != 0) {
        snprintf(message, sizeof message, "%s is not an integrated container made by Mytop; it was not enrolled", name);
        return put_reasons(out, CREATE_REPLY "Refused", message);
    }
    if (!rvd_inventory_valid_id(a->argv[2])) {
        return put_reasons(out, CREATE_REPLY "Refused", "Use a lowercase compartment ID of up to 64 characters");
    }
    char why[1200];
    if (enroll_container(a->argv[2], name, RVD_KIND_INTEGRATED_CONTAINER, line, "Could not verify the container.", why,
                         sizeof why) != NULL) {
        return create_failed(out, why);
    }
    put(out, "{\"type\":\"" CREATE_REPLY "Created\",\"compartmentId\":\"%s\",\"containerId\":\"%s\",\"shares\":[],\"notes\":["
             "\"Adopted a container started by systemd. Read its isolation details for what it shares; none is claimed.\"]}",
        a->argv[2], line);
    return out->used;
}

/* ----- distrobox-create (Kotlin DistroboxProvisioner) ----- */

static void remove_box(const char *tool, const char *name)
{
    char *argv[] = {(char *)tool, "rm", "--force", "--yes", (char *)name, NULL};
    int code;
    rvd_run_quietly(argv, 120000, &code);
}

/* The full ID Podman gives for a container name, or "" (the last line of `inspect --format {{.Id}}`). */
static int podman_id_of(const char *name, char *id, size_t size, int *ran)
{
    char *argv[] = {"/usr/bin/podman", "--remote=false", "container", "inspect", "--format", "{{.Id}}", "--", (char *)name, NULL};
    char text[4097];
    size_t used = 0;
    int code = -1;
    int run = rvd_run(argv, 30000, text, 4096, &used, &code);
    *ran = run;
    id[0] = '\0';
    if (run != RVD_RUN_OK) {
        return -1;
    }
    if (code != 0) {
        return 1;
    }
    text[used] = '\0';
    last_line(text, id, size);
    return 0;
}

static int distrobox_create(const arguments *a, output *out)
{
    if (a->argc != 3) {
        return failed(out, "Usage: rainbow-virtd distrobox-create SPEC.json COMPARTMENT_ID");
    }
    const char *refusal = editing_user();
    if (refusal != NULL) {
        return failed(out, "%s", refusal);
    }
    char reason[1400];
    char *text = read_spec(a->argv[1], reason, sizeof reason);
    if (text == NULL) {
        return failed(out, "%s", reason);
    }
    int length;
    json_object *root = json_tokener_parse(text);
    free(text);
    json_object *name_v = NULL, *image_v = NULL, *home_v = NULL, *accept_v = NULL;
    if (root == NULL || !json_object_is_type(root, json_type_object)) {
        json_object_put(root);
        return failed(out, "The spec is not a JSON object");
    }
    json_object_object_foreach(root, key, value)
    {
        if (strcmp(key, "name") != 0 && strcmp(key, "image") != 0 && strcmp(key, "home") != 0 &&
            strcmp(key, "acceptUnverifiedImage") != 0) {
            length = failed(out, "The spec has an unknown field: %.200s", key);
            json_object_put(root);
            return length;
        }
        (void)value;
    }
    if (!json_object_object_get_ex(root, "name", &name_v) || !json_object_is_type(name_v, json_type_string) ||
        !json_object_object_get_ex(root, "image", &image_v) || !json_object_is_type(image_v, json_type_string) ||
        (json_object_object_get_ex(root, "home", &home_v) && !json_object_is_type(home_v, json_type_null) &&
         !json_object_is_type(home_v, json_type_string)) ||
        (json_object_object_get_ex(root, "acceptUnverifiedImage", &accept_v) && !json_object_is_type(accept_v, json_type_boolean))) {
        json_object_put(root);
        return failed(out, "The spec needs a box name and an image");
    }
    char name[65], image[256], home[4097] = "";
    const char *name_text = json_object_get_string(name_v), *image_text_v = json_object_get_string(image_v);
    const char *home_text = home_v && json_object_is_type(home_v, json_type_string) ? json_object_get_string(home_v) : NULL;
    int accept = accept_v != NULL && json_object_get_boolean(accept_v);
    if (!valid_box_name(name_text)) {
        json_object_put(root);
        return failed(out, "Use a box name of 1 to 64 letters, digits, dots, dashes or underscores, starting with a letter or digit");
    }
    if (!image_text(image_text_v)) {
        json_object_put(root);
        return failed(out, "Use a plain image reference");
    }
    if (home_text != NULL) {
        size_t n = strlen(home_text);
        char joined[4200];
        snprintf(joined, sizeof joined, "%.4096s/", home_text);
        if (home_text[0] != '/' || n > 4096 || !control_free(home_text) || strstr(joined, "/../") != NULL ||
            (n >= 3 && strcmp(home_text + n - 3, "/..") == 0)) {
            json_object_put(root);
            return failed(out, "A separate home folder must be an absolute path without control characters or .. segments");
        }
        snprintf(home, sizeof home, "%s", home_text);
    }
    snprintf(name, sizeof name, "%s", name_text);
    snprintf(image, sizeof image, "%s", image_text_v);
    json_object_put(root);

    char tool[4200];
    int have_tool = rvd_find_distrobox(tool, sizeof tool) != NULL;
    rvd_distrobox_engine engine;
    rvd_find_distrobox_engine(&engine);
    char problems[4096] = "";
    size_t used = 0;
    if (!have_tool) {
        used += (size_t)snprintf(problems, sizeof problems, "Distrobox is not installed.");
    } else if (strcmp(engine.manager, "podman") != 0 || !engine.rootless) {
        used += (size_t)snprintf(problems, sizeof problems,
                                 "Distrobox uses %.200s here (%.600s). This service manages rootless Podman only.",
                                 engine.manager[0] ? engine.manager : "no container engine", engine.source);
    }
    char *policy = read_policy();
    image_trust t;
    evaluate_trust(image, policy, &t);
    free(policy);
    if (!may_fetch(&t, accept) && used < sizeof problems) {
        snprintf(problems + used, sizeof problems - used,
                 "%sImage %s: %.900s. Set acceptUnverifiedImage to fetch it anyway, or pull a signed image first.",
                 used ? "\n" : "", image, t.detail);
    }
    if (problems[0] != '\0') {
        return put_reasons(out, CREATE_REPLY "Refused", problems);
    }
    char id[200], message[1400];
    int ran;
    int existing = podman_id_of(name, id, sizeof id, &ran);
    if (existing < 0) {
        return create_failed(out, run_failure(ran, "/usr/bin/podman"));
    }
    if (existing == 0) {
        snprintf(message, sizeof message, "A container named %s already exists. Choose another name.", name);
        return put_reasons(out, CREATE_REPLY "Refused", message);
    }
    char *create[12] = {tool, "create", "--yes", "--no-entry", "--name", name, "--image", image};
    int argc = 8;
    if (home[0] != '\0') {
        create[argc++] = "--home";
        create[argc++] = home;
    }
    create[argc] = NULL;
    int code = -1;
    int run = rvd_run_quietly(create, 15 * 60 * 1000, &code);
    if (run != RVD_RUN_OK) {
        remove_box(tool, name);
        if (run == RVD_RUN_TIMED_OUT) {
            snprintf(message, sizeof message, "%.1000s did not finish in time. Anything it had made was removed.", tool);
        } else {
            snprintf(message, sizeof message, "Could not launch %.1000s. Anything it had made was removed.", tool);
        }
        return create_failed(out, message);
    }
    if (code != 0) {
        snprintf(message, sizeof message, "Distrobox could not create %s. Check the image name and your network, then try again.", name);
        return create_failed(out, message);
    }
    rvd_box_facts box;
    if (podman_id_of(name, id, sizeof id, &ran) != 0 || !valid_hex(id, 64) || rvd_inspect_box(id, &box) != 0 || !box.distrobox) {
        remove_box(tool, name);
        return create_failed(out, "Distrobox reported success but the box could not be found in Podman. It was removed.");
    }
    if (!rvd_inventory_valid_id(a->argv[2])) {
        remove_box(tool, name);
        return put_reasons(out, CREATE_REPLY "Refused", "Use a lowercase compartment ID of up to 64 characters");
    }
    edit_request r;
    memset(&r, 0, sizeof r);
    snprintf(r.compartment.id, sizeof r.compartment.id, "%s", a->argv[2]);
    snprintf(r.compartment.name, sizeof r.compartment.name, "%s", name);
    r.compartment.kind = RVD_KIND_INTEGRATED_CONTAINER;
    snprintf(r.compartment.instance, sizeof r.compartment.instance, "%s", id);
    char why[1200];
    if (rvd_inventory_update(getuid(), 1, enroll_edit, &r, why, sizeof why) != 0) {
        remove_box(tool, name);
        snprintf(message, sizeof message, "%s The new box was removed.", why);
        return create_failed(out, message);
    }
    put(out, "{\"type\":\"" CREATE_REPLY "Created\",\"compartmentId\":\"%s\",\"containerId\":\"%s\",\"shares\":[", a->argv[2], id);
    put(out, "\"SHARED_HOST_KERNEL\",%s\"HOST_FILESYSTEM_PASSTHROUGH\",\"SHARED_USER_RUNTIME_DIR\",\"SHARED_DISPLAY_SOCKET\","
             "\"SHARED_AUDIO_SOCKET\",\"HOST_DEVICE_NODES\",\"HOST_NAMESPACES\",\"RELAXED_CONFINEMENT\"],\"notes\":[",
        home[0] ? "" : "\"SHARED_HOME_DIRECTORY\",");
    if (home[0]) {
        char note[4300];
        snprintf(note, sizeof note, "It has its own home folder at %s; the rest of the host is still shared.", home);
        put_string(out, note);
    } else {
        put(out, "\"It shares your home folder, so programs in it can read and change your files.\"");
    }
    put(out, ",\"Distrobox shares the host's network, processes, devices and root folder (at /run/host). It is not a "
             "boundary like a virtual machine.\"]}");
    return out->used;
}

/* ----- Compose projects (Kotlin parseComposeProjects, composeEnrollmentPlan) ----- */

#define MAX_COMPOSE 256

typedef struct {
    char id[65];
    char project[65];
    char service[65];
    char deps[16][65];
    size_t dep_count;
} compose_container;

typedef struct {
    char name[65];
    char ids[32][65];
    size_t id_count;
    char deps[32][65];
    size_t dep_count;
} compose_service;

typedef struct {
    char name[65];
    compose_service services[32];
    size_t service_count;
    char order[32][65];
    size_t order_count;
    int looped;
    char problems[8][200];
    size_t problem_count;
} compose_project;

static int compose_name(const char *text)
{
    return valid_box_name(text);
}

static int compare_text(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

static void add_unique(char list[][65], size_t *count, size_t max, const char *text)
{
    for (size_t i = 0; i < *count; i++) {
        if (strcmp(list[i], text) == 0) {
            return;
        }
    }
    if (*count < max) {
        snprintf(list[(*count)++], 65, "%s", text);
    }
}

static const char *label_of(json_object *labels, const char *key)
{
    json_object *v;
    return json_object_object_get_ex(labels, key, &v) && json_object_is_type(v, json_type_string) ? json_object_get_string(v) : NULL;
}

/* Lists the Compose projects through the user's Podman. Returns the count, or -1 with the Unavailable reason. */
static int compose_projects_list(compose_project *projects, size_t max, char *reason, size_t size)
{
    char *argv[] = {"/usr/bin/podman", "--remote=false", "container", "ps", "--all", "--no-trunc", "--format", "json", NULL};
    size_t capacity = 2 * 1024 * 1024;
    char *text = malloc(capacity + 1);
    if (text == NULL) {
        snprintf(reason, size, "Could not run Podman");
        return -1;
    }
    size_t used = 0;
    int code = -1;
    int run = rvd_run(argv, 15000, text, capacity, &used, &code);
    if (run != RVD_RUN_OK) {
        free(text);
        snprintf(reason, size, "%s", run_failure(run, "/usr/bin/podman"));
        return -1;
    }
    if (code != 0) {
        free(text);
        snprintf(reason, size, "Podman could not list containers. Check that it is installed and the user session works.");
        return -1;
    }
    text[used] = '\0';
    json_object *root = json_tokener_parse(text);
    free(text);
    if (root == NULL || !json_object_is_type(root, json_type_array)) {
        json_object_put(root);
        snprintf(reason, size, "Podman returned a container list that could not be read");
        return -1;
    }
    compose_container *seen = calloc(MAX_COMPOSE, sizeof *seen);
    size_t seen_count = 0;
    for (size_t i = 0; seen != NULL && i < json_object_array_length(root) && seen_count < MAX_COMPOSE; i++) {
        json_object *c = json_object_array_get_idx(root, i), *id = NULL, *labels = NULL;
        if (!json_object_is_type(c, json_type_object) || !json_object_object_get_ex(c, "Id", &id) ||
            !json_object_object_get_ex(c, "Labels", &labels) || !json_object_is_type(labels, json_type_object) ||
            json_object_is_type(id, json_type_object) || json_object_is_type(id, json_type_array) ||
            json_object_is_type(id, json_type_null)) {
            continue;
        }
        const char *project = label_of(labels, "com.docker.compose.project");
        if (project == NULL) {
            project = label_of(labels, "io.podman.compose.project");
        }
        const char *service = label_of(labels, "com.docker.compose.service");
        const char *container = json_object_get_string(id);
        if (project == NULL || service == NULL || !valid_hex(container, 64) || !compose_name(project) || !compose_name(service)) {
            continue;
        }
        compose_container *s = &seen[seen_count++];
        snprintf(s->id, sizeof s->id, "%s", container);
        snprintf(s->project, sizeof s->project, "%s", project);
        snprintf(s->service, sizeof s->service, "%s", service);
        /* "db:service_started:true,cache:service_healthy:false" lists what this one waits for */
        const char *deps = label_of(labels, "com.docker.compose.depends_on");
        for (const char *d = deps; d != NULL && *d;) {
            size_t n = strcspn(d, ",");
            char item[300];
            snprintf(item, sizeof item, "%.*s", (int)(n < 299 ? n : 299), d);
            item[strcspn(item, ":")] = '\0';
            char *start = item;
            while (*start == ' ' || *start == '\t') {
                start++;
            }
            size_t len = strlen(start);
            while (len > 0 && (start[len - 1] == ' ' || start[len - 1] == '\t')) {
                start[--len] = '\0';
            }
            if (len > 0 && len < 65 && s->dep_count < 16) {
                snprintf(s->deps[s->dep_count++], 65, "%s", start);
            }
            d += n + (d[n] == ',');
        }
    }
    json_object_put(root);
    size_t count = 0;
    for (size_t i = 0; seen != NULL && i < seen_count; i++) {
        compose_project *p = NULL;
        for (size_t k = 0; k < count; k++) {
            if (strcmp(projects[k].name, seen[i].project) == 0) {
                p = &projects[k];
            }
        }
        if (p == NULL) {
            if (count >= max) {
                continue;
            }
            p = &projects[count++];
            memset(p, 0, sizeof *p);
            snprintf(p->name, sizeof p->name, "%s", seen[i].project);
        }
        compose_service *svc = NULL;
        for (size_t k = 0; k < p->service_count; k++) {
            if (strcmp(p->services[k].name, seen[i].service) == 0) {
                svc = &p->services[k];
            }
        }
        if (svc == NULL) {
            if (p->service_count >= 32) {
                continue;
            }
            svc = &p->services[p->service_count++];
            snprintf(svc->name, sizeof svc->name, "%s", seen[i].service);
        }
        if (svc->id_count < 32) {
            snprintf(svc->ids[svc->id_count++], 65, "%s", seen[i].id);
        }
        for (size_t d = 0; d < seen[i].dep_count; d++) {
            add_unique(svc->deps, &svc->dep_count, 32, seen[i].deps[d]);
        }
    }
    free(seen);
    qsort(projects, count, sizeof *projects, compare_text);
    for (size_t i = 0; i < count; i++) {
        compose_project *p = &projects[i];
        qsort(p->services, p->service_count, sizeof p->services[0], compare_text);
        for (size_t k = 0; k < p->service_count; k++) {
            qsort(p->services[k].ids, p->services[k].id_count, 65, compare_text);
            qsort(p->services[k].deps, p->services[k].dep_count, 65, compare_text);
        }
        /* problems: dependencies with no container */
        for (size_t k = 0; k < p->service_count; k++) {
            for (size_t d = 0; d < p->services[k].dep_count; d++) {
                int known = 0;
                for (size_t m = 0; m < p->service_count; m++) {
                    known |= strcmp(p->services[m].name, p->services[k].deps[d]) == 0;
                }
                if (!known && p->problem_count < 8) {
                    snprintf(p->problems[p->problem_count++], 200, "%s depends on %s, which has no container in this project",
                             p->services[k].name, p->services[k].deps[d]);
                }
            }
        }
        /* start order: dependencies first, ties by name (Kotlin startOrder) */
        int placed[32] = {0};
        for (size_t step = 0; step < p->service_count; step++) {
            int chosen = -1;
            for (size_t k = 0; k < p->service_count && chosen < 0; k++) {
                if (placed[k]) {
                    continue;
                }
                int ready = 1;
                for (size_t d = 0; d < p->services[k].dep_count && ready; d++) {
                    for (size_t m = 0; m < p->service_count; m++) {
                        if (!placed[m] && strcmp(p->services[m].name, p->services[k].deps[d]) == 0) {
                            ready = 0;
                        }
                    }
                }
                if (ready) {
                    chosen = (int)k;
                }
            }
            if (chosen < 0) {
                p->looped = 1;
                p->order_count = 0;
                break;
            }
            placed[chosen] = 1;
            memcpy(p->order[p->order_count++], p->services[chosen].name, 65);
        }
        if (p->looped && p->problem_count < 8) {
            snprintf(p->problems[p->problem_count++], 200, "The service dependencies form a loop, so no start order exists");
        }
    }
    return (int)count;
}

static void put_names(output *out, char list[][65], size_t count)
{
    put(out, "[");
    for (size_t i = 0; i < count; i++) {
        put(out, "%s\"%s\"", i ? "," : "", list[i]);
    }
    put(out, "]");
}

static void put_problems(output *out, char list[][200], size_t count)
{
    put(out, "[");
    for (size_t i = 0; i < count; i++) {
        put(out, "%s", i ? "," : "");
        put_string(out, list[i]);
    }
    put(out, "]");
}

static int compose_projects(const arguments *a, output *out)
{
    if (a->argc != 1) {
        return failed(out, "Usage: rainbow-virtd compose-projects");
    }
    compose_project *projects = calloc(64, sizeof *projects);
    char reason[400];
    int count = projects ? compose_projects_list(projects, 64, reason, sizeof reason) : -1;
    if (count < 0) {
        free(projects);
        put(out, "{\"type\":\"unavailable\",\"reason\":");
        put_string(out, projects ? reason : "Could not run Podman");
        put(out, "}");
        return out->used;
    }
    put(out, "{\"type\":\"projects\",\"projects\":[");
    for (int i = 0; i < count; i++) {
        compose_project *p = &projects[i];
        put(out, "%s{\"name\":\"%s\",\"services\":[", i ? "," : "", p->name);
        for (size_t k = 0; k < p->service_count; k++) {
            put(out, "%s{\"service\":\"%s\",\"containerIds\":", k ? "," : "", p->services[k].name);
            put_names(out, p->services[k].ids, p->services[k].id_count);
            put(out, ",\"dependsOn\":");
            put_names(out, p->services[k].deps, p->services[k].dep_count);
            put(out, "}");
        }
        put(out, "],\"startOrder\":");
        put_names(out, p->order, p->order_count);
        put(out, ",\"problems\":");
        put_problems(out, p->problems, p->problem_count);
        put(out, "}");
    }
    put(out, "]}");
    free(projects);
    return out->used;
}

/* Kotlin slug: lowercase letters and digits, other runs as one dash, starting with a letter. */
static void slug(const char *text, char *out, size_t size)
{
    char cleaned[300];
    size_t used = 0;
    for (const char *c = text; *c && used + 1 < sizeof cleaned; c++) {
        char ch = (*c >= 'A' && *c <= 'Z') ? (char)(*c - 'A' + 'a') : *c;
        int keep = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9');
        if (!keep) {
            if (used > 0 && cleaned[used - 1] == '-') {
                continue;
            }
            ch = '-';
        }
        cleaned[used++] = ch;
    }
    cleaned[used] = '\0';
    char *start = cleaned;
    while (*start == '-') {
        start++;
    }
    size_t n = strlen(start);
    while (n > 0 && start[n - 1] == '-') {
        start[--n] = '\0';
    }
    if (n == 0) {
        snprintf(out, size, "x");
    } else if (start[0] >= 'a' && start[0] <= 'z') {
        snprintf(out, size, "%s", start);
    } else {
        snprintf(out, size, "c-%s", start);
    }
}

/* The first `limit` characters of `text` with trailing dashes removed. */
static void take_trim(const char *text, size_t limit, char *out, size_t size)
{
    size_t n = strlen(text);
    if (n > limit) {
        n = limit;
    }
    while (n > 0 && text[n - 1] == '-') {
        n--;
    }
    snprintf(out, size, "%.*s", (int)n, text);
}

static int compose_enroll(const arguments *a, output *out)
{
    if (!(a->argc == 2 || (a->argc == 3 && strcmp(a->argv[2], "--dry-run") == 0))) {
        return failed(out, "Usage: rainbow-virtd compose-enroll PROJECT [--dry-run]");
    }
    const char *refusal = editing_user();
    if (refusal != NULL) {
        return failed(out, "%s", refusal);
    }
    compose_project *projects = calloc(64, sizeof *projects);
    rvd_inventory *inventory = calloc(1, sizeof *inventory);
    rvd_compartment *plan = calloc(256, sizeof *plan);
    char reason[1400];
    int length;
    if (projects == NULL || inventory == NULL || plan == NULL) {
        length = failed(out, "Podman could not list the Compose containers");
        goto done;
    }
    int count = compose_projects_list(projects, 64, reason, sizeof reason);
    if (count < 0) {
        length = failed(out, "Podman could not list the Compose containers");
        goto done;
    }
    compose_project *project = NULL;
    for (int i = 0; i < count; i++) {
        if (strcmp(projects[i].name, a->argv[1]) == 0) {
            project = &projects[i];
        }
    }
    if (project == NULL) {
        length = failed(out, "No Compose project named %s has containers", a->argv[1]);
        goto done;
    }
    if (rvd_inventory_read_present(getuid(), inventory, reason, sizeof reason) != 0) {
        length = failed(out, "%s", reason);
        goto done;
    }
    char group_slug[300], group[65];
    slug(project->name, group_slug, sizeof group_slug);
    take_trim(group_slug, 64, group, sizeof group);
    char already[256][65];
    size_t already_count = 0, plan_count = 0;
    int nothing = project->order_count == 0 && project->service_count > 0;
    if (nothing && project->problem_count < 8) {
        snprintf(project->problems[project->problem_count++], 200, "Nothing was planned because no start order exists");
    }
    char taken[RVD_INVENTORY_MAX + 256][65];
    size_t taken_count = 0;
    for (size_t i = 0; i < inventory->count; i++) {
        snprintf(taken[taken_count++], 65, "%s", inventory->entries[i].id);
    }
    for (size_t o = 0; !nothing && o < project->order_count; o++) {
        compose_service *svc = NULL;
        for (size_t k = 0; k < project->service_count; k++) {
            if (strcmp(project->services[k].name, project->order[o]) == 0) {
                svc = &project->services[k];
            }
        }
        if (svc == NULL) {
            continue;
        }
        int many = svc->id_count > 1;
        for (size_t index = 0; index < svc->id_count; index++) {
            const rvd_compartment *enrolled = NULL;
            for (size_t i = 0; i < inventory->count; i++) {
                if (podman_family(inventory->entries[i].kind) && strcmp(inventory->entries[i].instance, svc->ids[index]) == 0) {
                    enrolled = &inventory->entries[i];
                }
            }
            if (enrolled != NULL) {
                if (already_count < 256) {
                    snprintf(already[already_count++], 65, "%s", enrolled->id);
                }
                continue;
            }
            char raw[300], base[300], id[100];
            if (many) {
                snprintf(raw, sizeof raw, "%s-%s-%zu", project->name, svc->name, index + 1);
            } else {
                snprintf(raw, sizeof raw, "%s-%s", project->name, svc->name);
            }
            slug(raw, base, sizeof base);
            take_trim(base, 64, id, sizeof id);
            for (int attempt = 2;; attempt++) {
                int used = 0;
                for (size_t t = 0; t < taken_count; t++) {
                    used |= strcmp(taken[t], id) == 0;
                }
                if (!used) {
                    break;
                }
                char suffix[16], head[65];
                snprintf(suffix, sizeof suffix, "-%d", attempt);
                take_trim(base, 64 - strlen(suffix), head, sizeof head);
                snprintf(id, sizeof id, "%s%s", head, suffix);
            }
            if (taken_count < sizeof taken / sizeof taken[0]) {
                snprintf(taken[taken_count++], 65, "%.64s", id);
            }
            if (plan_count < 256) {
                rvd_compartment *c = &plan[plan_count++];
                snprintf(c->id, sizeof c->id, "%.64s", id);
                snprintf(c->name, sizeof c->name, "%s/%s", project->name, svc->name);
                c->kind = RVD_KIND_ROOTLESS_PODMAN;
                snprintf(c->instance, sizeof c->instance, "%s", svc->ids[index]);
                snprintf(c->group, sizeof c->group, "%s", group);
            }
        }
    }
    if (a->argc == 2) {
        for (size_t i = 0; i < plan_count; i++) {
            char why[700];
            if (verify_workload(plan[i].kind, plan[i].instance, why, sizeof why) != NULL) {
                length = failed(out, "Could not verify %s; nothing further was enrolled", plan[i].id);
                goto done;
            }
            edit_request r;
            memset(&r, 0, sizeof r);
            r.compartment = plan[i];
            if (rvd_inventory_update(getuid(), 1, enroll_edit, &r, reason, sizeof reason) != 0) {
                length = failed(out, "%s", reason);
                goto done;
            }
        }
    }
    put(out, "{\"group\":\"%s\",\"enroll\":[", group);
    for (size_t i = 0; i < plan_count; i++) {
        put(out, "%s{\"id\":\"%s\",\"name\":", i ? "," : "", plan[i].id);
        put_string(out, plan[i].name);
        put(out, ",\"runtime\":{\"backend\":\"ROOTLESS_PODMAN\",\"instanceId\":\"%s\"},\"requiredGuarantees\":[],\"group\":\"%s\"}",
            plan[i].instance, group);
    }
    put(out, "],\"alreadyEnrolled\":");
    put_names(out, already, already_count);
    put(out, ",\"problems\":");
    put_problems(out, project->problems, project->problem_count);
    put(out, "}");
    length = out->used;
done:
    free(projects);
    free(inventory);
    free(plan);
    return length;
}

/* ----- Docker compatibility (Kotlin DockerCompat.kt, DockerSetup.kt) ----- */

static int docker_compat(const arguments *a, output *out)
{
    if (a->argc != 1) {
        return failed(out, "Usage: rainbow-virtd docker-compat");
    }
    const char *env = getenv("XDG_RUNTIME_DIR");
    char runtime[4097] = "";
    if (env != NULL && env[0] == '/') {
        snprintf(runtime, sizeof runtime, "%s", env);
        size_t n = strlen(runtime);
        while (n > 0 && runtime[n - 1] == '/') {
            runtime[--n] = '\0';
        }
    }
    struct {
        char path[4200];
        const char *provider;
        int root_equivalent;
        const char *what;
    } candidates[4];
    size_t count = 0;
    if (env != NULL && env[0] == '/') {
        snprintf(candidates[count].path, sizeof candidates[0].path, "%s/podman/podman.sock", runtime);
        candidates[count].provider = "ROOTLESS_PODMAN";
        candidates[count].root_equivalent = 0;
        candidates[count++].what = "the user's rootless Podman API service";
        snprintf(candidates[count].path, sizeof candidates[0].path, "%s/docker.sock", runtime);
        candidates[count].provider = "ROOTLESS_DOCKER";
        candidates[count].root_equivalent = 0;
        candidates[count++].what = "a rootless Docker daemon, a separate engine from Podman";
    }
    snprintf(candidates[count].path, sizeof candidates[0].path, "/run/podman/podman.sock");
    candidates[count].provider = "ROOTFUL_PODMAN";
    candidates[count].root_equivalent = 1;
    candidates[count++].what = "root's Podman API; the socket is root-equivalent";
    snprintf(candidates[count].path, sizeof candidates[0].path, "/var/run/docker.sock");
    candidates[count].provider = "ROOTFUL_DOCKER";
    candidates[count].root_equivalent = 1;
    candidates[count++].what = "a root Docker daemon; the socket is root-equivalent";
    const char *preferred = NULL;
    int root_present = 0;
    put(out, "{\"sockets\":[");
    for (size_t i = 0; i < count; i++) {
        int present = access(candidates[i].path, F_OK) == 0;
        put(out, "%s{\"path\":", i ? "," : "");
        put_string(out, candidates[i].path);
        put(out, ",\"provider\":\"%s\",\"present\":%s,\"detail\":\"%s %s\"}", candidates[i].provider, present ? "true" : "false",
            present ? "Found" : "No socket; would be", candidates[i].what);
        if (present && preferred == NULL && strcmp(candidates[i].provider, "ROOTLESS_PODMAN") == 0) {
            preferred = candidates[i].path;
        }
        root_present |= present && candidates[i].root_equivalent;
    }
    int cli = access("/usr/bin/docker", F_OK) == 0 || access("/usr/local/bin/docker", F_OK) == 0;
    int compose = access("/usr/bin/docker-compose", F_OK) == 0 ||
                  access("/usr/libexec/docker/cli-plugins/docker-compose", F_OK) == 0 ||
                  access("/usr/bin/podman-compose", F_OK) == 0;
    put(out, "],\"dockerCliPresent\":%s,\"composePresent\":%s,\"preferredSocket\":", cli ? "true" : "false",
        compose ? "true" : "false");
    put_nullable(out, preferred);
    put(out, ",\"steps\":[");
    int first = 1;
    if (preferred == NULL) {
        put_list_item(out, &first, "Enable the user's Podman API socket: systemctl --user enable --now podman.socket");
    }
    if (!cli) {
        put_list_item(out, &first, "Install a Docker CLI or compose client; none was found");
    }
    put_list_item(out, &first, "Create a Docker context pointing at the rootless Podman socket; never point one at a root-equivalent socket");
    if (root_present) {
        put_list_item(out, &first,
                      "A root-equivalent socket exists on this host; the daemon does not use it and reports it as a different trust level");
    }
    put(out, "]}");
    return out->used;
}

#define CONTEXT_REPLY "dev.droidtop.shared.containers.agent.ContextInstallReply."

static int context_refused(output *out, const char *reason)
{
    out->used = 0;
    put(out, "{\"type\":\"" CONTEXT_REPLY "Refused\",\"reason\":");
    put_string(out, reason);
    put(out, "}");
    return out->used;
}

static int docker_context(const arguments *a, output *out)
{
    if (!((a->argc == 2 || a->argc == 3) && strcmp(a->argv[1], "install") == 0)) {
        return failed(out, "Usage: rainbow-virtd docker-context install [NAME]");
    }
    const char *refusal = editing_user();
    if (refusal != NULL) {
        return failed(out, "%s", refusal);
    }
    const char *name = a->argc == 3 ? a->argv[2] : "mytop-podman";
    session_facts f;
    session(&f);
    char socket_path[4200];
    size_t n = strlen(f.runtime);
    while (n > 0 && f.runtime[n - 1] == '/') {
        n--;
    }
    snprintf(socket_path, sizeof socket_path, "%.*s/podman/podman.sock", (int)n, f.runtime);
    size_t name_length = strlen(name);
    if (name_length < 1 || name_length > 64 || name[0] < 'a' || name[0] > 'z' ||
        strspn(name, "abcdefghijklmnopqrstuvwxyz0123456789_-") != name_length) {
        return context_refused(out, "Use a lowercase context name");
    }
    if (socket_path[0] != '/' || !control_free(socket_path)) {
        return context_refused(out, "Use an absolute socket path");
    }
    unsigned char digest[32];
    unsigned int digest_length = 0;
    char hex[65];
    EVP_Digest(name, name_length, digest, &digest_length, EVP_sha256(), NULL);
    for (int i = 0; i < 32; i++) {
        snprintf(hex + i * 2, 3, "%02x", digest[i]);
    }
    char content_buf[9000];
    output content = {content_buf, sizeof content_buf, 0};
    put(&content, "{\"Name\":\"%s\",\"Metadata\":{\"Description\":\"Mytop: rootless Podman (not a Docker daemon)\"},"
                  "\"Endpoints\":{\"docker\":{\"Host\":",
        name);
    char host[4300];
    snprintf(host, sizeof host, "unix://%s", socket_path);
    put_string(&content, host);
    put(&content, ",\"SkipTLSVerify\":false}}}");
    char target[4400];
    snprintf(target, sizeof target, "%.4000s/.docker/contexts/meta/%s/meta.json", f.home, hex);
    char message[4600];
    FILE *existing = fopen(target, "re");
    if (existing != NULL) {
        char old[9001];
        size_t got = fread(old, 1, sizeof old - 1, existing);
        fclose(existing);
        old[got] = '\0';
        if (content.used >= 0 && got == (size_t)content.used && memcmp(old, content_buf, got) == 0) {
            put(out, "{\"type\":\"" CONTEXT_REPLY "AlreadyInstalled\",\"path\":");
            put_string(out, target);
            put(out, ",\"name\":\"%s\",\"useCommand\":\"docker context use %s\"}", name, name);
            return out->used;
        }
        snprintf(message, sizeof message, "%s already exists with different content; it was not changed", target);
        return context_refused(out, message);
    }
    if (content.used < 0 || create_new_file(target, content_buf) != 0) {
        if (errno == EEXIST) {
            snprintf(message, sizeof message, "%s appeared while writing; it was not changed", target);
        } else {
            snprintf(message, sizeof message, "Could not write %s: %s", target, strerror(errno));
        }
        return context_refused(out, message);
    }
    put(out, "{\"type\":\"" CONTEXT_REPLY "Installed\",\"path\":");
    put_string(out, target);
    put(out, ",\"name\":\"%s\",\"useCommand\":\"docker context use %s\"}", name, name);
    return out->used;
}

/* systemctl --user VERB podman.socket, read as Kotlin PodmanSocketSupervisor.query did: true, false or null. */
static const char *socket_query(const char *verb)
{
    char *argv[] = {"/usr/bin/systemctl", "--user", (char *)verb, "podman.socket", NULL};
    char text[4097];
    size_t used = 0;
    int code = -1;
    if (rvd_run(argv, 20000, text, 4096, &used, &code) != RVD_RUN_OK) {
        return "null";
    }
    text[used] = '\0';
    char word[64];
    last_line(text, word, sizeof word);
    if (strcmp(word, "enabled") == 0 || strcmp(word, "active") == 0 || strcmp(word, "static") == 0 || strcmp(word, "alias") == 0) {
        return "true";
    }
    if (strcmp(word, "disabled") == 0 || strcmp(word, "inactive") == 0 || strcmp(word, "failed") == 0 || strcmp(word, "masked") == 0) {
        return "false";
    }
    return "null";
}

static int podman_socket(const arguments *a, output *out)
{
    if (!(a->argc == 2 && (strcmp(a->argv[1], "status") == 0 || strcmp(a->argv[1], "enable") == 0))) {
        return failed(out, "Usage: rainbow-virtd podman-socket status|enable");
    }
    if (strcmp(a->argv[1], "enable") == 0) {
        if (getuid() == 0) {
            return failed(out, "Enable the Podman socket as the non-root session user");
        }
        char *argv[] = {"/usr/bin/systemctl", "--user", "enable", "--now", "podman.socket", NULL};
        char text[4097];
        size_t used = 0;
        int code = -1;
        int run = rvd_run(argv, 20000, text, 4096, &used, &code);
        if (run != RVD_RUN_OK) {
            return failed(out, "%s", run_failure(run, "/usr/bin/systemctl"));
        }
        if (code != 0) {
            return failed(out, "systemctl could not enable podman.socket. Check that the user session manager is running.");
        }
        if (strcmp(socket_query("is-active"), "true") != 0) {
            return failed(out, "podman.socket was enabled but is not active");
        }
    }
    put(out, "{\"enabled\":%s,\"active\":%s}", socket_query("is-enabled"), socket_query("is-active"));
    return out->used;
}

/* ----- container snapshots (Kotlin PodmanSnapshots) ----- */

#define SNAPSHOT_REPLY "dev.droidtop.shared.containers.agent.SnapshotReply."
#define SNAPSHOT_REPOSITORY "localhost/mytop-snapshots"

static int snapshot_label(const char *label)
{
    size_t n = strlen(label);
    return n >= 1 && n <= 63 && ((label[0] >= 'a' && label[0] <= 'z') || (label[0] >= '0' && label[0] <= '9')) &&
           strspn(label, "abcdefghijklmnopqrstuvwxyz0123456789._-") == n;
}

static int snapshot_simple(output *out, const char *type, const char *key, const char *text)
{
    out->used = 0;
    put(out, "{\"type\":\"" SNAPSHOT_REPLY "%s\",\"%s\":", type, key);
    put_string(out, text);
    put(out, "}");
    return out->used;
}

/* Libvirt internal snapshots of an enrolled VM (LibvirtSnapshots). */
static virDomainPtr snapshot_domain(virConnectPtr conn, const char *uri, const char *uuid)
{
    const char *type = conn ? virConnectGetType(conn) : NULL;
    char *actual = conn ? virConnectGetURI(conn) : NULL;
    int ok = type != NULL && strcmp(type, "QEMU") == 0 && actual != NULL && strcmp(actual, uri) == 0;
    free(actual);
    virDomainPtr dom = ok ? virDomainLookupByUUIDString(conn, uuid) : NULL;
    char found[VIR_UUID_STRING_BUFLEN];
    if (dom != NULL && (virDomainGetUUIDString(dom, found) != 0 || strcmp(found, uuid) != 0)) {
        virDomainFree(dom);
        dom = NULL;
    }
    return dom;
}

typedef struct {
    char name[64];
    long long created;
    int has_created;
} vm_snapshot_entry;

static int by_snapshot_name(const void *a, const void *b)
{
    return strcmp(((const vm_snapshot_entry *)a)->name, ((const vm_snapshot_entry *)b)->name);
}

static int vm_snapshot(output *out, const char *verb, const rvd_compartment *c, const char *label, int confirmed)
{
    int create = strcmp(verb, "create") == 0, list = strcmp(verb, "list") == 0, remove = strcmp(verb, "delete") == 0;
    if (!create && !list && !remove && !confirmed) {
        return snapshot_simple(out, "Refused", "reason", "Reverting discards the guest's present state. Repeat with --confirm.");
    }
    if (!list && !snapshot_label(label)) {
        return snapshot_simple(out, "Refused", "reason", "Use a snapshot name of lowercase letters, digits, dots, dashes or underscores");
    }
    const char *uri = c->kind == RVD_KIND_LIBVIRT_QEMU_SYSTEM ? "qemu:///system" : "qemu:///session";
    virSetErrorFunc(NULL, quiet);
    virConnectPtr conn = virConnectOpen(uri);
    virDomainPtr dom = snapshot_domain(conn, uri, c->instance);
    int length;
    if (create) {
        char description[1400] = "", xml[2000];
        char text[300];
        snprintf(text, sizeof text, "Mytop snapshot of %s", c->id);
        size_t n = 0;
        for (const char *p = text; *p && n < 200; p++, n++) {
            const char *escaped = *p == '&' ? "&amp;" : *p == '<' ? "&lt;" : *p == '>' ? "&gt;" : NULL;
            size_t used = strlen(description);
            if (escaped) {
                snprintf(description + used, sizeof description - used, "%s", escaped);
            } else {
                snprintf(description + used, sizeof description - used, "%c", *p);
            }
        }
        snprintf(xml, sizeof xml, "<domainsnapshot><name>%s</name><description>%s</description></domainsnapshot>", label, description);
        virDomainSnapshotPtr snapshot = dom ? virDomainSnapshotCreateXML(dom, xml, 0) : NULL;
        const char *name = snapshot ? virDomainSnapshotGetName(snapshot) : NULL;
        if (name != NULL && strcmp(name, label) == 0) {
            out->used = 0;
            put(out, "{\"type\":\"" SNAPSHOT_REPLY "Created\",\"snapshot\":{\"name\":");
            put_string(out, label);
            put(out, ",\"createdEpochSeconds\":null,\"detail\":\"libvirt snapshot of %s\"},\"notes\":[\"Internal snapshot: it "
                     "needs qcow2 disks, and a running guest's memory is included. Reverting discards the guest's present "
                     "state.\"]}",
                c->instance);
            length = out->used;
        } else {
            length = snapshot_simple(out, "Failed", "reason",
                                     "libvirt could not create the snapshot. Its disks must be qcow2 and the name unused.");
        }
        if (snapshot != NULL) {
            virDomainSnapshotFree(snapshot);
        }
    } else if (list) {
        virDomainSnapshotPtr *snapshots = NULL;
        int count = dom ? virDomainListAllSnapshots(dom, &snapshots, 0) : -1;
        if (count < 0) {
            length = snapshot_simple(out, "Failed", "reason", "libvirt could not list snapshots");
        } else {
            vm_snapshot_entry *entries = calloc((size_t)count + 1, sizeof *entries);
            size_t kept = 0;
            for (int i = 0; i < count; i++) {
                const char *name = virDomainSnapshotGetName(snapshots[i]);
                char *desc = virDomainSnapshotGetXMLDesc(snapshots[i], 0);
                const char *at = desc ? strstr(desc, "<creationTime>") : NULL;
                if (entries != NULL && name != NULL && snapshot_label(name)) {
                    vm_snapshot_entry *e = &entries[kept++];
                    snprintf(e->name, sizeof e->name, "%s", name);
                    if (at != NULL) {
                        char *end = NULL;
                        errno = 0;
                        e->created = strtoll(at + 14, &end, 10);
                        e->has_created = errno == 0 && end != at + 14 && strncmp(end, "</creationTime>", 15) == 0;
                    }
                }
                free(desc);
                virDomainSnapshotFree(snapshots[i]);
            }
            free(snapshots);
            if (entries != NULL) {
                qsort(entries, kept, sizeof *entries, by_snapshot_name);
            }
            out->used = 0;
            put(out, "{\"type\":\"" SNAPSHOT_REPLY "Listed\",\"snapshots\":[");
            for (size_t i = 0; i < kept; i++) {
                put(out, "%s{\"name\":\"%s\",\"createdEpochSeconds\":", i ? "," : "", entries[i].name);
                if (entries[i].has_created) {
                    put(out, "%lld", entries[i].created);
                } else {
                    put(out, "null");
                }
                put(out, ",\"detail\":\"libvirt snapshot of %s\"}", c->instance);
            }
            put(out, "]}");
            length = out->used;
            free(entries);
        }
    } else {
        virDomainSnapshotPtr snapshot = dom ? virDomainSnapshotLookupByName(dom, label, 0) : NULL;
        int ok = snapshot != NULL && (remove ? virDomainSnapshotDelete(snapshot, 0) : virDomainRevertToSnapshot(snapshot, 0)) == 0;
        char message[200];
        if (ok) {
            snprintf(message, sizeof message, "%s snapshot %s", remove ? "Deleted" : "Reverted to", label);
            length = snapshot_simple(out, "Done", "message", message);
        } else {
            snprintf(message, sizeof message, "libvirt could not %s the snapshot. Check that it exists.", remove ? "delete" : "revert");
            length = snapshot_simple(out, "Failed", "reason", message);
        }
        if (snapshot != NULL) {
            virDomainSnapshotFree(snapshot);
        }
    }
    if (dom != NULL) {
        virDomainFree(dom);
    }
    if (conn != NULL) {
        virConnectClose(conn);
    }
    return length;
}

typedef struct {
    char name[64];
    long long created;
    int has_created;
    char detail[300];
} snapshot_info;

static int compare_snapshots(const void *a, const void *b)
{
    return strcmp(((const snapshot_info *)a)->name, ((const snapshot_info *)b)->name);
}

/* Runs `podman ARGS` for an image operation (600 s, 64 KiB). Returns the rvd_run result. */
static int podman_image(char **args, char *text, size_t capacity, size_t *used, int *code)
{
    char *argv[16] = {"/usr/bin/podman", "--remote=false"};
    size_t n = 2;
    for (size_t i = 0; args[i] != NULL && n < 15; i++) {
        argv[n++] = args[i];
    }
    argv[n] = NULL;
    return rvd_run(argv, 600000, text, capacity, used, code);
}

static size_t existing_snapshots(const char *compartment, snapshot_info *list, size_t max)
{
    char filter[200];
    snprintf(filter, sizeof filter, "reference=" SNAPSHOT_REPOSITORY "/%s", compartment);
    char *args[] = {"images", "--filter", filter, "--format", "json", NULL};
    static _Thread_local char text[64 * 1024 + 1];
    size_t used = 0;
    int code = -1;
    if (podman_image(args, text, 64 * 1024, &used, &code) != RVD_RUN_OK || code != 0) {
        return 0;
    }
    text[used] = '\0';
    json_object *root = json_tokener_parse(text);
    if (root == NULL || !json_object_is_type(root, json_type_array)) {
        json_object_put(root);
        return 0;
    }
    char prefix[200];
    snprintf(prefix, sizeof prefix, SNAPSHOT_REPOSITORY "/%s:", compartment);
    size_t plen = strlen(prefix), count = 0;
    for (size_t i = 0; i < json_object_array_length(root); i++) {
        json_object *image = json_object_array_get_idx(root, i), *names = NULL, *created = NULL;
        if (!json_object_is_type(image, json_type_object) || !json_object_object_get_ex(image, "Names", &names) ||
            !json_object_is_type(names, json_type_array)) {
            continue;
        }
        int has_created = json_object_object_get_ex(image, "Created", &created) && json_object_is_type(created, json_type_int);
        for (size_t k = 0; k < json_object_array_length(names) && count < max; k++) {
            json_object *name = json_object_array_get_idx(names, k);
            const char *text_name = json_object_is_type(name, json_type_string) ? json_object_get_string(name) : "";
            if (strncmp(text_name, prefix, plen) != 0 || !snapshot_label(text_name + plen)) {
                continue;
            }
            snapshot_info *info = &list[count++];
            snprintf(info->name, sizeof info->name, "%s", text_name + plen);
            snprintf(info->detail, sizeof info->detail, "%s%s", prefix, info->name);
            info->has_created = has_created;
            info->created = has_created ? json_object_get_int64(created) : 0;
        }
    }
    json_object_put(root);
    qsort(list, count, sizeof *list, compare_snapshots);
    return count;
}

static int snapshots(const arguments *a, output *out)
{
    const char *verb = a->argv[0] + strlen("snapshot-");
    int needs_name = strcmp(verb, "list") != 0;
    int revert = strcmp(verb, "revert") == 0;
    int confirm = revert && a->argc > 0 && strcmp(a->argv[a->argc - 1], "--confirm") == 0;
    size_t positional = a->argc - (confirm ? 1 : 0);
    if (positional != (needs_name ? 3u : 2u)) {
        return failed(out, "Usage: rainbow-virtd %s COMPARTMENT_ID%s%s", a->argv[0], needs_name ? " NAME" : "",
                      revert ? " --confirm" : "");
    }
    const char *refusal = editing_user();
    if (refusal != NULL) {
        return failed(out, "%s", refusal);
    }
    rvd_inventory *inventory = calloc(1, sizeof *inventory);
    char reason[1100];
    if (inventory == NULL || rvd_inventory_read_present(getuid(), inventory, reason, sizeof reason) != 0) {
        free(inventory);
        return failed(out, "%s", inventory ? reason : "Could not read the compartment inventory");
    }
    rvd_compartment c;
    memset(&c, 0, sizeof c);
    int found = 0;
    for (size_t i = 0; i < inventory->count; i++) {
        if (strcmp(inventory->entries[i].id, a->argv[1]) == 0) {
            c = inventory->entries[i];
            found = 1;
        }
    }
    free(inventory);
    if (!found) {
        return failed(out, "No compartment with ID %s", a->argv[1]);
    }
    const char *label = needs_name ? a->argv[2] : "";
    if (!podman_family(c.kind)) {
        return vm_snapshot(out, verb, &c, label, revert && confirm);
    }
    if (revert) {
        return failed(out, "Podman snapshots are images: create a new container from the snapshot instead of reverting");
    }
    snapshot_info list[64];
    if (strcmp(verb, "list") == 0) {
        size_t count = existing_snapshots(c.id, list, 64);
        put(out, "{\"type\":\"" SNAPSHOT_REPLY "Listed\",\"snapshots\":[");
        for (size_t i = 0; i < count; i++) {
            put(out, "%s{\"name\":\"%s\",\"createdEpochSeconds\":", i ? "," : "", list[i].name);
            if (list[i].has_created) {
                put(out, "%lld", list[i].created);
            } else {
                put(out, "null");
            }
            put(out, ",\"detail\":\"%s\"}", list[i].detail);
        }
        put(out, "]}");
        return out->used;
    }
    if (!snapshot_label(label)) {
        return snapshot_simple(out, "Refused", "reason", "Use a snapshot name of lowercase letters, digits, dots, dashes or underscores");
    }
    char image[200], message[300];
    snprintf(image, sizeof image, SNAPSHOT_REPOSITORY "/%s:%s", c.id, label);
    size_t count = existing_snapshots(c.id, list, 64);
    int exists = 0;
    for (size_t i = 0; i < count; i++) {
        exists |= strcmp(list[i].name, label) == 0;
    }
    char text[4097];
    size_t used = 0;
    int code = -1;
    if (strcmp(verb, "create") == 0) {
        if (exists) {
            snprintf(message, sizeof message, "A snapshot named %s already exists; choose another name", label);
            return snapshot_simple(out, "Refused", "reason", message);
        }
        char *args[] = {"commit", "--pause=true", "--quiet", "--", c.instance, image, NULL};
        if (podman_image(args, text, 4096, &used, &code) != RVD_RUN_OK) {
            return snapshot_simple(out, "Failed", "reason", "Could not run Podman");
        }
        if (code != 0) {
            return snapshot_simple(out, "Failed", "reason", "Podman could not commit the container. Check that it still exists.");
        }
        put(out, "{\"type\":\"" SNAPSHOT_REPLY "Created\",\"snapshot\":{\"name\":\"%s\",\"createdEpochSeconds\":null,\"detail\":\"%s\"},"
                 "\"notes\":[\"Holds the container's filesystem layers only: not bind mounts, volumes, the running process or memory.\","
                 "\"Restore by creating a new container from %s; the enrolled container is not rolled back.\"]}",
            label, image, image);
        return out->used;
    }
    if (!exists) {
        snprintf(message, sizeof message, "No snapshot named %s", label);
        return snapshot_simple(out, "Refused", "reason", message);
    }
    char *args[] = {"rmi", "--", image, NULL};
    if (podman_image(args, text, 4096, &used, &code) != RVD_RUN_OK) {
        return snapshot_simple(out, "Failed", "reason", "Could not run Podman");
    }
    if (code != 0) {
        return snapshot_simple(out, "Failed", "reason", "Podman could not remove the snapshot image. A container may still use it.");
    }
    snprintf(message, sizeof message, "Removed %s", image);
    return snapshot_simple(out, "Done", "message", message);
}

/* ----- compartment-metrics and compartment-events (Kotlin WorkloadObserver) ----- */

#define METRICS_REPLY "dev.droidtop.shared.containers.agent.MetricsReply."

typedef struct {
    char id[65];
    int has_cpu, has_time, has_memory, has_pids;
    double cpu;
    long long time_ns, memory, pids;
} metric;

static int compare_metrics(const void *a, const void *b)
{
    return strcmp(((const metric *)a)->id, ((const metric *)b)->id);
}

static const char *json_text(json_object *object, const char *a, const char *b)
{
    json_object *v = NULL;
    if (!json_object_object_get_ex(object, a, &v) && (b == NULL || !json_object_object_get_ex(object, b, &v))) {
        return NULL;
    }
    if (v == NULL || json_object_is_type(v, json_type_null) || json_object_is_type(v, json_type_object) ||
        json_object_is_type(v, json_type_array)) {
        return NULL;
    }
    return json_object_get_string(v);
}

/* "12.5%", 12.5 and "--" to a number (Kotlin parsePercent). */
static int parse_percent(const char *text, double *out)
{
    if (text == NULL) {
        return 0;
    }
    char copy[64];
    snprintf(copy, sizeof copy, "%s", text);
    trim_in_place(copy);
    size_t n = strlen(copy);
    if (n > 0 && copy[n - 1] == '%') {
        copy[--n] = '\0';
    }
    char *end;
    double v = strtod(copy, &end);
    if (n == 0 || *end != '\0' || !(v >= 0.0) || v != v || v > 1e308) {
        return 0;
    }
    *out = v;
    return 1;
}

/* The first size of "1.2MB / 8GB" in bytes (Kotlin parseUsedBytes). */
static int parse_used_bytes(const char *text, long long *out)
{
    if (text == NULL) {
        return 0;
    }
    char first[64];
    snprintf(first, sizeof first, "%.*s", (int)strcspn(text, "/"), text);
    trim_in_place(first);
    size_t digits = strspn(first, "0123456789");
    if (digits == 0) {
        return 0;
    }
    size_t i = digits;
    if (first[i] == '.') {
        size_t more = strspn(first + i + 1, "0123456789");
        if (more == 0) {
            return 0;
        }
        i += 1 + more;
    }
    double number = strtod(first, NULL);
    while (first[i] == ' ' || first[i] == '\t') {
        i++;
    }
    char unit[8] = "";
    size_t letters = strspn(first + i, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");
    if (first[i + letters] != '\0' || letters >= sizeof unit) {
        return 0;
    }
    for (size_t k = 0; k < letters; k++) {
        char ch = first[i + k];
        unit[k] = (char)(ch >= 'A' && ch <= 'Z' ? ch - 'A' + 'a' : ch);
    }
    unit[letters] = '\0';
    static const struct {
        const char *name;
        double factor;
    } UNITS[] = {{"", 1}, {"b", 1}, {"kb", 1e3}, {"mb", 1e6}, {"gb", 1e9}, {"tb", 1e12},
                 {"kib", 1024.0}, {"mib", 1048576.0}, {"gib", 1073741824.0}, {"tib", 1099511627776.0}};
    for (size_t k = 0; k < sizeof UNITS / sizeof UNITS[0]; k++) {
        if (strcmp(unit, UNITS[k].name) == 0) {
            double bytes = number * UNITS[k].factor;
            if (!(bytes < 9.2e18)) {
                return 0;
            }
            *out = (long long)bytes;
            return 1;
        }
    }
    return 0;
}

static int compartment_metrics(const arguments *a, output *out)
{
    if (a->argc > 2) {
        return failed(out, "Usage: rainbow-virtd compartment-metrics");
    }
    const char *refusal = editing_user();
    if (refusal != NULL) {
        return failed(out, "%s", refusal);
    }
    rvd_inventory *inv = calloc(1, sizeof *inv);
    metric *readings = calloc(RVD_INVENTORY_MAX * 2, sizeof *readings);
    char missing[RVD_INVENTORY_MAX * 2][65];
    size_t reading_count = 0, missing_count = 0;
    char reason[1100];
    int length;
    if (inv == NULL || readings == NULL) {
        length = failed(out, "Could not read the compartment inventory");
        goto done;
    }
    if (rvd_inventory_read_present(getuid(), inv, reason, sizeof reason) != 0) {
        length = failed(out, "%s", reason);
        goto done;
    }
    /* Podman-family containers, with one podman stats call */
    char *args[RVD_INVENTORY_MAX + 8] = {"stats", "--no-stream", "--format", "json", "--"};
    size_t argc = 5, podman_count = 0;
    for (size_t i = 0; i < inv->count; i++) {
        if (podman_family(inv->entries[i].kind)) {
            args[argc++] = inv->entries[i].instance;
            podman_count++;
        }
    }
    args[argc] = NULL;
    if (podman_count > 0) {
        char *argv[RVD_INVENTORY_MAX + 10] = {"/usr/bin/podman", "--remote=false"};
        for (size_t i = 0; i <= argc; i++) {
            argv[i + 2] = args[i];
        }
        size_t capacity = 512 * 1024, used = 0;
        char *text = malloc(capacity + 1);
        int code = -1;
        json_object *root = NULL;
        if (text != NULL && rvd_run(argv, 30000, text, capacity, &used, &code) == RVD_RUN_OK && code == 0) {
            text[used] = '\0';
            root = json_tokener_parse(text);
        }
        free(text);
        if (root == NULL || !json_object_is_type(root, json_type_array)) {
            for (size_t i = 0; i < inv->count; i++) {
                if (podman_family(inv->entries[i].kind)) {
                    snprintf(missing[missing_count++], 65, "%s", inv->entries[i].id);
                }
            }
        } else {
            for (size_t k = 0; k < json_object_array_length(root); k++) {
                json_object *o = json_object_array_get_idx(root, k);
                const char *id = json_object_is_type(o, json_type_object) ? json_text(o, "id", "ID") : NULL;
                const rvd_compartment *c = NULL;
                for (size_t i = 0; id != NULL && strlen(id) >= 12 && i < inv->count && c == NULL; i++) {
                    if (podman_family(inv->entries[i].kind) && strncmp(inv->entries[i].instance, id, strlen(id)) == 0) {
                        c = &inv->entries[i];
                    }
                }
                if (c == NULL || reading_count >= RVD_INVENTORY_MAX * 2) {
                    continue;
                }
                metric *m = &readings[reading_count++];
                snprintf(m->id, sizeof m->id, "%s", c->id);
                m->has_cpu = parse_percent(json_text(o, "cpu_percent", "CPU"), &m->cpu);
                m->has_memory = parse_used_bytes(json_text(o, "mem_usage", "MemUsage"), &m->memory);
                const char *pids = json_text(o, "pids", "PIDs");
                if (pids != NULL) {
                    char copy[32];
                    snprintf(copy, sizeof copy, "%s", pids);
                    trim_in_place(copy);
                    char *end;
                    long long v = strtoll(copy, &end, 10);
                    m->has_pids = copy[0] != '\0' && *end == '\0' && v >= 0 && v <= 2147483647LL;
                    m->pids = v;
                }
            }
        }
        json_object_put(root);
    }
    /* libvirt, one query per connection */
    const char *uris[2] = {"qemu:///session", "qemu:///system"};
    rvd_kind kinds[2] = {RVD_KIND_LIBVIRT_QEMU_SESSION, RVD_KIND_LIBVIRT_QEMU_SYSTEM};
    virSetErrorFunc(NULL, quiet);
    for (int u = 0; u < 2; u++) {
        int any = 0;
        for (size_t i = 0; i < inv->count; i++) {
            any |= inv->entries[i].kind == kinds[u];
        }
        if (!any) {
            continue;
        }
        virConnectPtr conn = virConnectOpenReadOnly(uris[u]);
        virDomainStatsRecordPtr *records = NULL;
        int n = -1;
        if (conn != NULL) {
            const char *type = virConnectGetType(conn);
            char *uri = virConnectGetURI(conn);
            if (type != NULL && strcmp(type, "QEMU") == 0 && uri != NULL && strcmp(uri, uris[u]) == 0) {
                n = virConnectGetAllDomainStats(conn, VIR_DOMAIN_STATS_CPU_TOTAL | VIR_DOMAIN_STATS_BALLOON, &records,
                                                VIR_CONNECT_GET_ALL_DOMAINS_STATS_ACTIVE | VIR_CONNECT_GET_ALL_DOMAINS_STATS_NOWAIT);
            }
            free(uri);
        }
        if (n < 0) {
            for (size_t i = 0; i < inv->count; i++) {
                if (inv->entries[i].kind == kinds[u]) {
                    snprintf(missing[missing_count++], 65, "%s", inv->entries[i].id);
                }
            }
        }
        for (int r = 0; r < n; r++) {
            char uuid[VIR_UUID_STRING_BUFLEN];
            if (virDomainGetUUIDString(records[r]->dom, uuid) != 0) {
                continue;
            }
            unsigned long long cpu = 0, balloon = 0;
            int has_cpu = virTypedParamsGetULLong(records[r]->params, records[r]->nparams, "cpu.time", &cpu) == 1;
            int has_balloon = virTypedParamsGetULLong(records[r]->params, records[r]->nparams, "balloon.current", &balloon) == 1;
            for (size_t i = 0; has_cpu && has_balloon && i < inv->count; i++) {
                if (inv->entries[i].kind == kinds[u] && strcmp(inv->entries[i].instance, uuid) == 0 &&
                    reading_count < RVD_INVENTORY_MAX * 2) {
                    metric *m = &readings[reading_count++];
                    snprintf(m->id, sizeof m->id, "%s", inv->entries[i].id);
                    m->has_time = cpu <= (unsigned long long)INT64_MAX;
                    m->time_ns = (long long)cpu;
                    m->has_memory = balloon <= (unsigned long long)(INT64_MAX / 1024);
                    m->memory = (long long)balloon * 1024;
                }
            }
        }
        if (records != NULL) {
            virDomainStatsRecordListFree(records);
        }
        if (conn != NULL) {
            virConnectClose(conn);
        }
    }
    /* anything enrolled with no reading is listed, so a stopped workload is not shown as idle */
    for (size_t i = 0; i < inv->count; i++) {
        int has = 0, listed = 0;
        for (size_t r = 0; r < reading_count; r++) {
            has |= strcmp(readings[r].id, inv->entries[i].id) == 0;
        }
        for (size_t m = 0; m < missing_count; m++) {
            listed |= strcmp(missing[m], inv->entries[i].id) == 0;
        }
        if (!has && !listed) {
            snprintf(missing[missing_count++], 65, "%s", inv->entries[i].id);
        }
    }
    qsort(readings, reading_count, sizeof *readings, compare_metrics);
    qsort(missing, missing_count, 65, compare_text);
    put(out, "{\"type\":\"" METRICS_REPLY "Metrics\",\"readings\":[");
    for (size_t r = 0; r < reading_count; r++) {
        metric *m = &readings[r];
        char cpu[40];
        java_double(m->cpu, cpu, sizeof cpu);
        put(out, "%s{\"compartmentId\":\"%s\",\"cpuPercent\":%s,\"cpuTimeNs\":", r ? "," : "", m->id, m->has_cpu ? cpu : "null");
        if (m->has_time) {
            put(out, "%lld", m->time_ns);
        } else {
            put(out, "null");
        }
        put(out, ",\"memoryBytes\":");
        if (m->has_memory) {
            put(out, "%lld", m->memory);
        } else {
            put(out, "null");
        }
        put(out, ",\"pids\":");
        if (m->has_pids) {
            put(out, "%lld}", m->pids);
        } else {
            put(out, "null}");
        }
    }
    put(out, "],\"unavailable\":[");
    for (size_t m = 0; m < missing_count; m++) {
        if (m > 0 && strcmp(missing[m], missing[m - 1]) == 0) {
            continue;
        }
        put(out, "%s\"%s\"", m ? "," : "", missing[m]);
    }
    put(out, "]}");
    length = out->used;
done:
    free(inv);
    free(readings);
    return length;
}

static int compartment_events(const arguments *a, output *out)
{
    if (a->argc > 2) {
        return failed(out, "Usage: rainbow-virtd compartment-events [SECONDS]");
    }
    const char *refusal = editing_user();
    if (refusal != NULL) {
        return failed(out, "%s", refusal);
    }
    rvd_inventory *inv = calloc(1, sizeof *inv);
    char reason[1100];
    if (inv == NULL || rvd_inventory_read_present(getuid(), inv, reason, sizeof reason) != 0) {
        free(inv);
        return failed(out, "%s", inv ? reason : "Could not read the compartment inventory");
    }
    long long seconds = 600;
    if (a->argc == 2) {
        char *end;
        errno = 0;
        long long v = strtoll(a->argv[1], &end, 10);
        if (errno == 0 && *end == '\0' && a->argv[1][0] != '\0' && v >= -2147483648LL && v <= 2147483647LL) {
            seconds = v;
        }
    }
    if (seconds < 1 || seconds > 86400) {
        free(inv);
        return failed(out, "Use 1 to 86400 seconds");
    }
    char since[32];
    snprintf(since, sizeof since, "%llds", seconds);
    char *argv[] = {"/usr/bin/podman", "--remote=false", "events", "--since", since, "--stream=false", "--format", "json", NULL};
    size_t capacity = 512 * 1024, used = 0;
    char *text = malloc(capacity + 1);
    int code = -1;
    int run = text ? rvd_run(argv, 30000, text, capacity, &used, &code) : RVD_RUN_FAILED;
    if (run != RVD_RUN_OK || code != 0) {
        free(text);
        free(inv);
        out->used = 0;
        put(out, "{\"type\":\"" METRICS_REPLY "Failed\",\"reason\":");
        put_string(out, run != RVD_RUN_OK ? run_failure(run, "/usr/bin/podman")
                                          : "Podman could not read its events. Check the event log backend.");
        put(out, "}");
        return out->used;
    }
    text[used] = '\0';
    put(out, "{\"type\":\"" METRICS_REPLY "Events\",\"events\":[");
    int first = 1;
    for (char *line = text; *line;) {
        size_t n = strcspn(line, "\n");
        int last = line[n] == '\0';
        line[n] = '\0';
        json_object *o = json_tokener_parse(line);
        if (o != NULL && json_object_is_type(o, json_type_object)) {
            const char *type = json_text(o, "Type", "type"), *id = json_text(o, "ID", "id");
            const char *status = json_text(o, "Status", "status"), *time_text = json_text(o, "time", NULL);
            const rvd_compartment *c = NULL;
            for (size_t i = 0; id != NULL && i < inv->count && c == NULL; i++) {
                if (podman_family(inv->entries[i].kind) && strcmp(inv->entries[i].instance, id) == 0) {
                    c = &inv->entries[i];
                }
            }
            size_t sl = status ? strlen(status) : 0;
            if (type != NULL && strcmp(type, "container") == 0 && c != NULL && sl >= 1 && sl <= 32 &&
                strspn(status, "abcdefghijklmnopqrstuvwxyz-") == sl) {
                put(out, "%s{\"compartmentId\":\"%s\",\"containerId\":\"%s\",\"status\":\"%s\",\"epochSeconds\":", first ? "" : ",",
                    c->id, c->instance, status);
                char *end;
                long long when = time_text ? strtoll(time_text, &end, 10) : 0;
                if (time_text != NULL && time_text[0] != '\0' && *end == '\0') {
                    put(out, "%lld}", when);
                } else {
                    put(out, "null}");
                }
                first = 0;
            }
        }
        json_object_put(o);
        if (last) {
            break;
        }
        line += n + 1;
    }
    put(out, "],\"notes\":[\"Container events only. VM lifecycle changes are not recorded retroactively; poll "
             "compartment-statuses for them.\"]}");
    free(text);
    free(inv);
    return out->used;
}

/* ----- the table ----- */

typedef int (*verb_handler)(const arguments *, output *);



/* ----- vm-delete ID UUID [--delete-disks] (VmDeletion.kt) ----- */

#define VM_DELETE "dev.droidtop.shared.containers.agent.VmDeleteReply."

static void put_paths(output *out, char **paths, size_t count)
{
    put(out, "[");
    for (size_t i = 0; i < count; i++) {
        put(out, i ? "," : "");
        put_string(out, paths[i]);
    }
    put(out, "]");
}

static int vm_delete_refused(output *out, const char *reason)
{
    out->used = 0;
    put(out, "{\"type\":\"" VM_DELETE "Refused\",\"reasons\":[");
    put_string(out, reason);
    put(out, "]}");
    return out->used;
}

static int vm_delete_failed(output *out, const char *reason, int removed)
{
    out->used = 0;
    put(out, "{\"type\":\"" VM_DELETE "Failed\",\"reason\":");
    put_string(out, reason);
    put(out, ",\"removed\":%s}", removed ? "true" : "false");
    return out->used;
}

/* The file-backed disk images of a domain definition (device disk, type file, with a source file). */
static size_t domain_disk_files(const char *xml, char **paths, size_t max)
{
    size_t count = 0;
    xmlDocPtr doc = xmlReadMemory(xml, (int)strlen(xml), "domain.xml", NULL, XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING);
    xmlNodePtr root = doc ? xmlDocGetRootElement(doc) : NULL;
    for (xmlNodePtr devices = root ? root->children : NULL; devices != NULL; devices = devices->next) {
        if (devices->type != XML_ELEMENT_NODE || xmlStrcmp(devices->name, BAD_CAST "devices") != 0) {
            continue;
        }
        for (xmlNodePtr disk = devices->children; disk != NULL; disk = disk->next) {
            if (disk->type != XML_ELEMENT_NODE || xmlStrcmp(disk->name, BAD_CAST "disk") != 0) {
                continue;
            }
            xmlChar *device = xmlGetProp(disk, BAD_CAST "device"), *type = xmlGetProp(disk, BAD_CAST "type");
            int file_disk = device && type && xmlStrcmp(device, BAD_CAST "disk") == 0 && xmlStrcmp(type, BAD_CAST "file") == 0;
            xmlFree(device);
            xmlFree(type);
            for (xmlNodePtr source = disk->children; file_disk && source != NULL; source = source->next) {
                if (source->type == XML_ELEMENT_NODE && xmlStrcmp(source->name, BAD_CAST "source") == 0) {
                    xmlChar *file = xmlGetProp(source, BAD_CAST "file");
                    if (file != NULL && file[0] != '\0' && count < max) {
                        paths[count++] = strdup((const char *)file);
                    }
                    xmlFree(file);
                    break; /* ElementTree's find: the first source */
                }
            }
        }
    }
    xmlFreeDoc(doc);
    return count;
}

/* Python's os.path.realpath for an existing or missing path: the longest existing prefix resolved, the rest as written. */
static void resolved(const char *path, char *out, size_t size)
{
    char work[PATH_MAX], real[PATH_MAX];
    size_t cut = strlen(path);
    if (cut >= sizeof work) {
        snprintf(out, size, "%s", path);
        return;
    }
    memcpy(work, path, cut + 1);
    for (;;) {
        work[cut] = '\0';
        if (cut > 0 && realpath(work, real) != NULL) {
            snprintf(out, size, "%s%s", strcmp(real, "/") == 0 && path[cut] == '/' ? "" : real, path + cut);
            return;
        }
        char *slash = cut > 0 ? memrchr(work, '/', cut) : NULL;
        if (slash == NULL || slash == work) {
            snprintf(out, size, "%s", path);
            return;
        }
        cut = (size_t)(slash - work);
    }
}

static int vm_delete(const arguments *a, output *out)
{
    if (!(a->argc == 3 || (a->argc == 4 && strcmp(a->argv[3], "--delete-disks") == 0))) {
        return failed(out, "Usage: rainbow-virtd vm-delete ID UUID [--delete-disks]");
    }
    const char *refusal = editing_user();
    if (refusal != NULL) {
        return failed(out, "%s", refusal);
    }
    const char *id = a->argv[1], *uuid = a->argv[2];
    int delete_disks = a->argc == 4;
    if (!rvd_inventory_valid_id(id)) {
        return failed(out, "Use a lowercase compartment ID of up to 64 characters");
    }
    rvd_inventory *inventory = calloc(1, sizeof *inventory);
    char reason[1100];
    if (inventory == NULL || rvd_inventory_read_present(getuid(), inventory, reason, sizeof reason) != 0) {
        free(inventory);
        return failed(out, "%s", inventory ? reason : "Could not read the compartment inventory");
    }
    /* the enrolled kind says which libvirt connection the VM is on; a UUID alone never picks one */
    rvd_kind kind = RVD_KIND_ROOTLESS_PODMAN;
    int found = 0;
    for (size_t i = 0; i < inventory->count && !found; i++) {
        if (strcmp(inventory->entries[i].id, id) == 0) {
            kind = inventory->entries[i].kind;
            found = 1;
        }
    }
    free(inventory);
    if (!found || (kind != RVD_KIND_LIBVIRT_QEMU_SESSION && kind != RVD_KIND_LIBVIRT_QEMU_SYSTEM)) {
        return failed(out, "No enrolled VM with ID %s", id);
    }
    const char *data = getenv("XDG_DATA_HOME");
    char boundary[PATH_MAX], boundary_real[PATH_MAX];
    if (data != NULL && data[0] == '/') {
        snprintf(boundary, sizeof boundary, "%.3000s/lavender-containers/disks", data);
    } else {
        struct passwd pw, *who = NULL;
        char buffer[16384];
        const char *home = getpwuid_r(getuid(), &pw, buffer, sizeof buffer, &who) == 0 && who ? pw.pw_dir : "";
        snprintf(boundary, sizeof boundary, "%.3000s/.local/share/lavender-containers/disks", home);
    }
    if (!valid_uuid_text(uuid)) {
        return vm_delete_refused(out, "Use the VM's full ID.");
    }
    resolved(boundary, boundary_real, sizeof boundary_real);
    const char *uri = kind == RVD_KIND_LIBVIRT_QEMU_SYSTEM ? "qemu:///system" : "qemu:///session";
    virSetErrorFunc(NULL, quiet);
    virConnectPtr conn = virConnectOpen(uri);
    virDomainPtr dom = conn ? virDomainLookupByUUIDString(conn, uuid) : NULL;
    char *paths[64];
    size_t path_count = 0;
    char *deleted[64], *kept[64];
    size_t deleted_count = 0, kept_count = 0;
    int length = -1, provider_error = 1;
    char found_uuid[VIR_UUID_STRING_BUFLEN];
    if (dom != NULL) {
        provider_error = 0;
        int active = virDomainIsActive(dom);
        if (virDomainGetUUIDString(dom, found_uuid) != 0 || strcmp(found_uuid, uuid) != 0) {
            length = vm_delete_failed(out, "libvirt could not delete the VM.", 0);
        } else if (active == 1) {
            length = vm_delete_refused(out, "Stop the VM first. It is running.");
        } else if (active < 0) {
            provider_error = 1;
        } else {
            char *xml = virDomainGetXMLDesc(dom, VIR_DOMAIN_XML_INACTIVE);
            if (xml == NULL) {
                provider_error = 1;
            } else {
                path_count = domain_disk_files(xml, paths, 64);
                free(xml);
                unsigned flags = VIR_DOMAIN_UNDEFINE_NVRAM | VIR_DOMAIN_UNDEFINE_MANAGED_SAVE |
                                 VIR_DOMAIN_UNDEFINE_SNAPSHOTS_METADATA | VIR_DOMAIN_UNDEFINE_CHECKPOINTS_METADATA;
                if (virDomainUndefineFlags(dom, flags) != 0) {
                    provider_error = 1;
                } else {
                    for (size_t i = 0; i < path_count; i++) {
                        char parent[PATH_MAX], parent_real[PATH_MAX];
                        snprintf(parent, sizeof parent, "%s", paths[i]);
                        char *slash = strrchr(parent, '/');
                        if (slash == NULL) {
                            snprintf(parent, sizeof parent, ".");
                        } else if (slash == parent) {
                            parent[1] = '\0';
                        } else {
                            *slash = '\0';
                        }
                        resolved(parent, parent_real, sizeof parent_real);
                        size_t n = strlen(boundary_real);
                        struct stat link, target;
                        int inside = (strcmp(parent_real, boundary_real) == 0 ||
                                      (strncmp(parent_real, boundary_real, n) == 0 && parent_real[n] == '/')) &&
                                     stat(paths[i], &target) == 0 && S_ISREG(target.st_mode) &&
                                     lstat(paths[i], &link) == 0 && !S_ISLNK(link.st_mode);
                        if (delete_disks && inside && unlink(paths[i]) == 0) {
                            deleted[deleted_count++] = paths[i];
                        } else {
                            kept[kept_count++] = paths[i];
                        }
                    }
                }
            }
        }
    }
    if (provider_error) {
        const char *message = virGetLastErrorMessage();
        char said[210];
        size_t n = 0;
        for (const unsigned char *c = (const unsigned char *)(message ? message : ""); *c && n < 200; c++) {
            if (*c == '\n') {
                said[n++] = ' ';
            } else if (*c >= 0x20 && *c != 0x7f) {
                said[n++] = (char)*c;
            }
        }
        said[n] = '\0';
        while (n > 0 && (said[n - 1] == ' ' || said[n - 1] == '.')) {
            said[--n] = '\0';
        }
        char *start = said;
        while (*start == ' ') {
            start++;
        }
        if (start[0] == '\0' || strcmp(start, "no error") == 0) {
            length = vm_delete_failed(out, "libvirt could not delete the VM.", 0);
        } else {
            char why[300];
            snprintf(why, sizeof why, "Libvirt could not delete the VM: %s.", start);
            length = vm_delete_failed(out, why, 0);
        }
    } else if (length < 0) {
        const char *unlisted = unenroll_entry(id, kind, uuid, reason, sizeof reason);
        if (unlisted != NULL) {
            char why[1200];
            snprintf(why, sizeof why, "The VM is deleted but is still in the list: %s", unlisted);
            length = vm_delete_failed(out, why, 1);
        } else {
            out->used = 0;
            put(out, "{\"type\":\"" VM_DELETE "Deleted\",\"compartmentId\":");
            put_string(out, id);
            put(out, ",\"uuid\":");
            put_string(out, uuid);
            put(out, ",\"deletedDisks\":");
            put_paths(out, deleted, deleted_count);
            put(out, ",\"keptDisks\":");
            put_paths(out, kept, kept_count);
            put(out, "}");
            length = out->used;
        }
    }
    for (size_t i = 0; i < path_count; i++) {
        free(paths[i]);
    }
    if (dom != NULL) {
        virDomainFree(dom);
    }
    if (conn != NULL) {
        virConnectClose(conn);
    }
    return length;
}

/* vm-define SPEC.json: creates the disks and defines a stopped VM on the spec's connection (rvd_vmdefine.h). */
static int vm_define(const arguments *a, output *out)
{
    if (a->argc != 2) {
        return failed(out, "Usage: rainbow-virtd vm-define SPEC.json");
    }
    char reason[1400];
    char *text = read_spec(a->argv[1], reason, sizeof reason);
    if (text == NULL) {
        return failed(out, "%s", reason);
    }
    char *reply = NULL;
    int length = rvd_vm_define(text, &reply);
    free(text);
    if (length < 0) {
        return failed(out, "Could not define the VM");
    }
    if ((size_t)length + 1 > out->capacity) {
        /* asked once: the worker gave it the whole reply limit (workers.c) */
        free(reply);
        return failed(out, "The VM was defined, but its reply exceeded the reply limit. Refresh the VM list.");
    }
    out->used = 0;
    put(out, "%s", reply);
    free(reply);
    return out->used;
}

/* The provider-neutral environment object (tracker #1037, J5). */
static int environments_verb(const arguments *a, output *out)
{
    if (a->argc != 1) {
        return failed(out, "Usage: rainbow-virtd environments");
    }
    int length = rvd_environments_reply(out->buf, out->capacity);
    out->used = length;
    return length;
}

static int environment_verb(const arguments *a, output *out)
{
    if (a->argc != 2) {
        return failed(out, "Usage: rainbow-virtd environment ID");
    }
    int length = rvd_environment_reply(a->argv[1], out->buf, out->capacity);
    out->used = length;
    return length;
}

static int capabilities_verb(const arguments *a, output *out)
{
    if (a->argc != 2) {
        return failed(out, "Usage: rainbow-virtd capabilities ID");
    }
    int length = rvd_environment_capabilities_reply(a->argv[1], out->buf, out->capacity);
    out->used = length;
    return length;
}

static int environment_set_verb(const arguments *a, output *out)
{
    if (a->argc != 4) {
        return failed(out, "Usage: rainbow-virtd environment-set ID FIELD VALUE");
    }
    int length = rvd_environment_set_reply(a->argv[1], a->argv[2], a->argv[3], out->buf, out->capacity);
    out->used = length;
    return length;
}

static const struct {
    const char *name;
    verb_handler handler;
} VERBS[] = {
    {"enroll", enroll},
    {"unenroll", unenroll},
    {"environments", environments_verb},
    {"environment", environment_verb},
    {"environment-set", environment_set_verb},
    {"capabilities", capabilities_verb},
    {"set-requirements", set_requirements},
    {"check-inventory", check_inventory},
    {"discover", discover},
    {"container-delete", container_delete},
    {"image-trust", image_trust_verb},
    {"integrated-create", integrated_create},
    {"vm-define", vm_define},
    {"vm-delete", vm_delete},
    {"integrated-quadlet", integrated_quadlet},
    {"integrated-adopt", integrated_adopt},
    {"distrobox-create", distrobox_create},
    {"compose-projects", compose_projects},
    {"compose-enroll", compose_enroll},
    {"docker-compat", docker_compat},
    {"docker-context", docker_context},
    {"podman-socket", podman_socket},
    {"snapshot-create", snapshots},
    {"snapshot-list", snapshots},
    {"snapshot-delete", snapshots},
    {"snapshot-revert", snapshots},
    {"compartment-metrics", compartment_metrics},
    {"compartment-events", compartment_events},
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
