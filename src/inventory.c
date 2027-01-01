#define _GNU_SOURCE

#include "rvd_inventory.h"

#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_INVENTORY_BYTES (1024 * 1024)
#define INVALID "The inventory is invalid. Check its entries and try again."

static const char *const KINDS[] = {"ROOTLESS_PODMAN", "LIBVIRT_QEMU_SESSION", "LIBVIRT_QEMU_SYSTEM",
                                    "INTEGRATED_CONTAINER"};
static const char *const GUARANTEES[] = {"SEPARATE_KERNEL", "MEDIATED_CLIPBOARD", "MEDIATED_FILES",
                                         "MEDIATED_SERVICES", "TRUSTED_WINDOW_ORIGIN"};

const char *rvd_kind_name(rvd_kind kind)
{
    return KINDS[kind];
}

const char *rvd_guarantee_name(int guarantee)
{
    return GUARANTEES[guarantee];
}

int rvd_kind_min_protocol(rvd_kind kind)
{
    return kind == RVD_KIND_INTEGRATED_CONTAINER ? 2 : 1;
}

static void say(char *reason, size_t size, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    vsnprintf(reason, size, format, args);
    va_end(args);
}

/* ----- the Kotlin field rules ----- */

/* [a-z][a-z0-9-]{0,63} */
static int valid_id(const char *text)
{
    size_t length = strlen(text);
    if (length == 0 || length > 64 || text[0] < 'a' || text[0] > 'z') {
        return 0;
    }
    for (size_t i = 1; i < length; i++) {
        char c = text[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) {
            return 0;
        }
    }
    return 1;
}

static int lower_hex(const char *text, size_t length)
{
    for (size_t i = 0; i < length; i++) {
        if (!((text[i] >= '0' && text[i] <= '9') || (text[i] >= 'a' && text[i] <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

static int valid_container_id(const char *text)
{
    return strlen(text) == 64 && lower_hex(text, 64);
}

static int valid_uuid(const char *text)
{
    if (strlen(text) != 36 || text[8] != '-' || text[13] != '-' || text[18] != '-' || text[23] != '-') {
        return 0;
    }
    return lower_hex(text, 8) && lower_hex(text + 9, 4) && lower_hex(text + 14, 4) && lower_hex(text + 19, 4) &&
           lower_hex(text + 24, 12);
}

/* Decodes one UTF-8 code point (json-c has already checked the encoding). Returns its length. */
static size_t next_code_point(const unsigned char *p, unsigned long *cp)
{
    if (p[0] < 0x80) {
        *cp = p[0];
        return 1;
    }
    if ((p[0] & 0xE0) == 0xC0) {
        *cp = ((unsigned long)(p[0] & 0x1F) << 6) | (p[1] & 0x3F);
        return 2;
    }
    if ((p[0] & 0xF0) == 0xE0) {
        *cp = ((unsigned long)(p[0] & 0x0F) << 12) | ((unsigned long)(p[1] & 0x3F) << 6) | (p[2] & 0x3F);
        return 3;
    }
    *cp = ((unsigned long)(p[0] & 0x07) << 18) | ((unsigned long)(p[1] & 0x3F) << 12) |
          ((unsigned long)(p[2] & 0x3F) << 6) | (p[3] & 0x3F);
    return 4;
}

/* Kotlin's Char.isWhitespace for the characters a name can hold. */
static int whitespace(unsigned long cp)
{
    return cp == ' ' || (cp >= 0x09 && cp <= 0x0D) || (cp >= 0x1C && cp <= 0x1F) || cp == 0xA0 || cp == 0x1680 ||
           (cp >= 0x2000 && cp <= 0x200A) || cp == 0x2028 || cp == 0x2029 || cp == 0x202F || cp == 0x205F ||
           cp == 0x3000;
}

/* Not blank, at most 128 UTF-16 units, no ISO control character. */
static int valid_name(const char *text)
{
    size_t units = 0;
    int blank = 1;
    const unsigned char *p = (const unsigned char *)text;
    while (*p != '\0') {
        unsigned long cp;
        p += next_code_point(p, &cp);
        if (cp <= 0x1F || (cp >= 0x7F && cp <= 0x9F)) {
            return 0;
        }
        if (!whitespace(cp)) {
            blank = 0;
        }
        units += cp > 0xFFFF ? 2 : 1;
    }
    return !blank && units <= 128;
}

static int pick(const char *text, const char *const *names, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        if (strcmp(text, names[i]) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static int only_keys(json_object *object, const char *const *keys, size_t count)
{
    json_object_object_foreach(object, key, value)
    {
        (void)value;
        if (pick(key, keys, count) < 0) {
            return 0;
        }
    }
    return 1;
}

/* One entry. Returns 0, 1 for a shape error (Kotlin's SerializationException) or 2 for a rule error with `reason`. */
static const char *const LABELS[] = {"red", "orange", "yellow", "green", "grey", "blue", "purple", "black"};
static const char *const ENV_KINDS[] = {"standalone", "enrolled"};
static const char *const LATER_KINDS[] = {"standard", "template", "disposable", "service"};

static int valid_tag(const char *text)
{
    size_t n = strlen(text);
    if (n == 0 || n > 32 || !((text[0] >= 'a' && text[0] <= 'z') || (text[0] >= '0' && text[0] <= '9'))) {
        return 0;
    }
    return strspn(text, "abcdefghijklmnopqrstuvwxyz0123456789-") == n;
}

/* Free text: any UTF-8 (json-c has checked it) without control characters other than line breaks and tabs. */
static int valid_text(const char *text, size_t max_bytes)
{
    if (strlen(text) > max_bytes) {
        return 0;
    }
    const unsigned char *p = (const unsigned char *)text;
    while (*p != '\0') {
        unsigned long cp;
        p += next_code_point(p, &cp);
        if ((cp <= 0x1F && cp != '\n' && cp != '\t') || (cp >= 0x7F && cp <= 0x9F)) {
            return 0;
        }
    }
    return 1;
}

static int set_kind(rvd_environment_fields *f, const char *value, char *reason, size_t size)
{
    if (pick(value, LATER_KINDS, 4) >= 0) {
        say(reason, size, "Templates, standard, disposable and service environments are not available yet");
        return -1;
    }
    if (pick(value, ENV_KINDS, 2) < 0) {
        say(reason, size, "Use standalone or enrolled as the environment kind");
        return -1;
    }
    snprintf(f->kind, sizeof f->kind, "%s", value);
    return 0;
}

static int set_label(rvd_environment_fields *f, const char *value, char *reason, size_t size)
{
    if (value[0] != '\0' && pick(value, LABELS, 8) < 0) {
        say(reason, size, "Use red, orange, yellow, green, grey, blue, purple or black as the label");
        return -1;
    }
    snprintf(f->label, sizeof f->label, "%s", value);
    return 0;
}

static int add_tag(rvd_environment_fields *f, const char *value, char *reason, size_t size)
{
    if (!valid_tag(value)) {
        say(reason, size, "Use tags of up to 32 lowercase letters, digits and hyphens");
        return -1;
    }
    for (size_t i = 0; i < f->tag_count; i++) {
        if (strcmp(f->tags[i], value) == 0) {
            return 0;
        }
    }
    if (f->tag_count == RVD_ENV_TAGS) {
        say(reason, size, "An environment can have at most %d tags", RVD_ENV_TAGS);
        return -1;
    }
    strcpy(f->tags[f->tag_count++], value);
    return 0;
}

static int set_notes(rvd_environment_fields *f, const char *value, char *reason, size_t size)
{
    if (!valid_text(value, RVD_ENV_NOTES_BYTES)) {
        say(reason, size, "Keep notes to 4 KiB of text");
        return -1;
    }
    strcpy(f->notes, value);
    return 0;
}

static int set_description(rvd_environment_fields *f, const char *value, char *reason, size_t size)
{
    if (!valid_text(value, RVD_ENV_DESCRIPTION_BYTES) || strchr(value, '\n') != NULL) {
        say(reason, size, "Keep the description to one line of up to 512 bytes");
        return -1;
    }
    strcpy(f->description, value);
    return 0;
}

static int parse_environment(json_object *object, rvd_environment_fields *f, char *reason, size_t size)
{
    static const char *const KEYS[] = {"label", "kind", "tags", "notes", "description", "autostart", "backup"};
    if (!json_object_is_type(object, json_type_object) || !only_keys(object, KEYS, 7)) {
        return 1;
    }
    memset(f, 0, sizeof *f);
    f->present = 1;
    strcpy(f->kind, "standalone");
    json_object *v;
    if (json_object_object_get_ex(object, "label", &v) && !json_object_is_type(v, json_type_null)) {
        if (!json_object_is_type(v, json_type_string) || set_label(f, json_object_get_string(v), reason, size) != 0) {
            return json_object_is_type(v, json_type_string) ? 2 : 1;
        }
    }
    if (json_object_object_get_ex(object, "kind", &v)) {
        if (!json_object_is_type(v, json_type_string) || set_kind(f, json_object_get_string(v), reason, size) != 0) {
            return json_object_is_type(v, json_type_string) ? 2 : 1;
        }
    }
    if (json_object_object_get_ex(object, "tags", &v)) {
        if (!json_object_is_type(v, json_type_array)) {
            return 1;
        }
        for (size_t i = 0; i < json_object_array_length(v); i++) {
            json_object *t = json_object_array_get_idx(v, i);
            if (!json_object_is_type(t, json_type_string)) {
                return 1;
            }
            if (add_tag(f, json_object_get_string(t), reason, size) != 0) {
                return 2;
            }
        }
    }
    if (json_object_object_get_ex(object, "notes", &v)) {
        if (!json_object_is_type(v, json_type_string) || set_notes(f, json_object_get_string(v), reason, size) != 0) {
            return json_object_is_type(v, json_type_string) ? 2 : 1;
        }
    }
    if (json_object_object_get_ex(object, "description", &v)) {
        if (!json_object_is_type(v, json_type_string) || set_description(f, json_object_get_string(v), reason, size) != 0) {
            return json_object_is_type(v, json_type_string) ? 2 : 1;
        }
    }
    if (json_object_object_get_ex(object, "autostart", &v)) {
        if (!json_object_is_type(v, json_type_boolean)) {
            return 1;
        }
        f->autostart = json_object_get_boolean(v);
    }
    if (json_object_object_get_ex(object, "backup", &v)) {
        if (!json_object_is_type(v, json_type_boolean)) {
            return 1;
        }
        f->backup = json_object_get_boolean(v);
    }
    return 0;
}

int rvd_environment_set_field(rvd_environment_fields *f, const char *field, const char *value, char *reason, size_t size)
{
    rvd_environment_fields next = *f;
    if (!next.present) {
        memset(&next, 0, sizeof next);
        strcpy(next.kind, "standalone");
    }
    next.present = 1;
    int bad;
    if (strcmp(field, "label") == 0) {
        bad = set_label(&next, value, reason, size);
    } else if (strcmp(field, "kind") == 0) {
        bad = set_kind(&next, value, reason, size);
    } else if (strcmp(field, "notes") == 0) {
        bad = set_notes(&next, value, reason, size);
    } else if (strcmp(field, "description") == 0) {
        bad = set_description(&next, value, reason, size);
    } else if (strcmp(field, "tags") == 0) {
        /* The whole list, separated by commas; an empty value clears it. */
        next.tag_count = 0;
        bad = 0;
        char copy[RVD_ENV_TAGS * 34 + 64];
        if (strlen(value) >= sizeof copy) {
            say(reason, size, "An environment can have at most %d tags", RVD_ENV_TAGS);
            return -1;
        }
        strcpy(copy, value);
        char *save = NULL;
        for (char *t = strtok_r(copy, ",", &save); t != NULL && bad == 0; t = strtok_r(NULL, ",", &save)) {
            bad = add_tag(&next, t, reason, size);
        }
    } else if (strcmp(field, "autostart") == 0 || strcmp(field, "backup") == 0) {
        int on = strcmp(value, "true") == 0, off = strcmp(value, "false") == 0;
        bad = on || off ? 0 : -1;
        if (bad) {
            say(reason, size, "Use true or false for %s", field);
        } else if (field[0] == 'a') {
            next.autostart = on;
        } else {
            next.backup = on;
        }
    } else {
        say(reason, size, "Use label, kind, tags, notes, description, autostart or backup as the field");
        return -1;
    }
    if (bad) {
        return -1;
    }
    *f = next;
    return 0;
}

static int json_text(char *buf, size_t capacity, size_t *used, const char *text)
{
    json_object *s = json_object_new_string(text);
    const char *encoded = json_object_to_json_string_ext(s, JSON_C_TO_STRING_PLAIN | JSON_C_TO_STRING_NOSLASHESCAPE);
    int n = snprintf(buf + *used, capacity - *used, "%s", encoded);
    json_object_put(s);
    if (n < 0 || (size_t)n >= capacity - *used) {
        return -1;
    }
    *used += (size_t)n;
    return 0;
}

int rvd_environment_fields_json(const rvd_environment_fields *f, char *buf, size_t capacity)
{
    size_t used = 0;
#define PUT(...)                                                                                                        \
    do {                                                                                                                \
        int n_ = snprintf(buf + used, capacity - used, __VA_ARGS__);                                                    \
        if (n_ < 0 || (size_t)n_ >= capacity - used) {                                                                  \
            return -1;                                                                                                  \
        }                                                                                                               \
        used += (size_t)n_;                                                                                             \
    } while (0)
    if (capacity == 0) {
        return -1;
    }
    PUT("{\"label\":");
    if (f->present && f->label[0] != '\0') {
        PUT("\"%s\"", f->label);
    } else {
        PUT("null");
    }
    PUT(",\"kind\":\"%s\",\"tags\":[", f->present ? f->kind : "standalone");
    for (size_t i = 0; f->present && i < f->tag_count; i++) {
        PUT("%s\"%s\"", i ? "," : "", f->tags[i]);
    }
    PUT("],\"notes\":");
    if (json_text(buf, capacity, &used, f->present ? f->notes : "") != 0) {
        return -1;
    }
    PUT(",\"description\":");
    if (json_text(buf, capacity, &used, f->present ? f->description : "") != 0) {
        return -1;
    }
    PUT(",\"autostart\":%s,\"backup\":%s}", f->present && f->autostart ? "true" : "false",
        f->present && f->backup ? "true" : "false");
#undef PUT
    return (int)used;
}

static int parse_entry(json_object *item, rvd_compartment *out, char *reason, size_t size)
{
    static const char *const ENTRY_KEYS[] = {"id", "name", "runtime", "requiredGuarantees", "group", "environment"};
    static const char *const RUNTIME_KEYS[] = {"backend", "instanceId"};
    json_object *id, *name, *runtime, *backend, *instance, *guarantees = NULL, *group = NULL;
    memset(out, 0, sizeof *out);
    if (!json_object_is_type(item, json_type_object) || !only_keys(item, ENTRY_KEYS, 6) ||
        !json_object_object_get_ex(item, "id", &id) || !json_object_is_type(id, json_type_string) ||
        !json_object_object_get_ex(item, "name", &name) || !json_object_is_type(name, json_type_string) ||
        !json_object_object_get_ex(item, "runtime", &runtime) || !json_object_is_type(runtime, json_type_object) ||
        !only_keys(runtime, RUNTIME_KEYS, 2) || !json_object_object_get_ex(runtime, "backend", &backend) ||
        !json_object_is_type(backend, json_type_string) || !json_object_object_get_ex(runtime, "instanceId", &instance) ||
        !json_object_is_type(instance, json_type_string)) {
        return 1;
    }
    int kind = pick(json_object_get_string(backend), KINDS, 4);
    if (kind < 0) {
        return 1;
    }
    if (json_object_object_get_ex(item, "requiredGuarantees", &guarantees)) {
        if (!json_object_is_type(guarantees, json_type_array)) {
            return 1;
        }
        for (size_t i = 0; i < json_object_array_length(guarantees); i++) {
            json_object *g = json_object_array_get_idx(guarantees, i);
            int index = json_object_is_type(g, json_type_string) ? pick(json_object_get_string(g), GUARANTEES, RVD_GUARANTEES) : -1;
            if (index < 0) {
                return 1;
            }
            int seen = 0;
            for (size_t k = 0; k < out->guarantee_count; k++) {
                seen |= out->guarantees[k] == index;
            }
            if (!seen) {
                out->guarantees[out->guarantee_count++] = index;
            }
        }
    }
    if (json_object_object_get_ex(item, "group", &group) && !json_object_is_type(group, json_type_null) &&
        !json_object_is_type(group, json_type_string)) {
        return 1;
    }
    /* The runtime is built first, then the compartment checks its group, ID and name, in that order. */
    const char *instance_text = json_object_get_string(instance);
    if (kind == RVD_KIND_ROOTLESS_PODMAN || kind == RVD_KIND_INTEGRATED_CONTAINER) {
        if (!valid_container_id(instance_text)) {
            say(reason, size, "Use a full Podman container ID");
            return 2;
        }
    } else if (!valid_uuid(instance_text)) {
        say(reason, size, "Use a canonical lowercase libvirt domain UUID");
        return 2;
    }
    const char *group_text = group && json_object_is_type(group, json_type_string) ? json_object_get_string(group) : NULL;
    if (group_text != NULL && !valid_id(group_text)) {
        say(reason, size, "Use a lowercase group name of up to 64 characters");
        return 2;
    }
    if (!valid_id(json_object_get_string(id))) {
        say(reason, size, "Use a lowercase compartment ID of up to 64 characters");
        return 2;
    }
    const char *name_text = json_object_get_string(name);
    if (strlen(name_text) >= sizeof out->name || !valid_name(name_text)) {
        say(reason, size, "Provide a compartment name of up to 128 printable characters");
        return 2;
    }
    json_object *environment = NULL;
    if (json_object_object_get_ex(item, "environment", &environment)) {
        rvd_environment_fields fields;
        int bad = parse_environment(environment, &fields, reason, size);
        if (bad != 0) {
            return bad;
        }
        out->environment = fields;
    }
    strcpy(out->id, json_object_get_string(id));
    strcpy(out->name, name_text);
    out->kind = (rvd_kind)kind;
    strcpy(out->instance, instance_text);
    if (group_text != NULL) {
        strcpy(out->group, group_text);
    }
    return 0;
}

int rvd_inventory_parse(const char *text, size_t length, rvd_inventory *out, char *reason, size_t size)
{
    memset(out, 0, sizeof *out);
    json_tokener *tokener = json_tokener_new();
    if (tokener == NULL) {
        say(reason, size, INVALID);
        return -1;
    }
    json_tokener_set_flags(tokener, JSON_TOKENER_STRICT | JSON_TOKENER_VALIDATE_UTF8);
    json_object *root = json_tokener_parse_ex(tokener, text, (int)length);
    int complete = json_tokener_get_error(tokener) == json_tokener_success;
    size_t used = json_tokener_get_parse_end(tokener);
    json_tokener_free(tokener);
    for (; complete && used < length; used++) {
        if (text[used] != ' ' && text[used] != '\n' && text[used] != '\r' && text[used] != '\t') {
            complete = 0; /* anything after the array */
        }
    }
    if (root == NULL || !complete || !json_object_is_type(root, json_type_array) ||
        json_object_array_length(root) > RVD_INVENTORY_MAX) {
        json_object_put(root);
        say(reason, size, INVALID);
        return -1;
    }
    int result = 0;
    for (size_t i = 0; i < json_object_array_length(root) && result == 0; i++) {
        int bad = parse_entry(json_object_array_get_idx(root, i), &out->entries[out->count], reason, size);
        if (bad == 1) {
            say(reason, size, INVALID);
        }
        result = bad ? -1 : 0;
        out->count += bad ? 0 : 1;
    }
    json_object_put(root);
    if (result != 0) {
        out->count = 0;
        return -1;
    }
    for (size_t i = 0; i < out->count; i++) {
        for (size_t k = 0; k < i; k++) {
            const rvd_compartment *a = &out->entries[i], *b = &out->entries[k];
            if (strcmp(a->id, b->id) == 0) {
                say(reason, size, "Compartment IDs must be unique");
                out->count = 0;
                return -1;
            }
        }
    }
    for (size_t i = 0; i < out->count; i++) {
        for (size_t k = 0; k < i; k++) {
            const rvd_compartment *a = &out->entries[i], *b = &out->entries[k];
            if (a->kind == b->kind && strcmp(a->instance, b->instance) == 0) {
                say(reason, size, "Each runtime may belong to only one compartment");
                out->count = 0;
                return -1;
            }
        }
    }
    for (size_t i = 0; i < out->count; i++) {
        for (size_t k = 0; k < i; k++) {
            const rvd_compartment *a = &out->entries[i], *b = &out->entries[k];
            int podman_a = a->kind == RVD_KIND_ROOTLESS_PODMAN || a->kind == RVD_KIND_INTEGRATED_CONTAINER;
            int podman_b = b->kind == RVD_KIND_ROOTLESS_PODMAN || b->kind == RVD_KIND_INTEGRATED_CONTAINER;
            if (podman_a && podman_b && strcmp(a->instance, b->instance) == 0) {
                say(reason, size, "A Podman container can be enrolled as one compartment kind only");
                out->count = 0;
                return -1;
            }
        }
    }
    return 0;
}

/* ----- where the file is, and who can change it ----- */

static int absolute_env(const char *name, char *out, size_t size)
{
    const char *value = getenv(name);
    if (value == NULL || value[0] != '/' || strlen(value) >= size) {
        return 0;
    }
    strcpy(out, value);
    return 1;
}

/* Every directory from / down to `directory` must belong to root or the user, and be writable by nobody else unless
 * sticky; a symbolic link passes only when links are allowed (before the path is resolved). */
static int protected_chain(const char *directory, unsigned uid, int allow_links, char *bad, size_t bad_size)
{
    char path[PATH_MAX];
    size_t length = strlen(directory);
    if (length == 0 || length >= sizeof path) {
        say(bad, bad_size, "%s", directory);
        return 0;
    }
    size_t end = 0;
    for (;;) {
        if (end == 0) {
            end = 1; /* "/" itself first */
        } else {
            end++;
            while (end < length && directory[end] != '/') {
                end++;
            }
        }
        memcpy(path, directory, end);
        path[end] = '\0';
        struct stat info;
        if (lstat(path, &info) != 0) {
            if (errno == ENOENT) {
                return -1;
            }
            say(bad, bad_size, "%s", path);
            return 0;
        }
        int owner = info.st_uid == 0 || info.st_uid == uid;
        int shared = (info.st_mode & 022) != 0;
        int dir_ok = S_ISDIR(info.st_mode) && (!shared || (info.st_mode & S_ISVTX));
        if (!owner || !(dir_ok || (allow_links && S_ISLNK(info.st_mode)))) {
            say(bad, bad_size, "%s", path);
            return 0;
        }
        if (end >= length) {
            return 1;
        }
    }
}

static int read_file(const char *configured, unsigned uid, int optional, char *text, size_t *length, char *reason,
                     size_t size)
{
    const char *slash = strrchr(configured, '/');
    if (configured[0] != '/' || slash == NULL || slash[1] == '\0') {
        say(reason, size, "Use an absolute compartment configuration file path");
        return -1;
    }
    char directory[PATH_MAX];
    size_t dir_length = slash == configured ? 1 : (size_t)(slash - configured);
    if (dir_length >= sizeof directory) {
        say(reason, size, "Use an absolute compartment configuration file path");
        return -1;
    }
    memcpy(directory, configured, dir_length);
    directory[dir_length] = '\0';
    char bad[PATH_MAX];
    int chain = protected_chain(directory, uid, 1, bad, sizeof bad);
    char resolved[PATH_MAX];
    if (chain == 1 && realpath(directory, resolved) == NULL) {
        chain = -1;
    }
    if (chain == 1) {
        chain = protected_chain(resolved, uid, 0, bad, sizeof bad);
    }
    if (chain == -1) {
        if (optional) {
            *length = 0;
            return 1;
        }
        say(reason, size, "Could not read the compartment inventory: %s", directory);
        return -1;
    }
    if (chain == 0) {
        say(reason, size, "The compartment configuration directory %s must be protected against changes by other users", bad);
        return -1;
    }
    char file[PATH_MAX];
    if (snprintf(file, sizeof file, "%s%s%s", resolved, strcmp(resolved, "/") == 0 ? "" : "/", slash + 1) >= (int)sizeof file) {
        say(reason, size, "Use an absolute compartment configuration file path");
        return -1;
    }
    int fd = open(file, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0 && errno == ENOENT) {
        if (optional) {
            *length = 0;
            return 1;
        }
        say(reason, size, "Could not read the compartment inventory: %s", file);
        return -1;
    }
    struct stat info;
    if (fd < 0 || fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != uid || (info.st_mode & 022) != 0) {
        if (fd >= 0) {
            close(fd);
        }
        say(reason, size,
            "The compartment configuration at %s must be a regular file owned by the service user without group or other "
            "write permissions",
            file);
        return -1;
    }
    size_t used = 0;
    for (;;) {
        ssize_t got = read(fd, text + used, MAX_INVENTORY_BYTES + 1 - used);
        if (got < 0 && errno == EINTR) {
            continue;
        }
        if (got <= 0) {
            break;
        }
        used += (size_t)got;
        if (used > MAX_INVENTORY_BYTES) {
            break;
        }
    }
    close(fd);
    if (used > MAX_INVENTORY_BYTES) {
        say(reason, size, "Compartment configuration exceeds 1 MiB");
        return -1;
    }
    *length = used;
    return 0;
}

int rvd_inventory_read(unsigned uid, int require_file, rvd_inventory *out, char *reason, size_t size)
{
    char path[PATH_MAX];
    int explicit = 0;
    const char *configured = getenv("MYTOP_COMPARTMENTS_FILE");
    memset(out, 0, sizeof *out);
    if (configured != NULL) {
        explicit = 1;
        if (strlen(configured) >= sizeof path) {
            say(reason, size, "Use an absolute compartment configuration file path");
            return -1;
        }
        strcpy(path, configured);
    } else {
        char base[PATH_MAX - 32];
        if (absolute_env("XDG_CONFIG_HOME", base, sizeof base)) {
            snprintf(path, sizeof path, "%s/mytop/compartments.json", base);
        } else if (absolute_env("HOME", base, sizeof base)) {
            snprintf(path, sizeof path, "%s/.config/mytop/compartments.json", base);
        } else {
            say(reason, size, "Use an absolute compartment configuration file path");
            return -1;
        }
    }
    char *text = malloc(MAX_INVENTORY_BYTES + 2);
    if (text == NULL) {
        say(reason, size, "Could not read the compartment inventory");
        return -1;
    }
    size_t length = 0;
    int got = read_file(path, uid, explicit ? 0 : !require_file, text, &length, reason, size);
    if (got < 0 || got == 1) {
        free(text);
        return got < 0 ? -1 : 0; /* 1: no inventory yet, no workloads */
    }
    text[length] = '\0';
    int parsed = rvd_inventory_parse(text, length, out, reason, size);
    free(text);
    if (parsed != 0) {
        return -1;
    }
    if (uid == 0 && out->count > 0) {
        out->count = 0;
        say(reason, size, "Compartment runtimes require a non-root service user");
        return -1;
    }
    return 0;
}

typedef struct {
    char *buf;
    size_t capacity;
    int used;
} output;
static void put(output *out, const char *format, ...);
static void put_string(output *out, const char *text);

/* ----- editing the file (Kotlin updateInventory) ----- */

static int inventory_path(char *path, size_t size, int *explicit, char *reason, size_t reason_size)
{
    const char *configured = getenv("MYTOP_COMPARTMENTS_FILE");
    *explicit = configured != NULL;
    if (configured != NULL) {
        if (strlen(configured) >= size) {
            say(reason, reason_size, "Use an absolute compartment configuration file path");
            return -1;
        }
        strcpy(path, configured);
        return 0;
    }
    char base[PATH_MAX - 32];
    if (absolute_env("XDG_CONFIG_HOME", base, sizeof base)) {
        snprintf(path, size, "%s/mytop/compartments.json", base);
    } else if (absolute_env("HOME", base, sizeof base)) {
        snprintf(path, size, "%s/.config/mytop/compartments.json", base);
    } else {
        say(reason, reason_size, "Use an absolute compartment configuration file path");
        return -1;
    }
    return 0;
}

/* Kotlin trustedInventoryDirectory: 1 with the resolved directory, 0 when unprotected (named in bad), -1 when missing. */
static int trusted_directory(const char *directory, unsigned uid, char *resolved, char *bad, size_t bad_size)
{
    int chain = protected_chain(directory, uid, 1, bad, bad_size);
    if (chain == 1 && realpath(directory, resolved) == NULL) {
        return errno == ENOENT ? -1 : 0;
    }
    if (chain == 1) {
        chain = protected_chain(resolved, uid, 0, bad, bad_size);
    }
    return chain;
}

/* Kotlin createInventoryDirectory: makes the missing directories owner-only, checking each one. */
static int create_directory(const char *directory, unsigned uid, char *resolved, char *bad, size_t bad_size)
{
    int found = trusted_directory(directory, uid, resolved, bad, bad_size);
    if (found != -1) {
        return found;
    }
    char parent[PATH_MAX];
    snprintf(parent, sizeof parent, "%s", directory);
    char *slash = strrchr(parent, '/');
    if (slash == NULL || slash == parent) {
        return -1;
    }
    *slash = '\0';
    char resolved_parent[PATH_MAX];
    int made = create_directory(parent, uid, resolved_parent, bad, bad_size);
    if (made != 1) {
        return made;
    }
    char child[PATH_MAX];
    size_t lp = strlen(resolved_parent), lc = strlen(slash + 1);
    if (lp + 1 + lc >= sizeof child) {
        return -1;
    }
    memcpy(child, resolved_parent, lp);
    child[lp] = '/';
    memcpy(child + lp + 1, slash + 1, lc + 1);
    if (mkdir(child, 0700) != 0 && errno != EEXIST) {
        return -1;
    }
    return trusted_directory(child, uid, resolved, bad, bad_size);
}

static void put_inventory_json(output *out, const rvd_inventory *inventory)
{
    put(out, "[");
    for (size_t i = 0; i < inventory->count; i++) {
        const rvd_compartment *c = &inventory->entries[i];
        put(out, "%s{\"id\":", i ? "," : "");
        put_string(out, c->id);
        put(out, ",\"name\":");
        put_string(out, c->name);
        put(out, ",\"runtime\":{\"backend\":\"%s\",\"instanceId\":\"%s\"}", KINDS[c->kind], c->instance);
        if (c->guarantee_count > 0) {
            put(out, ",\"requiredGuarantees\":[");
            for (size_t g = 0; g < c->guarantee_count; g++) {
                put(out, "%s\"%s\"", g ? "," : "", GUARANTEES[c->guarantees[g]]);
            }
            put(out, "]");
        }
        if (c->group[0] != '\0') {
            put(out, ",\"group\":");
            put_string(out, c->group);
        }
        if (c->environment.present) {
            char fields[RVD_ENV_NOTES_BYTES * 6 + RVD_ENV_DESCRIPTION_BYTES * 6 + 1024];
            int n = rvd_environment_fields_json(&c->environment, fields, sizeof fields);
            if (n < 0) {
                out->used = -1;
                return;
            }
            put(out, ",\"environment\":%s", fields);
        }
        put(out, "}");
    }
    put(out, "]\n");
}

int rvd_inventory_update(unsigned uid, int create_default_directory, rvd_inventory_editor edit, void *context,
                         char *reason, size_t size)
{
    char path[PATH_MAX];
    int explicit;
    if (inventory_path(path, sizeof path, &explicit, reason, size) != 0) {
        return -1;
    }
    const char *slash = strrchr(path, '/');
    if (path[0] != '/' || slash == NULL || slash[1] == '\0') {
        say(reason, size, "Use an absolute compartment configuration file path");
        return -1;
    }
    char directory[PATH_MAX];
    size_t dir_length = slash == path ? 1 : (size_t)(slash - path);
    memcpy(directory, path, dir_length);
    directory[dir_length] = '\0';
    const char *name = slash + 1;
    char resolved[PATH_MAX], bad[PATH_MAX];
    int found = !explicit && create_default_directory ? create_directory(directory, uid, resolved, bad, sizeof bad)
                                                       : trusted_directory(directory, uid, resolved, bad, sizeof bad);
    if (found == -1) {
        say(reason, size, "No usable inventory directory at %s", directory);
        return -1;
    }
    if (found == 0) {
        say(reason, size, "The compartment configuration directory %s must be protected against changes by other users", bad);
        return -1;
    }
    struct stat info;
    if (lstat(resolved, &info) != 0 || info.st_uid != uid || (info.st_mode & 022) != 0) {
        say(reason, size, "The inventory directory %s must be owned by you without group or other write permissions", resolved);
        return -1;
    }
    char file[2 * PATH_MAX + 32], lock_path[2 * PATH_MAX + 32], temp[PATH_MAX + 32];
    const char *sep = strcmp(resolved, "/") == 0 ? "" : "/";
    if (strlen(resolved) + strlen(name) + 24 >= PATH_MAX) {
        say(reason, size, "Use an absolute compartment configuration file path");
        return -1;
    }
    snprintf(file, sizeof file, "%s%s%s", resolved, sep, name);
    snprintf(lock_path, sizeof lock_path, "%s%s.%s.lock", resolved, sep, name);
    memcpy(temp, file, strlen(resolved) + strlen(sep));
    strcpy(temp + strlen(resolved) + strlen(sep), ".inventory-XXXXXX.tmp");
    int lock = open(lock_path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (lock < 0 && errno == EEXIST) {
        lock = open(lock_path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
        if (lock >= 0 && (fstat(lock, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != uid || (info.st_mode & 022) != 0)) {
            close(lock);
            say(reason, size,
                "The compartment configuration at %s must be a regular file owned by the service user without group or "
                "other write permissions",
                lock_path);
            return -1;
        }
    }
    if (lock < 0) {
        say(reason, size, "Could not open the inventory lock at %s", lock_path);
        return -1;
    }
    struct flock hold = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    if (fcntl(lock, F_SETLK, &hold) != 0) {
        close(lock);
        say(reason, size, "Another command is updating the inventory. Try again.");
        return -1;
    }
    int result = -1;
    rvd_inventory *current = calloc(1, sizeof *current);
    char *text = malloc(MAX_INVENTORY_BYTES + 2);
    char *encoded = malloc(MAX_INVENTORY_BYTES * 4);
    if (current == NULL || text == NULL || encoded == NULL) {
        say(reason, size, "Could not update the compartment inventory");
        goto done;
    }
    size_t length = 0;
    int got = read_file(file, uid, 1, text, &length, reason, size);
    if (got < 0) {
        goto done;
    }
    if (got == 0) {
        text[length] = '\0';
        if (rvd_inventory_parse(text, length, current, reason, size) != 0) {
            goto done;
        }
    }
    if (edit(current, context, reason, size) != 0) {
        goto done;
    }
    output out = {encoded, MAX_INVENTORY_BYTES * 4, 0};
    put_inventory_json(&out, current);
    if (out.used < 0 || out.used > MAX_INVENTORY_BYTES) {
        say(reason, size, "Compartment configuration exceeds 1 MiB");
        goto done;
    }
    int fd = mkstemps(temp, 4);
    if (fd < 0) {
        say(reason, size, "Could not write the compartment inventory in %s", resolved);
        goto done;
    }
    size_t written = 0;
    while (written < (size_t)out.used) {
        ssize_t n = write(fd, encoded + written, (size_t)out.used - written);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            break;
        }
        written += (size_t)n;
    }
    int ok = written == (size_t)out.used && fchmod(fd, 0600) == 0 && fsync(fd) == 0;
    ok = close(fd) == 0 && ok;
    if (!ok || rename(temp, file) != 0) {
        unlink(temp);
        say(reason, size, "Could not write the compartment inventory in %s", resolved);
        goto done;
    }
    result = 0;
done:
    free(current);
    free(text);
    free(encoded);
    close(lock); /* closing releases the lock */
    return result;
}

/* ----- the checks the Kotlin client made on its arguments ----- */

int rvd_inventory_valid_id(const char *text)
{
    return valid_id(text);
}

int rvd_inventory_runtime(const char *backend, const char *instance, rvd_kind *kind, char *reason, size_t size)
{
    int index = pick(backend, KINDS, sizeof KINDS / sizeof KINDS[0]);
    if (index < 0) {
        say(reason, size, "Use ROOTLESS_PODMAN, LIBVIRT_QEMU_SESSION or LIBVIRT_QEMU_SYSTEM as the backend");
        return -1;
    }
    if (index == RVD_KIND_ROOTLESS_PODMAN || index == RVD_KIND_INTEGRATED_CONTAINER) {
        if (!valid_container_id(instance)) {
            say(reason, size, "Use a full Podman container ID");
            return -1;
        }
    } else if (!valid_uuid(instance)) {
        say(reason, size, "Use a canonical lowercase libvirt domain UUID");
        return -1;
    }
    *kind = (rvd_kind)index;
    return 0;
}

int rvd_inventory_valid_name(const char *text)
{
    return strlen(text) < sizeof(((rvd_compartment *)0)->name) && valid_name(text);
}

int rvd_inventory_read_present(unsigned uid, rvd_inventory *out, char *reason, size_t size)
{
    char path[PATH_MAX];
    int explicit;
    memset(out, 0, sizeof *out);
    if (inventory_path(path, sizeof path, &explicit, reason, size) != 0) {
        return -1;
    }
    char *text = malloc(MAX_INVENTORY_BYTES + 2);
    if (text == NULL) {
        say(reason, size, "Could not read the compartment inventory");
        return -1;
    }
    size_t length = 0;
    int got = read_file(path, uid, 1, text, &length, reason, size);
    if (got != 0) {
        free(text);
        return got < 0 ? -1 : 0;
    }
    text[length] = '\0';
    int parsed = rvd_inventory_parse(text, length, out, reason, size);
    free(text);
    return parsed;
}

/* ----- the daemon's copy, and its replies ----- */

static rvd_inventory current;
static unsigned long generation;

const rvd_inventory *rvd_inventory_current(void)
{
    return &current;
}

unsigned long rvd_inventory_generation(void)
{
    return generation;
}

int rvd_inventory_load(unsigned uid, char *reason, size_t size)
{
    static rvd_inventory loaded;
    if (rvd_inventory_read(uid, 0, &loaded, reason, size) != 0) {
        return -1;
    }
    current = loaded;
    generation++;
    return 0;
}

const rvd_compartment *rvd_inventory_find(const char *id, int protocol)
{
    for (size_t i = 0; i < current.count; i++) {
        if (strcmp(current.entries[i].id, id) == 0) {
            return rvd_kind_min_protocol(current.entries[i].kind) <= protocol ? &current.entries[i] : NULL;
        }
    }
    return NULL;
}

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
    put(out, "\"");
}

static void put_entries(output *out, const rvd_inventory *inventory, int protocol)
{
    put(out, "[");
    const char *separator = "";
    for (size_t i = 0; i < inventory->count; i++) {
        const rvd_compartment *c = &inventory->entries[i];
        if (rvd_kind_min_protocol(c->kind) > protocol) {
            continue; /* never shown as another kind: left out */
        }
        put(out, "%s{\"id\":", separator);
        put_string(out, c->id);
        put(out, ",\"name\":");
        put_string(out, c->name);
        put(out, ",\"runtime\":{\"backend\":\"%s\",\"instanceId\":\"%s\"},\"requiredGuarantees\":[", KINDS[c->kind],
            c->instance);
        for (size_t g = 0; g < c->guarantee_count; g++) {
            put(out, "%s\"%s\"", g ? "," : "", GUARANTEES[c->guarantees[g]]);
        }
        put(out, "]");
        if (c->group[0] != '\0' && protocol >= 2) {
            put(out, ",\"group\":\"%s\"", c->group);
        }
        put(out, "}");
        separator = ",";
    }
    put(out, "]");
}

int rvd_inventory_render(const rvd_inventory *inventory, int protocol, char *buf, size_t capacity)
{
    output out = {buf, capacity, 0};
    put_entries(&out, inventory, protocol);
    return out.used;
}

int rvd_inventory_reload(unsigned uid, int protocol, char *buf, size_t capacity)
{
    static rvd_inventory loaded;
    char reason[PATH_MAX + 160];
    output out = {buf, capacity, 0};
    if (rvd_inventory_read(uid, current.count > 0, &loaded, reason, sizeof reason) != 0) {
        put(&out, "{\"type\":\"rejected\",\"reason\":");
        put_string(&out, reason);
        put(&out, "}");
        return out.used;
    }
    current = loaded;
    generation++;
    put(&out, "{\"type\":\"reloaded\",\"compartments\":");
    put_entries(&out, &current, protocol);
    put(&out, "}");
    return out.used;
}
