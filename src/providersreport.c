#define _GNU_SOURCE

#include "rvd_hostinfo.h"
#include "rvd_inventory.h"
#include "rvd_observe.h"
#include "rvd_providers.h"

#include <json-c/json.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* The `providers` report, as the Kotlin ProvidersReport.kt built it: one record per provider, equal rank, sorted by
 * display name. Read only: it asks Podman and Distrobox for their versions, lists Distrobox boxes once, reads the host
 * report and asks libvirt, as this user, whether qemu:///system opens. */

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
    for (const char *p = text; *p != '\0' && out->used >= 0; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\') {
            put(out, "\\%c", c);
        } else if (c == '\n') {
            put(out, "\\n");
        } else if (c == '\t') {
            put(out, "\\t");
        } else if (c < 0x20) {
            put(out, "\\u%04x", c);
        } else {
            put(out, "%c", c);
        }
    }
    put(out, "\"");
}

static void put_nullable(output *out, const char *text)
{
    if (text != NULL) {
        put_string(out, text);
    } else {
        put(out, "null");
    }
}

/* Copies `text` into `out`, cut to fit. */
static void copy_text(char *out, size_t size, const char *text)
{
    size_t n = strlen(text);
    if (n >= size) {
        n = size - 1;
    }
    memcpy(out, text, n);
    out[n] = '\0';
}

static int exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

static char *read_text(const char *path)
{
    FILE *f = fopen(path, "re");
    if (f == NULL) {
        return NULL;
    }
    char *text = malloc(64 * 1024 + 1);
    size_t n = text ? fread(text, 1, 64 * 1024, f) : 0;
    fclose(f);
    if (text != NULL) {
        text[n] = '\0';
    }
    return text;
}

static void install_command(char *buf, size_t size, const char *packages)
{
    if (exists("/run/ostree-booted")) {
        snprintf(buf, size, "rpm-ostree install %s (then restart)", packages);
    } else {
        snprintf(buf, size, "sudo dnf install %s", packages);
    }
}

/* ----- one record ----- */

#define MAX_LINES 8

typedef struct {
    const char *id;
    const char *name;
    const char *family;
    const char *status;
    char version[128];
    int has_version;
    const char *backing;
    const char *isolation;
    const char *capabilities[16];
    size_t capability_count;
    char evidence[MAX_LINES][700];
    size_t evidence_count;
    int environments;
    char reason[900];
    int has_reason;
    char setup[256];
    int has_setup;
} record;

static void evidence_add(record *r, const char *format, ...)
{
    if (r->evidence_count >= MAX_LINES) {
        return;
    }
    va_list args;
    va_start(args, format);
    vsnprintf(r->evidence[r->evidence_count++], sizeof r->evidence[0], format, args);
    va_end(args);
}

static void reason(record *r, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    vsnprintf(r->reason, sizeof r->reason, format, args);
    va_end(args);
    r->has_reason = 1;
}

static void setup(record *r, const char *packages)
{
    install_command(r->setup, sizeof r->setup, packages);
    r->has_setup = 1;
}

static void put_record(output *out, const record *r)
{
    put(out, "{\"id\":\"%s\",\"name\":\"%s\",\"family\":\"%s\",\"status\":\"%s\",\"version\":", r->id, r->name, r->family,
        r->status);
    put_nullable(out, r->has_version ? r->version : NULL);
    put(out, ",\"backing\":");
    put_nullable(out, r->backing);
    put(out, ",\"isolation\":\"%s\",\"capabilities\":[", r->isolation);
    for (size_t i = 0; i < r->capability_count; i++) {
        put(out, "%s", i ? "," : "");
        put_string(out, r->capabilities[i]);
    }
    put(out, "],\"evidence\":[");
    for (size_t i = 0; i < r->evidence_count; i++) {
        put(out, "%s", i ? "," : "");
        put_string(out, r->evidence[i]);
    }
    put(out, "],\"environments\":%d,\"reason\":", r->environments);
    put_nullable(out, r->has_reason ? r->reason : NULL);
    put(out, ",\"setup\":");
    put_nullable(out, r->has_setup ? r->setup : NULL);
    put(out, "}");
}

/* ----- provider queries: ten seconds, 64 KiB, never a remote engine ----- */

static void trim(char *text)
{
    char *start = text;
    while (*start == ' ' || *start == '\t' || *start == '\r' || *start == '\n') {
        start++;
    }
    size_t n = strlen(start);
    while (n > 0 && (start[n - 1] == ' ' || start[n - 1] == '\t' || start[n - 1] == '\r' || start[n - 1] == '\n')) {
        n--;
    }
    memmove(text, start, n);
    text[n] = '\0';
}

/* Returns 1 when the command answered (exit 0), with its first non-empty line in `line` (or "" for none). */
static int first_line(char *const argv[], char *line, size_t size, char **all)
{
    static char text[64 * 1024 + 1];
    size_t length = 0;
    int code = -1;
    line[0] = '\0';
    if (rvd_run(argv, 10000, text, sizeof text - 1, &length, &code) != RVD_RUN_OK || code != 0) {
        return 0;
    }
    text[length] = '\0';
    if (all != NULL) {
        *all = text;
    }
    for (char *p = text; *p;) {
        size_t n = strcspn(p, "\n");
        char copy[512];
        snprintf(copy, sizeof copy, "%.*s", (int)(n < sizeof copy ? n : sizeof copy - 1), p);
        trim(copy);
        if (copy[0] != '\0') {
            copy_text(line, size, copy);
            return 1;
        }
        p += n + (p[n] == '\n');
    }
    return 1;
}

static int container_id(const char *text)
{
    return strlen(text) == 64 && strspn(text, "0123456789abcdef") == 64;
}

/* Kotlin distroboxContainerIds: every Podman container labelled manager=distrobox, or -1 when Podman could not be asked. */
static int distrobox_boxes(char ids[][65], int max)
{
    static char text[64 * 1024 + 1];
    char *argv[] = {"/usr/bin/podman", "--remote=false", "container", "ps", "--all", "--no-trunc", "--filter",
                    "label=manager=distrobox", "--format", "{{.ID}}", NULL};
    size_t length = 0;
    int code = -1;
    if (rvd_run(argv, 10000, text, sizeof text - 1, &length, &code) != RVD_RUN_OK || code != 0) {
        return -1;
    }
    text[length] = '\0';
    int count = 0;
    for (char *p = text; *p && count < max;) {
        size_t n = strcspn(p, "\n");
        char id[128];
        snprintf(id, sizeof id, "%.*s", (int)(n < sizeof id ? n : sizeof id - 1), p);
        trim(id);
        int repeat = 0;
        for (int i = 0; i < count; i++) {
            repeat |= strcmp(ids[i], id) == 0;
        }
        if (container_id(id) && !repeat) {
            snprintf(ids[count++], 65, "%s", id);
        }
        p += n + (p[n] == '\n');
    }
    return count;
}

/* ----- Distrobox's engine (Kotlin distroboxEngine and parseDistroboxContainerManager) ----- */

/* One config line: container_manager = "x" | 'x' | x, then an optional comment. Returns 1 with the value. */
static int manager_line(const char *line, char *value, size_t size)
{
    const char *p = line;
    if (strncmp(p, "container_manager", 17) != 0) {
        return 0;
    }
    p += 17;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (*p != '=') {
        return 0;
    }
    p++;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    const char *start, *end;
    if (*p == '"' || *p == '\'') {
        char quote = *p++;
        start = p;
        end = strchr(p, quote);
        if (end == NULL) {
            return 0;
        }
        p = end + 1;
    } else {
        start = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '#' && *p != ';' && *p != '\r' && *p != '\f' && *p != '\v') {
            p++;
        }
        end = p;
    }
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (*p != '\0' && *p != '#') {
        return 0;
    }
    snprintf(value, size, "%.*s", (int)(end - start), start);
    return 1;
}

static int config_manager(const char *path, char *value, size_t size)
{
    char *text = read_text(path);
    if (text == NULL) {
        return 0;
    }
    int found = 0;
    for (char *p = text; *p;) {
        size_t n = strcspn(p, "\n");
        char line[1024];
        snprintf(line, sizeof line, "%.*s", (int)(n < sizeof line ? n : sizeof line - 1), p);
        trim(line);
        char candidate[256];
        if (line[0] != '#' && manager_line(line, candidate, sizeof candidate)) {
            snprintf(value, size, "%s", candidate);
            found = 1;
        }
        p += n + (p[n] == '\n');
    }
    free(text);
    if (found) {
        trim(value);
        found = value[0] != '\0';
    }
    return found;
}

typedef rvd_distrobox_engine distrobox_engine;

static void find_engine(distrobox_engine *e);

void rvd_find_distrobox_engine(rvd_distrobox_engine *engine)
{
    find_engine(engine);
}

static void find_engine(distrobox_engine *e)
{
    memset(e, 0, sizeof *e);
    snprintf(e->source, sizeof e->source, "autodetected");
    char home[512] = "", config_home[600] = "";
    const char *h = getenv("HOME");
    if (h != NULL && h[0] == '/') {
        size_t n = strlen(h);
        while (n > 0 && h[n - 1] == '/') {
            n--;
        }
        snprintf(home, sizeof home, "%.*s", (int)n, h);
    }
    const char *x = getenv("XDG_CONFIG_HOME");
    if (x != NULL && x[0] == '/') {
        size_t n = strlen(x);
        while (n > 0 && x[n - 1] == '/') {
            n--;
        }
        snprintf(config_home, sizeof config_home, "%.*s", (int)n, x);
    } else if (h != NULL && h[0] == '/') {
        snprintf(config_home, sizeof config_home, "%s/.config", home);
    }
    char files[5][700];
    int count = 0;
    snprintf(files[count++], sizeof files[0], "/usr/share/distrobox/distrobox.conf");
    snprintf(files[count++], sizeof files[0], "/usr/etc/distrobox/distrobox.conf");
    snprintf(files[count++], sizeof files[0], "/etc/distrobox/distrobox.conf");
    if (config_home[0]) {
        snprintf(files[count++], sizeof files[0], "%s/distrobox/distrobox.conf", config_home);
    }
    if (h != NULL && h[0] == '/') {
        snprintf(files[count++], sizeof files[0], "%s/.distroboxrc", home);
    }
    char manager[256] = "";
    for (int i = 0; i < count; i++) {
        char value[256];
        if (!config_manager(files[i], value, sizeof value)) {
            continue;
        }
        if (strcmp(value, "autodetect") != 0) {
            snprintf(manager, sizeof manager, "%s", value);
            copy_text(e->source, sizeof e->source, files[i]);
        } else {
            manager[0] = '\0';
            snprintf(e->source, sizeof e->source, "autodetected");
        }
    }
    const char *env = getenv("DBX_CONTAINER_MANAGER");
    if (env != NULL) {
        char value[256];
        snprintf(value, sizeof value, "%s", env);
        trim(value);
        if (value[0] != '\0') {
            if (strcmp(value, "autodetect") == 0) {
                manager[0] = '\0';
                snprintf(e->source, sizeof e->source, "autodetected");
            } else {
                snprintf(manager, sizeof manager, "%s", value);
                snprintf(e->source, sizeof e->source, "DBX_CONTAINER_MANAGER");
            }
        }
    }
    if (manager[0] == '\0') {
        static const char *const tools[] = {"podman", "podman-launcher", "docker", "lilipod"};
        for (size_t t = 0; t < 4 && manager[0] == '\0'; t++) {
            char a[64], b[64];
            snprintf(a, sizeof a, "/usr/bin/%s", tools[t]);
            snprintf(b, sizeof b, "/usr/local/bin/%s", tools[t]);
            if (exists(a) || exists(b)) {
                snprintf(manager, sizeof manager, "%s", tools[t]);
            }
        }
    }
    e->rootless = strpbrk(manager, " \t\n\r\f\v") == NULL;
    const char *word = strrchr(manager, ' ');
    word = word ? word + 1 : manager;
    const char *slash = strrchr(word, '/');
    snprintf(e->manager, sizeof e->manager, "%s", slash ? slash + 1 : word);
}

/* `distrobox version` prints `distrobox: 1.8.1.2`. */
static int distrobox_version(const char *output_text, char *version, size_t size)
{
    for (const char *p = output_text; *p;) {
        size_t n = strcspn(p, "\n");
        char line[512];
        snprintf(line, sizeof line, "%.*s", (int)(n < sizeof line ? n : sizeof line - 1), p);
        trim(line);
        p += n + (p[n] == '\n');
        /* the first [0-9]+(\.[0-9]+){1,3} in the line */
        for (const char *s = line; *s; s++) {
            if (*s < '0' || *s > '9' || (s > line && s[-1] >= '0' && s[-1] <= '9')) {
                continue;
            }
            const char *q = s;
            while (*q >= '0' && *q <= '9') {
                q++;
            }
            int groups = 0;
            const char *end = q;
            while (groups < 3 && *end == '.' && end[1] >= '0' && end[1] <= '9') {
                end++;
                while (*end >= '0' && *end <= '9') {
                    end++;
                }
                groups++;
            }
            if (groups >= 1) {
                if (strncmp(line, "distrobox", 9) == 0 || (line[0] >= '0' && line[0] <= '9')) {
                    snprintf(version, size, "%.*s", (int)(end - s), s);
                    return 1;
                }
                break;
            }
        }
    }
    return 0;
}

/* ----- the host report, read back ----- */

typedef struct {
    json_object *root;
    json_object *evidence;
    json_object *tools;
} host_report;

static json_object *field(json_object *object, const char *name)
{
    json_object *value = NULL;
    if (object != NULL && json_object_is_type(object, json_type_object)) {
        json_object_object_get_ex(object, name, &value);
    }
    return value;
}

static const char *text_of(json_object *value)
{
    return value != NULL && json_object_is_type(value, json_type_string) ? json_object_get_string(value) : NULL;
}

static json_object *capability(const host_report *h, const char *name)
{
    for (size_t i = 0; h->evidence && i < json_object_array_length(h->evidence); i++) {
        json_object *e = json_object_array_get_idx(h->evidence, i);
        const char *c = text_of(field(e, "capability"));
        if (c != NULL && strcmp(c, name) == 0) {
            return e;
        }
    }
    return NULL;
}

static int capability_is(const host_report *h, const char *name, const char *status)
{
    json_object *e = capability(h, name);
    const char *s = e ? text_of(field(e, "status")) : NULL;
    return s != NULL && strcmp(s, status) == 0;
}

static const char *detail_of(json_object *e)
{
    return e ? text_of(field(e, "detail")) : NULL;
}

/* The first of QEMU_IMG and LIBVIRT_PYTHON that is not available, or NULL. */
static json_object *missing_vm_tool(const host_report *h)
{
    for (size_t i = 0; h->tools && i < json_object_array_length(h->tools); i++) {
        json_object *t = json_object_array_get_idx(h->tools, i);
        const char *id = text_of(field(t, "id")), *status = text_of(field(t, "status"));
        if (id != NULL && (strcmp(id, "QEMU_IMG") == 0 || strcmp(id, "LIBVIRT_PYTHON") == 0) &&
            (status == NULL || strcmp(status, "AVAILABLE") != 0)) {
            return t;
        }
    }
    return NULL;
}

/* ----- the records ----- */

static void distrobox_record(record *r, int podman, int boxes, int enrolled)
{
    *r = (record){.id = "distrobox", .name = "Distrobox", .family = "CONTAINER", .status = "AVAILABLE",
                  .isolation = "Integrated", .environments = enrolled};
    char found[4200];
    const char *binary = rvd_find_distrobox(found, sizeof found);
    if (binary == NULL) {
        char candidates[1200] = "/usr/bin/distrobox, /usr/local/bin/distrobox";
        const char *home = getenv("HOME");
        if (home != NULL && home[0] == '/' && strstr(home, "..") == NULL) {
            size_t n = strlen(home);
            while (n > 0 && home[n - 1] == '/') {
                n--;
            }
            snprintf(candidates + strlen(candidates), sizeof candidates - strlen(candidates), ", %.*s/.local/bin/distrobox",
                     (int)n, home);
        }
        r->status = "NOT_INSTALLED";
        evidence_add(r, "No distrobox program in %s", candidates);
        reason(r, "Distrobox is not installed.");
        setup(r, "distrobox");
        return;
    }
    distrobox_engine engine;
    find_engine(&engine);
    evidence_add(r, "Found %s", binary);
    evidence_add(r, "Container engine: %s (%s)", engine.manager[0] ? engine.manager : "none found", engine.source);
    static char backing[256];
    if (engine.manager[0] == '\0') {
        r->status = "NOT_INSTALLED";
        reason(r, "Distrobox is installed but no container engine is. It needs Podman here.");
        setup(r, "podman");
        return;
    }
    if (strcmp(engine.manager, "podman") != 0 || !engine.rootless) {
        snprintf(backing, sizeof backing, "%s", engine.manager);
        r->status = "UNSUPPORTED_HERE";
        r->backing = backing;
        reason(r, "Distrobox uses %s here. This service manages rootless Podman only, so those boxes cannot be listed or "
                  "started from here.",
               engine.manager);
        return;
    }
    r->backing = "podman";
    if (!podman) {
        r->status = "NOT_INSTALLED";
        reason(r, "Distrobox is set to use Podman, which is not installed.");
        setup(r, "podman");
        return;
    }
    char line[256], version[64];
    char *all = NULL;
    char *argv[] = {(char *)binary, "version", NULL};
    if (!first_line(argv, line, sizeof line, &all)) {
        evidence_add(r, "distrobox version did not answer");
        r->status = "UNREACHABLE";
        reason(r, "Distrobox is installed but did not answer. Try it in a terminal to see why.");
        return;
    }
    int has_version = line[0] && distrobox_version(line, version, sizeof version);
    evidence_add(r, "distrobox version: %s", has_version ? version : line[0] ? line : "not reported");
    if (boxes < 0) {
        r->status = "UNREACHABLE";
        reason(r, "Podman could not list Distrobox boxes. Check rootless Podman and refresh providers.");
        return;
    }
    evidence_add(r, "%d boxes found, %d in the list", boxes, enrolled);
    if (has_version) {
        snprintf(r->version, sizeof r->version, "%s", version);
        r->has_version = 1;
    }
    static const char *const caps[] = {"Create", "Delete", "Start and stop", "Terminal", "Upgrade",
                                       "Export and remove menu applications"};
    for (size_t i = 0; i < 6; i++) {
        r->capabilities[r->capability_count++] = caps[i];
    }
}

static void podman_user_record(record *r, int podman, int count)
{
    *r = (record){.id = "podman-user", .name = "Podman (you)", .family = "CONTAINER", .status = "AVAILABLE",
                  .isolation = "Contained", .environments = count};
    if (!podman) {
        r->status = "NOT_INSTALLED";
        evidence_add(r, "No /usr/bin/podman");
        reason(r, "Podman is not installed.");
        setup(r, "podman");
        return;
    }
    char line[128];
    char *argv[] = {"/usr/bin/podman", "--remote=false", "version", "--format", "{{.Client.Version}}", NULL};
    if (!first_line(argv, line, sizeof line, NULL)) {
        r->status = "UNREACHABLE";
        evidence_add(r, "Found /usr/bin/podman");
        evidence_add(r, "podman version did not answer");
        reason(r, "Podman is installed but did not answer for your user.");
        return;
    }
    if (line[0]) {
        snprintf(r->version, sizeof r->version, "%s", line);
        r->has_version = 1;
    }
    evidence_add(r, "Found /usr/bin/podman");
    evidence_add(r, "podman version: %s", line[0] ? line : "not reported");
    static const char *const caps[] = {"Create", "Delete", "Start and stop", "Pause", "Terminal",
                                       "Share chosen folders, display, sound and devices"};
    for (size_t i = 0; i < 6; i++) {
        r->capabilities[r->capability_count++] = caps[i];
    }
}

static void libvirt_session_record(record *r, const host_report *h, int count)
{
    *r = (record){.id = "libvirt-session", .name = "libvirt (session)", .family = "VM", .status = "AVAILABLE",
                  .isolation = "Separate computer", .environments = count};
    json_object *session = capability(h, "LIBVIRT_SESSION"), *qemu = capability(h, "QEMU_SYSTEM");
    if (detail_of(session)) {
        evidence_add(r, "%s", detail_of(session));
    }
    if (detail_of(qemu)) {
        evidence_add(r, "%s", detail_of(qemu));
    }
    /* libvirt starts its user daemon on first use, so "installed, no socket yet" counts as available. */
    int installed = capability_is(h, "LIBVIRT_SESSION", "AVAILABLE") || capability_is(h, "LIBVIRT_SESSION", "UNKNOWN");
    if (!installed || !capability_is(h, "QEMU_SYSTEM", "AVAILABLE")) {
        r->status = "NOT_INSTALLED";
        reason(r, "%s", installed ? "No QEMU system emulator is installed." : "libvirt is not installed.");
        setup(r, "libvirt-daemon-kvm qemu-kvm python3-libvirt");
        return;
    }
    json_object *tool = missing_vm_tool(h);
    if (tool != NULL) {
        const char *status = text_of(field(tool, "status"));
        int unknown = status != NULL && strcmp(status, "UNKNOWN") == 0;
        r->status = unknown ? "UNREACHABLE" : "NOT_INSTALLED";
        reason(r, "%s", text_of(field(tool, "detail")) ? text_of(field(tool, "detail")) : "");
        if (!unknown) {
            setup(r, "qemu-img python3-libvirt");
        }
        return;
    }
    static const char *const base[] = {"Create", "Start and stop", "Pause", "Console", "Display"};
    for (size_t i = 0; i < 5; i++) {
        r->capabilities[r->capability_count++] = base[i];
    }
    static const char *const words[][2] = {
        {"KVM_DEVICE", "KVM acceleration"},
        {"OVMF_UEFI", "UEFI firmware"},
        {"OVMF_SECURE_BOOT", "Secure boot"},
        {"SWTPM", "TPM"},
        {"VIRTIOFS", "Shared folders (virtiofs)"},
        {"VIRTIOFS_TRANSLATE_IDS", "System shared-folder ID translation"},
        {"VIRTIOFS_READONLY", "Read-only shared folders"},
        {"SPICE", "SPICE display"},
        {"VNC", "VNC display"},
        {"USB_REDIRECT", "USB redirection"},
    };
    for (size_t i = 0; i < sizeof words / sizeof words[0] && r->capability_count < 16; i++) {
        if (capability_is(h, words[i][0], "AVAILABLE")) {
            r->capabilities[r->capability_count++] = words[i][1];
        }
    }
}

static void libvirt_system_record(record *r, const host_report *h, int count)
{
    *r = (record){.id = "libvirt-system", .name = "libvirt (system)", .family = "VM", .status = "UNSUPPORTED_HERE",
                  .isolation = "Separate computer", .environments = count};
    json_object *socket = capability(h, "LIBVIRT_SYSTEM");
    if (detail_of(socket)) {
        evidence_add(r, "%s", detail_of(socket));
    }
    json_object *tool = missing_vm_tool(h);
    if (tool != NULL) {
        const char *status = text_of(field(tool, "status"));
        r->status = status != NULL && strcmp(status, "UNKNOWN") == 0 ? "UNREACHABLE" : "NOT_INSTALLED";
        reason(r, "%s", text_of(field(tool, "detail")) ? text_of(field(tool, "detail")) : "");
        return;
    }
    const char *detail = detail_of(socket);
    if (detail != NULL && strncmp(detail, "No qemu:///system socket", 24) == 0) {
        r->status = "NOT_INSTALLED";
        reason(r, "libvirt's system daemon is not running or not installed: there is no socket under /run/libvirt.");
        snprintf(r->setup, sizeof r->setup, "sudo dnf install libvirt-daemon-kvm qemu-kvm python3-libvirt (then enable the "
                                            "libvirt socket)");
        r->has_setup = 1;
        return;
    }
    size_t capacity = 512 * 1024;
    char *answer = NULL;
    int length = -1;
    for (; capacity <= 8 * 1024 * 1024 && length < 0; capacity *= 2) {
        free(answer);
        answer = malloc(capacity);
        length = answer ? rvd_libvirt_capabilities_reply(1, answer, capacity) : -1;
        if (answer == NULL) {
            break;
        }
    }
    json_object *reply = length >= 0 ? json_tokener_parse(answer) : NULL;
    free(answer);
    const char *type = text_of(field(reply, "type"));
    if (type != NULL && strcmp(type, "report") == 0) {
        json_object *report = field(reply, "report");
        json_object *guests = field(report, "guests");
        r->status = "AVAILABLE";
        evidence_add(r, "libvirt let this user open qemu:///system and listed %zu guest architecture(s)",
                     guests && json_object_is_type(guests, json_type_array) ? json_object_array_length(guests) : (size_t)0);
        static const char *const base[] = {"Create", "Start and stop", "Pause", "Console", "Display"};
        for (size_t i = 0; i < 5; i++) {
            r->capabilities[r->capability_count++] = base[i];
        }
    } else {
        r->status = "UNREACHABLE";
        const char *why = text_of(field(reply, "reason"));
        reason(r, "%s", why ? why : "libvirt returned capabilities that could not be read");
    }
    json_object_put(reply);
}

static void podman_system_record(record *r)
{
    *r = (record){.id = "podman-system", .name = "Podman (system)", .family = "CONTAINER", .status = "UNSUPPORTED_HERE",
                  .isolation = "Contained"};
    evidence_add(r, "%s", exists("/run/podman/podman.sock") ? "/run/podman/podman.sock exists"
                                                            : "No system Podman socket at /run/podman/podman.sock");
    reason(r, "This environment service runs as you. System-wide providers come with the system service (tracker #1001).");
}

/* Its working buffers are shared, so one report at a time. */
static pthread_mutex_t report_lock = PTHREAD_MUTEX_INITIALIZER;

static int providers_reply_locked(char *buf, size_t capacity);

int rvd_providers_reply(char *buf, size_t capacity)
{
    pthread_mutex_lock(&report_lock);
    int length = providers_reply_locked(buf, capacity);
    pthread_mutex_unlock(&report_lock);
    return length;
}

static int providers_reply_locked(char *buf, size_t capacity)
{
    output out = {buf, capacity, 0};
    size_t host_capacity = 256 * 1024;
    char *host_text = NULL;
    int host_length = -1;
    for (; host_capacity <= 8 * 1024 * 1024 && host_length < 0; host_capacity *= 2) {
        free(host_text);
        host_text = malloc(host_capacity);
        if (host_text == NULL) {
            break;
        }
        host_length = rvd_host_capabilities_reply(host_text, host_capacity);
    }
    host_report h = {NULL, NULL, NULL};
    h.root = host_length >= 0 ? json_tokener_parse(host_text) : NULL;
    free(host_text);
    json_object *report = field(h.root, "report");
    h.evidence = field(report, "evidence");
    h.tools = field(report, "tools");
    if (h.evidence == NULL || !json_object_is_type(h.evidence, json_type_array)) {
        json_object_put(h.root);
        put(&out, "{\"type\":\"unavailable\",\"reason\":\"The provider probe failed\"}");
        return out.used;
    }
    if (h.tools != NULL && !json_object_is_type(h.tools, json_type_array)) {
        h.tools = NULL;
    }

    int podman = exists("/usr/bin/podman");
    static char boxes[RVD_INVENTORY_MAX * 8][65];
    int box_count = podman ? distrobox_boxes(boxes, RVD_INVENTORY_MAX * 8) : -1;
    const rvd_inventory *inventory = rvd_inventory_current();
    int podman_family = 0, enrolled_boxes = 0, sessions = 0, systems = 0;
    for (size_t i = 0; inventory && i < inventory->count; i++) {
        const rvd_compartment *c = &inventory->entries[i];
        if (c->kind == RVD_KIND_ROOTLESS_PODMAN || c->kind == RVD_KIND_INTEGRATED_CONTAINER) {
            podman_family++;
        }
        if (c->kind == RVD_KIND_INTEGRATED_CONTAINER) {
            for (int b = 0; b < box_count; b++) {
                if (strcmp(boxes[b], c->instance) == 0) {
                    enrolled_boxes++;
                    break;
                }
            }
        }
        sessions += c->kind == RVD_KIND_LIBVIRT_QEMU_SESSION;
        systems += c->kind == RVD_KIND_LIBVIRT_QEMU_SYSTEM;
    }
    static record records[5];
    /* sorted by display name, lower-cased: Distrobox, libvirt (session), libvirt (system), Podman (system), Podman (you) */
    distrobox_record(&records[0], podman, box_count, enrolled_boxes);
    libvirt_session_record(&records[1], &h, sessions);
    libvirt_system_record(&records[2], &h, systems);
    podman_system_record(&records[3]);
    podman_user_record(&records[4], podman, podman_family - enrolled_boxes);
    put(&out, "{\"type\":\"report\",\"providers\":[");
    for (size_t i = 0; i < 5; i++) {
        put(&out, "%s", i ? "," : "");
        put_record(&out, &records[i]);
    }
    put(&out, "]}");
    json_object_put(h.root);
    return out.used;
}
