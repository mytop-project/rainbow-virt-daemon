#define _GNU_SOURCE

#include "rvd_vmdefine.h"

#include "rvd_hostinfo.h"
#include "rvd_providers.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <limits.h>
#include <libvirt/libvirt.h>
#include <libvirt/virterror.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ----- text ----- */

typedef struct {
    char *data;
    size_t used, capacity;
    int failed;
} text;

static void add(text *t, const char *format, ...)
{
    if (t->failed) {
        return;
    }
    for (;;) {
        size_t left = t->capacity - t->used;
        va_list args;
        va_start(args, format);
        int n = vsnprintf(t->data ? t->data + t->used : NULL, t->data ? left : 0, format, args);
        va_end(args);
        if (n < 0) {
            t->failed = 1;
            return;
        }
        if (t->data != NULL && (size_t)n < left) {
            t->used += (size_t)n;
            return;
        }
        size_t capacity = t->capacity ? t->capacity : 4096;
        while (capacity < t->used + (size_t)n + 1) {
            capacity *= 2;
        }
        char *bigger = realloc(t->data, capacity);
        if (bigger == NULL) {
            t->failed = 1;
            return;
        }
        t->data = bigger;
        t->capacity = capacity;
    }
}

/* kotlinx.serialization's string escapes */
static void add_json(text *t, const char *s)
{
    add(t, "\"");
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
        case '"': add(t, "\\\""); break;
        case '\\': add(t, "\\\\"); break;
        case '\n': add(t, "\\n"); break;
        case '\r': add(t, "\\r"); break;
        case '\t': add(t, "\\t"); break;
        case '\b': add(t, "\\b"); break;
        case '\f': add(t, "\\f"); break;
        default:
            if (*p < 0x20) {
                add(t, "\\u%04x", *p);
            } else {
                add(t, "%c", *p);
            }
        }
    }
    add(t, "\"");
}

static void add_xml(text *t, const char *s)
{
    for (const char *p = s; *p; p++) {
        switch (*p) {
        case '&': add(t, "&amp;"); break;
        case '<': add(t, "&lt;"); break;
        case '>': add(t, "&gt;"); break;
        case '"': add(t, "&quot;"); break;
        case '\'': add(t, "&apos;"); break;
        default: add(t, "%c", *p);
        }
    }
}

/* A list of sentences, in order. */
typedef struct {
    char **items;
    size_t count;
    int failed;
} lines;

static void say(lines *l, const char *format, ...)
{
    char *item = NULL;
    va_list args;
    va_start(args, format);
    int n = vasprintf(&item, format, args);
    va_end(args);
    char **bigger = n < 0 ? NULL : realloc(l->items, (l->count + 1) * sizeof *l->items);
    if (bigger == NULL) {
        free(n < 0 ? NULL : item);
        l->failed = 1;
        return;
    }
    l->items = bigger;
    l->items[l->count++] = item;
}

static void lines_free(lines *l)
{
    for (size_t i = 0; i < l->count; i++) {
        free(l->items[i]);
    }
    free(l->items);
    memset(l, 0, sizeof *l);
}

/* ----- the spec (VmSpec.kt) ----- */

enum { GUEST_LINUX, GUEST_WINDOWS_11, GUEST_ANDROID, GUEST_OTHER };
enum { ARCH_X86_64, ARCH_AARCH64, ARCH_RISCV64, ARCH_PPC64LE, ARCH_S390X };
enum { FW_BIOS, FW_UEFI, FW_SECURE };
enum { BUS_VIRTIO, BUS_SATA, BUS_USB };
enum { HOME_NONE, HOME_READ_ONLY, HOME_READ_WRITE };
enum { NET_USER, NET_NONE, NET_BRIDGE };
enum { DISPLAY_SPICE, DISPLAY_VNC, DISPLAY_NONE };
enum { VIDEO_VIRTIO, VIDEO_VIRTIO_3D, VIDEO_QXL, VIDEO_VGA };
enum { PROV_NONE, PROV_CLOUD_INIT, PROV_IGNITION };

static const char *const GUESTS[] = {"LINUX", "WINDOWS_11", "ANDROID", "OTHER"};
static const char *const ARCHES[] = {"X86_64", "AARCH64", "RISCV64", "PPC64LE", "S390X"};
static const char *const ARCH_NAMES[] = {"x86_64", "aarch64", "riscv64", "ppc64le", "s390x"};
static const char *const ARCH_MACHINES[] = {"q35", "virt", "virt", "pseries", "s390-ccw-virtio"};
static const char *const FIRMWARES[] = {"BIOS", "UEFI", "UEFI_SECURE_BOOT"};
static const char *const BUSES[] = {"VIRTIO", "SATA", "USB"};
static const char *const BUS_NAMES[] = {"virtio", "sata", "usb"};
static const char *const FORMATS[] = {"QCOW2", "RAW"};
static const char *const FORMAT_NAMES[] = {"qcow2", "raw"};
static const char *const HOMES[] = {"NONE", "READ_ONLY", "READ_WRITE"};
static const char *const NETWORKS[] = {"USER", "NONE", "BRIDGE"};
static const char *const DISPLAYS[] = {"SPICE", "VNC", "NONE"};
static const char *const VIDEOS[] = {"VIRTIO", "VIRTIO_3D", "QXL", "VGA"};
static const char *const CONNECTIONS[] = {"SESSION", "SYSTEM"};
static const char *const ACCELERATIONS[] = {"KVM", "TCG"};

#define MAX_DISKS 18   /* 16 the spec may name, and the seed */
#define MAX_SHARES 17  /* 16 the spec may name, and the home folder */
#define MAX_USB 9
#define PATH_TEXT 4097

typedef struct {
    char path[PATH_TEXT];
    int raw, bus, cdrom, read_only;
    long long create_gib; /* -1 when the image exists */
    int boot_order;       /* 0 when none */
} vm_disk;

typedef struct {
    char host[PATH_TEXT];
    char tag[37];
    int read_only;
} vm_share;

typedef struct {
    char video[64];
    char usb[32];
} vm_camera;

typedef struct {
    char name[65];
    int system, guest, arch, tcg, firmware, tpm;
    char machine[65]; /* empty: the architecture's usual one */
    long long cpus, memory;
    vm_disk disks[MAX_DISKS];
    size_t disk_count;
    int provisioning;
    char seed[PATH_TEXT];
    int mount_home, mount_folders, install_agent;
    char ignition[PATH_TEXT];
    vm_share shares[MAX_SHARES];
    size_t share_count;
    int home, network;
    char bridge[16];
    int has_bridge;
    int display, video;
    char pipewire[PATH_TEXT]; /* empty: no sound device */
    int has_pipewire;
    long long pinning[256];
    size_t pinning_count;
    long long emulator[256];
    size_t emulator_count;
    int hugepages, iothreads, spice_audio, discard, microphone;
    char usb[MAX_USB][32];
    size_t usb_count;
    vm_camera cameras[MAX_USB];
    size_t camera_count;
} vm_spec;

static int match_chars(const char *s, size_t min, size_t max, int (*first)(int), int (*rest)(int))
{
    size_t n = strlen(s);
    if (n < min || n > max) {
        return 0;
    }
    for (size_t i = 0; i < n; i++) {
        if (!(i == 0 && first ? first((unsigned char)s[i]) : rest((unsigned char)s[i]))) {
            return 0;
        }
    }
    return 1;
}

static int alnum(int c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); }
static int alpha(int c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }
static int lower_alnum(int c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); }
static int name_char(int c) { return alnum(c) || c == '.' || c == '_' || c == '-'; }
static int machine_char(int c) { return lower_alnum(c) || c == '.' || c == '_' || c == '-'; }
static int tag_char(int c) { return alnum(c) || c == '_' || c == '-'; }

static int usb_node(const char *s)
{
    return strlen(s) == 20 && strncmp(s, "/dev/bus/usb/", 13) == 0 && isdigit((unsigned char)s[13]) &&
           isdigit((unsigned char)s[14]) && isdigit((unsigned char)s[15]) && s[16] == '/' &&
           isdigit((unsigned char)s[17]) && isdigit((unsigned char)s[18]) && isdigit((unsigned char)s[19]);
}

static int video_node(const char *s)
{
    if (strncmp(s, "/dev/video", 10) != 0 || s[10] == '\0') {
        return 0;
    }
    for (const char *p = s + 10; *p; p++) {
        if (!isdigit((unsigned char)*p)) {
            return 0;
        }
    }
    return 1;
}

/* Kotlin requireAbsolutePath: no ISO control character (C0, DEL or C1) and no .. segment. */
static int absolute_path(const char *path)
{
    size_t n = strlen(path);
    if (n == 0 || n > 4096 || path[0] != '/') {
        return 0;
    }
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20 || c == 0x7f || (c == 0xc2 && i + 1 < n && (unsigned char)path[i + 1] >= 0x80 &&
                                      (unsigned char)path[i + 1] <= 0x9f)) {
            return 0;
        }
    }
    for (size_t i = 0; i + 2 < n + 1; i++) {
        if (path[i] == '/' && path[i + 1] == '.' && path[i + 2] == '.' && (i + 3 == n || path[i + 3] == '/')) {
            return 0;
        }
    }
    return 1;
}

typedef struct {
    char *reason;
    size_t size;
} problem;

static int refuse(problem *p, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    vsnprintf(p->reason, p->size, format, args);
    va_end(args);
    return -1;
}

static int known_keys(json_object *o, const char *where, const char *const *keys, size_t count, problem *p)
{
    json_object_object_foreach(o, key, value)
    {
        (void)value;
        int known = 0;
        for (size_t i = 0; i < count; i++) {
            known |= strcmp(key, keys[i]) == 0;
        }
        if (!known) {
            return refuse(p, "The spec has an unknown field: %s%.200s", where, key);
        }
    }
    return 0;
}

static int get_string(json_object *o, const char *key, char *out, size_t size, int required, int nullable, int *present,
                      problem *p)
{
    json_object *v;
    if (present) {
        *present = 0;
    }
    if (!json_object_object_get_ex(o, key, &v)) {
        return required ? refuse(p, "The spec is missing its %s", key) : 0;
    }
    if (json_object_is_type(v, json_type_null) && nullable) {
        return 0;
    }
    if (!json_object_is_type(v, json_type_string) || (size_t)json_object_get_string_len(v) >= size ||
        strlen(json_object_get_string(v)) != (size_t)json_object_get_string_len(v)) {
        /* longer than any accepted value: let the checks below refuse it in their own words */
        if (json_object_is_type(v, json_type_string)) {
            snprintf(out, size, "%s", json_object_get_string(v));
            out[size - 2] = '\x01'; /* never a valid value */
            if (present) {
                *present = 1;
            }
            return 0;
        }
        return refuse(p, "The spec's %s must be text", key);
    }
    snprintf(out, size, "%s", json_object_get_string(v));
    if (present) {
        *present = 1;
    }
    return 0;
}

static int get_bool(json_object *o, const char *key, int *out, problem *p)
{
    json_object *v;
    if (!json_object_object_get_ex(o, key, &v)) {
        return 0;
    }
    if (!json_object_is_type(v, json_type_boolean)) {
        return refuse(p, "The spec's %s must be true or false", key);
    }
    *out = json_object_get_boolean(v);
    return 0;
}

static int get_int(json_object *o, const char *key, long long *out, int required, int nullable, problem *p)
{
    json_object *v;
    if (!json_object_object_get_ex(o, key, &v)) {
        return required ? refuse(p, "The spec is missing its %s", key) : 0;
    }
    if (json_object_is_type(v, json_type_null) && nullable) {
        return 0;
    }
    if (!json_object_is_type(v, json_type_int)) {
        return refuse(p, "The spec's %s must be a whole number", key);
    }
    errno = 0;
    long long value = json_object_get_int64(v);
    if (errno != 0 || value < -2147483648LL || value > 2147483647LL) {
        return refuse(p, "The spec's %s must be a whole number", key);
    }
    *out = value;
    return 0;
}

static int get_choice(json_object *o, const char *key, const char *const *names, int count, int *out, problem *p)
{
    json_object *v;
    if (!json_object_object_get_ex(o, key, &v)) {
        return 0;
    }
    if (json_object_is_type(v, json_type_string)) {
        for (int i = 0; i < count; i++) {
            if (strcmp(json_object_get_string(v), names[i]) == 0) {
                *out = i;
                return 0;
            }
        }
    }
    return refuse(p, "The spec's %s names an unknown choice", key);
}

static int get_list(json_object *o, const char *key, json_object **list, problem *p)
{
    *list = NULL;
    json_object *v;
    if (!json_object_object_get_ex(o, key, &v)) {
        return 0;
    }
    if (!json_object_is_type(v, json_type_array)) {
        return refuse(p, "The spec's %s must be a list", key);
    }
    *list = v;
    return 0;
}

static int parse_disk(json_object *o, vm_disk *d, problem *p)
{
    static const char *const KEYS[] = {"path", "format", "bus", "cdrom", "readOnly", "createSizeGiB", "bootOrder"};
    if (!json_object_is_type(o, json_type_object)) {
        return refuse(p, "Each disk must be an object");
    }
    memset(d, 0, sizeof *d);
    d->create_gib = -1;
    long long boot = 0;
    if (known_keys(o, "disks.", KEYS, 7, p) || get_string(o, "path", d->path, sizeof d->path, 1, 0, NULL, p) ||
        get_choice(o, "format", FORMATS, 2, &d->raw, p) || get_choice(o, "bus", BUSES, 3, &d->bus, p) ||
        get_bool(o, "cdrom", &d->cdrom, p) || get_bool(o, "readOnly", &d->read_only, p) ||
        get_int(o, "createSizeGiB", &d->create_gib, 0, 1, p) || get_int(o, "bootOrder", &boot, 0, 1, p)) {
        return -1;
    }
    json_object *v;
    if (json_object_object_get_ex(o, "createSizeGiB", &v) && json_object_is_type(v, json_type_null)) {
        d->create_gib = -1;
    }
    d->boot_order = (int)boot;
    int has_boot = json_object_object_get_ex(o, "bootOrder", &v) && !json_object_is_type(v, json_type_null);
    if (!absolute_path(d->path)) {
        return refuse(p, "Disk path must be an absolute path without control characters or .. segments");
    }
    if (d->create_gib != -1 && (d->create_gib < 1 || d->create_gib > 65536)) {
        return refuse(p, "Create a disk of 1 to 65536 GiB");
    }
    if (d->cdrom && !(d->create_gib == -1 && d->bus != BUS_VIRTIO)) {
        return refuse(p, "A CD-ROM is existing media on the SATA or USB bus");
    }
    if (has_boot && (boot < 1 || boot > 16)) {
        return refuse(p, "Use a boot order from 1 to 16");
    }
    return 0;
}

static int parse_share(json_object *o, vm_share *s, problem *p)
{
    static const char *const KEYS[] = {"hostDir", "tag", "readOnly"};
    if (!json_object_is_type(o, json_type_object)) {
        return refuse(p, "Each share must be an object");
    }
    memset(s, 0, sizeof *s);
    if (known_keys(o, "shares.", KEYS, 3, p) || get_string(o, "hostDir", s->host, sizeof s->host, 1, 0, NULL, p) ||
        get_string(o, "tag", s->tag, sizeof s->tag, 1, 0, NULL, p) || get_bool(o, "readOnly", &s->read_only, p)) {
        return -1;
    }
    if (!absolute_path(s->host)) {
        return refuse(p, "Share directory must be an absolute path without control characters or .. segments");
    }
    if (!match_chars(s->tag, 1, 36, NULL, tag_char)) {
        return refuse(p, "Use a share tag of 1 to 36 letters, digits, dashes or underscores");
    }
    return 0;
}

static int parse_camera(json_object *o, vm_camera *c, problem *p)
{
    static const char *const KEYS[] = {"videoNode", "usbNode"};
    if (!json_object_is_type(o, json_type_object)) {
        return refuse(p, "Each camera must be an object");
    }
    memset(c, 0, sizeof *c);
    if (known_keys(o, "cameras.", KEYS, 2, p) || get_string(o, "videoNode", c->video, sizeof c->video, 1, 0, NULL, p) ||
        get_string(o, "usbNode", c->usb, sizeof c->usb, 1, 0, NULL, p)) {
        return -1;
    }
    if (!video_node(c->video)) {
        return refuse(p, "Name a camera as /dev/videoN");
    }
    if (!usb_node(c->usb)) {
        return refuse(p, "Name the camera's USB device as /dev/bus/usb/BBB/DDD");
    }
    return 0;
}

#define CLOUD_INIT_TYPE "dev.droidtop.shared.containers.engine.VmProvisioning.CloudInit"
#define IGNITION_TYPE "dev.droidtop.shared.containers.engine.VmProvisioning.Ignition"

static int parse_provisioning(json_object *o, vm_spec *s, problem *p)
{
    if (json_object_is_type(o, json_type_null)) {
        return 0;
    }
    json_object *type;
    if (!json_object_is_type(o, json_type_object) || !json_object_object_get_ex(o, "type", &type) ||
        !json_object_is_type(type, json_type_string)) {
        return refuse(p, "The spec's provisioning needs its type");
    }
    if (strcmp(json_object_get_string(type), CLOUD_INIT_TYPE) == 0) {
        static const char *const KEYS[] = {"type", "seedIsoPath", "mountHome", "mountFolders", "installGuestAgent"};
        s->provisioning = PROV_CLOUD_INIT;
        if (known_keys(o, "provisioning.", KEYS, 5, p) ||
            get_string(o, "seedIsoPath", s->seed, sizeof s->seed, 1, 0, NULL, p) ||
            get_bool(o, "mountHome", &s->mount_home, p) || get_bool(o, "mountFolders", &s->mount_folders, p) ||
            get_bool(o, "installGuestAgent", &s->install_agent, p)) {
            return -1;
        }
        if (!absolute_path(s->seed)) {
            return refuse(p, "Seed ISO path must be an absolute path without control characters or .. segments");
        }
        return 0;
    }
    if (strcmp(json_object_get_string(type), IGNITION_TYPE) == 0) {
        static const char *const KEYS[] = {"type", "configPath"};
        s->provisioning = PROV_IGNITION;
        if (known_keys(o, "provisioning.", KEYS, 2, p) ||
            get_string(o, "configPath", s->ignition, sizeof s->ignition, 1, 0, NULL, p)) {
            return -1;
        }
        if (!absolute_path(s->ignition)) {
            return refuse(p, "Ignition config path must be an absolute path without control characters or .. segments");
        }
        if (strchr(s->ignition, ',') != NULL) {
            return refuse(p, "The Ignition config path cannot contain a comma");
        }
        return 0;
    }
    return refuse(p, "The spec's provisioning names an unknown type");
}

static int parse_cpu_list(json_object *o, const char *key, long long *out, size_t max, size_t *count, problem *p)
{
    json_object *list;
    if (get_list(o, key, &list, p)) {
        return -1;
    }
    *count = list ? json_object_array_length(list) : 0;
    for (size_t i = 0; list && i < *count; i++) {
        json_object *v = json_object_array_get_idx(list, i);
        if (!json_object_is_type(v, json_type_int)) {
            return refuse(p, "The spec's %s must list whole numbers", key);
        }
        if (i < max) {
            errno = 0;
            out[i] = json_object_get_int64(v);
            if (errno != 0 || out[i] < -2147483648LL || out[i] > 2147483647LL) {
                return refuse(p, "The spec's %s must list whole numbers", key);
            }
        }
    }
    return 0;
}

static int contains_text(char (*items)[32], size_t count, const char *value)
{
    for (size_t i = 0; i < count; i++) {
        if (strcmp(items[i], value) == 0) {
            return 1;
        }
    }
    return 0;
}

/* Kotlin GuestArch.validate */
static int validate_arch(const vm_spec *s, problem *p)
{
    int x86 = s->arch == ARCH_X86_64;
    int has_usb = s->arch != ARCH_S390X;
    if (!x86 && s->firmware == FW_SECURE) {
        return refuse(p, "Secure boot is offered on x86_64 only");
    }
    if (s->arch == ARCH_AARCH64 && s->firmware == FW_BIOS) {
        return refuse(p, "aarch64 guests boot through UEFI");
    }
    if (!x86 && s->tpm) {
        return refuse(p, "A TPM is offered on x86_64 only");
    }
    for (size_t i = 0; i < s->disk_count; i++) {
        if (!x86 && s->disks[i].bus == BUS_SATA) {
            return refuse(p, "SATA exists on x86_64 only; use virtio or USB");
        }
    }
    for (size_t i = 0; i < s->disk_count; i++) {
        if (!has_usb && s->disks[i].bus == BUS_USB) {
            return refuse(p, "This machine has no USB bus");
        }
    }
    if (!x86 && s->video == VIDEO_QXL) {
        return refuse(p, "QXL exists on x86_64 only");
    }
    if (!x86 && s->arch != ARCH_PPC64LE && s->video == VIDEO_VGA) {
        return refuse(p, "VGA exists on x86_64 and ppc64le only");
    }
    if (s->provisioning == PROV_IGNITION && !(x86 || s->arch == ARCH_AARCH64 || s->arch == ARCH_RISCV64)) {
        return refuse(p, "Ignition uses fw_cfg, which this machine does not offer");
    }
    if (s->arch == ARCH_S390X) {
        if (s->display != DISPLAY_NONE) {
            return refuse(p, "s390x guests have no graphics; use the serial console");
        }
        if (s->has_pipewire) {
            return refuse(p, "s390x guests have no sound device");
        }
    }
    return 0;
}

/* Kotlin VmSpec decoding and its init checks, in their order. */
static int parse_spec(const char *spec_text, vm_spec *s, problem *p)
{
    memset(s, 0, sizeof *s);
    s->firmware = FW_UEFI;
    json_object *root = json_tokener_parse(spec_text);
    int result = -1;
    if (root == NULL || !json_object_is_type(root, json_type_object)) {
        refuse(p, "The spec is not a JSON object");
        goto done;
    }
    static const char *const KEYS[] = {
        "name",       "connection",   "guest",      "arch",        "machine",      "cpus",       "memoryMiB",
        "acceleration", "firmware",   "tpm",        "disks",       "provisioning", "shares",     "home",
        "network",    "bridge",       "display",    "video",       "pipewireRuntimeDir", "cpuPinning", "emulatorCpus",
        "hugepages",  "iothreads",    "spiceAudio", "discardDiskChanges", "microphone", "usbDevices", "cameras"};
    if (known_keys(root, "", KEYS, sizeof KEYS / sizeof KEYS[0], p)) {
        goto done;
    }
    int machine_present = 0;
    json_object *disks, *shares, *usb, *cameras, *v;
    if (get_string(root, "name", s->name, sizeof s->name, 1, 0, NULL, p) ||
        get_choice(root, "connection", CONNECTIONS, 2, &s->system, p) ||
        get_choice(root, "guest", GUESTS, 4, &s->guest, p) || get_choice(root, "arch", ARCHES, 5, &s->arch, p) ||
        get_string(root, "machine", s->machine, sizeof s->machine, 0, 1, &machine_present, p) ||
        get_int(root, "cpus", &s->cpus, 1, 0, p) || get_int(root, "memoryMiB", &s->memory, 1, 0, p) ||
        get_choice(root, "acceleration", ACCELERATIONS, 2, &s->tcg, p) ||
        get_choice(root, "firmware", FIRMWARES, 3, &s->firmware, p) || get_bool(root, "tpm", &s->tpm, p) ||
        get_list(root, "disks", &disks, p) || get_list(root, "shares", &shares, p) ||
        get_choice(root, "home", HOMES, 3, &s->home, p) || get_choice(root, "network", NETWORKS, 3, &s->network, p) ||
        get_string(root, "bridge", s->bridge, sizeof s->bridge, 0, 1, &s->has_bridge, p) ||
        get_choice(root, "display", DISPLAYS, 3, &s->display, p) || get_choice(root, "video", VIDEOS, 4, &s->video, p) ||
        get_string(root, "pipewireRuntimeDir", s->pipewire, sizeof s->pipewire, 0, 1, &s->has_pipewire, p) ||
        parse_cpu_list(root, "cpuPinning", s->pinning, 256, &s->pinning_count, p) ||
        parse_cpu_list(root, "emulatorCpus", s->emulator, 256, &s->emulator_count, p) ||
        get_bool(root, "hugepages", &s->hugepages, p) || get_bool(root, "iothreads", &s->iothreads, p) ||
        get_bool(root, "spiceAudio", &s->spice_audio, p) || get_bool(root, "discardDiskChanges", &s->discard, p) ||
        get_bool(root, "microphone", &s->microphone, p) || get_list(root, "usbDevices", &usb, p) ||
        get_list(root, "cameras", &cameras, p)) {
        goto done;
    }
    if (disks == NULL) {
        refuse(p, "The spec is missing its disks");
        goto done;
    }
    size_t disk_total = json_object_array_length(disks);
    for (size_t i = 0; i < disk_total; i++) {
        vm_disk d;
        if (parse_disk(json_object_array_get_idx(disks, i), &d, p)) {
            goto done;
        }
        if (s->disk_count < 16) {
            s->disks[s->disk_count++] = d;
        }
    }
    if (json_object_object_get_ex(root, "provisioning", &v) && parse_provisioning(v, s, p)) {
        goto done;
    }
    size_t share_total = shares ? json_object_array_length(shares) : 0;
    for (size_t i = 0; i < share_total; i++) {
        vm_share sh;
        if (parse_share(json_object_array_get_idx(shares, i), &sh, p)) {
            goto done;
        }
        if (s->share_count < 16) {
            s->shares[s->share_count++] = sh;
        }
    }
    size_t usb_total = usb ? json_object_array_length(usb) : 0;
    for (size_t i = 0; i < usb_total; i++) {
        json_object *item = json_object_array_get_idx(usb, i);
        if (!json_object_is_type(item, json_type_string)) {
            refuse(p, "The spec's usbDevices must list text");
            goto done;
        }
        if (s->usb_count < MAX_USB) {
            snprintf(s->usb[s->usb_count++], 32, "%.31s", json_object_get_string(item));
        }
    }
    size_t camera_total = cameras ? json_object_array_length(cameras) : 0;
    for (size_t i = 0; i < camera_total; i++) {
        vm_camera c;
        if (parse_camera(json_object_array_get_idx(cameras, i), &c, p)) {
            goto done;
        }
        if (s->camera_count < MAX_USB) {
            s->cameras[s->camera_count++] = c;
        }
    }

    /* VmSpec's init */
    if ((s->network == NET_BRIDGE) != s->has_bridge) {
        refuse(p, "Name a bridge when, and only when, the network is BRIDGE");
        goto done;
    }
    if (s->has_bridge && !match_chars(s->bridge, 1, 15, alpha, name_char)) {
        refuse(p, "Use a bridge name of up to 15 letters, digits, dots, dashes or underscores");
        goto done;
    }
    if (machine_present && !match_chars(s->machine, 1, 64, lower_alnum, machine_char)) {
        refuse(p, "Use a machine type of letters, digits, dots, dashes or underscores");
        goto done;
    }
    if (!match_chars(s->name, 1, 64, alnum, name_char)) {
        refuse(p, "Use a VM name of 1 to 64 letters, digits, dots, dashes or underscores");
        goto done;
    }
    if (s->cpus < 1 || s->cpus > 256) {
        refuse(p, "Use 1 to 256 virtual CPUs");
        goto done;
    }
    if (s->memory < 256 || s->memory > 4194304) {
        refuse(p, "Use 256 MiB to 4 TiB of memory");
        goto done;
    }
    if (disk_total < 1 || disk_total > 16) {
        refuse(p, "Attach 1 to 16 disks");
        goto done;
    }
    for (size_t i = 0; i < s->disk_count; i++) {
        for (size_t j = 0; j < i; j++) {
            if (strcmp(s->disks[i].path, s->disks[j].path) == 0) {
                refuse(p, "Each disk path must be used once");
                goto done;
            }
        }
    }
    int tags_distinct = 1;
    for (size_t i = 0; i < s->share_count; i++) {
        for (size_t j = 0; j < i; j++) {
            tags_distinct &= strcmp(s->shares[i].tag, s->shares[j].tag) != 0;
        }
    }
    if (share_total > 16 || !tags_distinct) {
        refuse(p, "Use up to 16 shares with distinct tags");
        goto done;
    }
    if (s->provisioning == PROV_CLOUD_INIT) {
        int generated = s->mount_home || s->mount_folders || s->install_agent;
        if (generated && s->guest != GUEST_LINUX) {
            refuse(p, "Generated NoCloud seeds require Linux");
            goto done;
        }
        if (s->mount_folders && s->share_count == 0) {
            refuse(p, "Mounting folders requires at least one share");
            goto done;
        }
        for (size_t i = 0; i < s->disk_count; i++) {
            if (strcmp(s->disks[i].path, s->seed) == 0) {
                refuse(p, "The seed must have a separate path");
                goto done;
            }
        }
        if (s->mount_home && !(s->home != HOME_NONE && s->guest == GUEST_LINUX)) {
            refuse(p, "Mounting the home folder in the guest needs a Linux guest and home access");
            goto done;
        }
    }
    if (s->system && s->has_pipewire) {
        refuse(p, "A system VM runs as libvirt's QEMU user and cannot use your PipeWire sound; choose a session VM for sound");
        goto done;
    }
    if (s->has_pipewire && !absolute_path(s->pipewire)) {
        refuse(p, "PipeWire runtime directory must be an absolute path without control characters or .. segments");
        goto done;
    }
    if (s->spice_audio && !(s->display == DISPLAY_SPICE && !s->has_pipewire)) {
        refuse(p, "SPICE sound needs a SPICE display and cannot be combined with a PipeWire runtime directory");
        goto done;
    }
    if (s->microphone && !s->has_pipewire && !s->spice_audio) {
        refuse(p, "A microphone needs sound: PipeWire sound on a session VM, or SPICE sound with a SPICE display");
        goto done;
    }
    if (s->microphone && s->arch != ARCH_X86_64) {
        refuse(p, "A microphone is offered to x86_64 guests only");
        goto done;
    }
    int usb_distinct = 1;
    char nodes[2 * MAX_USB][32];
    size_t node_count = 0;
    for (size_t i = 0; i < s->usb_count; i++) {
        snprintf(nodes[node_count++], 32, "%s", s->usb[i]);
    }
    for (size_t i = 0; i < s->camera_count; i++) {
        snprintf(nodes[node_count++], 32, "%s", s->cameras[i].usb);
    }
    for (size_t i = 0; i < node_count; i++) {
        usb_distinct &= !contains_text(nodes, i, nodes[i]);
    }
    if (usb_total + camera_total > 8 || !usb_distinct) {
        refuse(p, "Attach up to 8 different USB devices; a camera is one of them and cannot also be listed as a USB device");
        goto done;
    }
    for (size_t i = 0; i < s->camera_count; i++) {
        for (size_t j = 0; j < i; j++) {
            if (strcmp(s->cameras[i].video, s->cameras[j].video) == 0) {
                refuse(p, "Choose each camera once");
                goto done;
            }
        }
    }
    for (size_t i = 0; i < s->usb_count; i++) {
        if (!usb_node(s->usb[i])) {
            refuse(p, "Name USB devices as /dev/bus/usb/BBB/DDD");
            goto done;
        }
    }
    if (node_count > 0 && s->arch == ARCH_S390X) {
        refuse(p, "This machine has no USB bus");
        goto done;
    }
    if (s->pinning_count != 0 && s->pinning_count != (size_t)s->cpus) {
        refuse(p, "Pin every virtual CPU or none: %zu given for %lld", s->pinning_count, s->cpus);
        goto done;
    }
    for (size_t i = 0; i < s->pinning_count; i++) {
        for (size_t j = 0; j < i; j++) {
            if (s->pinning[i] == s->pinning[j]) {
                refuse(p, "Pin each virtual CPU to a different host CPU");
                goto done;
            }
        }
    }
    int in_range = 1;
    for (size_t i = 0; i < s->pinning_count; i++) {
        in_range &= s->pinning[i] >= 0 && s->pinning[i] <= 4095;
    }
    for (size_t i = 0; i < s->emulator_count && i < 256; i++) {
        in_range &= s->emulator[i] >= 0 && s->emulator[i] <= 4095;
    }
    if (!in_range) {
        refuse(p, "Use host CPU numbers from 0 to 4095");
        goto done;
    }
    int emulator_distinct = s->emulator_count <= 256;
    for (size_t i = 0; emulator_distinct && i < s->emulator_count; i++) {
        for (size_t j = 0; j < i; j++) {
            emulator_distinct &= s->emulator[i] != s->emulator[j];
        }
    }
    if (!emulator_distinct) {
        refuse(p, "List each emulator CPU once");
        goto done;
    }
    if (validate_arch(s, p)) {
        goto done;
    }
    if (s->guest == GUEST_WINDOWS_11) {
        const char *why = s->arch != ARCH_X86_64 ? "Windows 11 guests are supported on x86_64 only"
                          : s->firmware == FW_BIOS ? "Windows 11 needs UEFI firmware"
                          : !s->tpm                ? "Windows 11 needs a TPM 2.0"
                          : s->tcg                 ? "Windows 11 needs KVM acceleration"
                          : s->video == VIDEO_VIRTIO
                              ? "Windows has no in-box virtio GPU driver; choose QXL or VGA until the driver ISO is attached"
                              : NULL;
        if (why != NULL) {
            refuse(p, "%s", why);
            goto done;
        }
    }
    if (s->video == VIDEO_VIRTIO_3D && s->display != DISPLAY_SPICE) {
        refuse(p, "3D acceleration needs the SPICE display");
        goto done;
    }
    result = 0;
done:
    json_object_put(root);
    return result;
}

static int uses_host_folders(const vm_spec *s)
{
    return s->share_count > 0 || s->home != HOME_NONE;
}

static int needs_read_only_share(const vm_spec *s)
{
    for (size_t i = 0; i < s->share_count; i++) {
        if (s->shares[i].read_only) {
            return 1;
        }
    }
    return s->home == HOME_READ_ONLY;
}

static const char *uri_of(const vm_spec *s)
{
    return s->system ? "qemu:///system" : "qemu:///session";
}

/* Kotlin resolveHomeShare */
static int resolve_home(vm_spec *s, const char *home, problem *p)
{
    if (s->home == HOME_NONE) {
        return 0;
    }
    for (size_t i = 0; i < s->share_count; i++) {
        if (strcmp(s->shares[i].tag, "home") == 0) {
            return refuse(p, "The share tag home is reserved for the home folder");
        }
    }
    int blank = 1;
    for (const char *c = home ? home : ""; *c; c++) {
        blank &= isspace((unsigned char)*c) != 0;
    }
    if (home == NULL || blank || home[0] != '/' || strcmp(home, "/") == 0) {
        return refuse(p, "The service could not find the home folder of the user it runs as, so it cannot share it");
    }
    vm_share *share = &s->shares[s->share_count];
    memset(share, 0, sizeof *share);
    snprintf(share->host, sizeof share->host, "%.4096s", home);
    size_t n = strlen(share->host);
    while (n > 0 && share->host[n - 1] == '/') {
        share->host[--n] = '\0';
    }
    /* VirtiofsShare's own check */
    if (!absolute_path(share->host)) {
        return refuse(p, "Share directory must be an absolute path without control characters or .. segments");
    }
    snprintf(share->tag, sizeof share->tag, "home");
    share->read_only = s->home == HOME_READ_ONLY;
    s->share_count++;
    return 0;
}

/* ----- the reports ----- */

enum {
    CAP_KVM_DEVICE, CAP_NESTED_VIRTUALIZATION, CAP_QEMU_SYSTEM, CAP_LIBVIRT_SESSION, CAP_LIBVIRT_SYSTEM, CAP_SWTPM,
    CAP_OVMF_UEFI, CAP_OVMF_SECURE_BOOT, CAP_VIRTIOFS, CAP_VIRTIOFS_TRANSLATE_IDS, CAP_VIRTIOFS_READONLY, CAP_SPICE,
    CAP_VNC, CAP_USB_REDIRECT, CAP_NVIDIA_CDI, CAP_NVIDIA_DEVICE_NODES, CAP_QEMU_BRIDGE_HELPER, CAP_DRI_RENDER_NODE,
    CAP_SEED_ISO, CAP_VIDEO_DEVICE, CAP_USB_DEVICE, CAP_PIPEWIRE_SOCKET, CAP_VIRTIO_GL, CAP_COUNT
};

static const char *const CAPABILITIES[CAP_COUNT] = {
    "KVM_DEVICE", "NESTED_VIRTUALIZATION", "QEMU_SYSTEM", "LIBVIRT_SESSION", "LIBVIRT_SYSTEM", "SWTPM", "OVMF_UEFI",
    "OVMF_SECURE_BOOT", "VIRTIOFS", "VIRTIOFS_TRANSLATE_IDS", "VIRTIOFS_READONLY", "SPICE", "VNC", "USB_REDIRECT",
    "NVIDIA_CDI", "NVIDIA_DEVICE_NODES", "QEMU_BRIDGE_HELPER", "DRI_RENDER_NODE", "SEED_ISO", "VIDEO_DEVICE",
    "USB_DEVICE", "PIPEWIRE_SOCKET", "VIRTIO_GL"};

typedef struct {
    json_object *root, *host;  /* the host report */
    json_object *lroot, *lib;  /* the libvirt report, or NULL when unavailable */
    const char *lib_unavailable;
    long long libvirt_version; /* 0 when unknown */
    json_object *guest;        /* the spec's architecture, or NULL */
} reports;

static json_object *field(json_object *o, const char *key)
{
    json_object *v = NULL;
    return o != NULL && json_object_object_get_ex(o, key, &v) ? v : NULL;
}

static const char *field_text(json_object *o, const char *key)
{
    json_object *v = field(o, key);
    return v != NULL && json_object_is_type(v, json_type_string) ? json_object_get_string(v) : NULL;
}

static int field_true(json_object *o, const char *key)
{
    json_object *v = field(o, key);
    return v != NULL && json_object_is_type(v, json_type_boolean) && json_object_get_boolean(v);
}

static int list_has(json_object *list, const char *value)
{
    for (size_t i = 0; list != NULL && json_object_is_type(list, json_type_array) && i < json_object_array_length(list);
         i++) {
        json_object *v = json_object_array_get_idx(list, i);
        if (json_object_is_type(v, json_type_string) && strcmp(json_object_get_string(v), value) == 0) {
            return 1;
        }
    }
    return 0;
}

static json_object *evidence(const reports *r, int capability)
{
    json_object *list = field(r->host, "evidence");
    for (size_t i = 0; list != NULL && i < json_object_array_length(list); i++) {
        json_object *e = json_object_array_get_idx(list, i);
        const char *name = field_text(e, "capability");
        if (name != NULL && strcmp(name, CAPABILITIES[capability]) == 0) {
            return e;
        }
    }
    return NULL;
}

static int usable(const reports *r, int capability)
{
    json_object *list = field(r->host, "evidence");
    for (size_t i = 0; list != NULL && i < json_object_array_length(list); i++) {
        json_object *e = json_object_array_get_idx(list, i);
        const char *name = field_text(e, "capability"), *status = field_text(e, "status");
        if (name != NULL && status != NULL && strcmp(name, CAPABILITIES[capability]) == 0 &&
            strcmp(status, "AVAILABLE") == 0) {
            return 1;
        }
    }
    return 0;
}

static char *report_text(int (*render)(char *, size_t), int system, int which)
{
    for (size_t capacity = 64 * 1024; capacity <= 4 * 1024 * 1024; capacity *= 2) {
        char *buf = malloc(capacity);
        if (buf == NULL) {
            return NULL;
        }
        int n = which ? rvd_libvirt_capabilities_reply(system, buf, capacity) : render(buf, capacity);
        if (n >= 0) {
            buf[n] = '\0';
            return buf;
        }
        free(buf);
    }
    return NULL;
}

static void reports_free(reports *r)
{
    json_object_put(r->root);
    json_object_put(r->lroot);
    memset(r, 0, sizeof *r);
}

/* probeHostCapabilities and probeLibvirt(spec.connection), as the daemon reports them. */
static int read_reports(const vm_spec *s, reports *r, problem *p)
{
    memset(r, 0, sizeof *r);
    char *host = report_text(rvd_host_capabilities_reply, 0, 0);
    char *lib = report_text(NULL, s->system, 1);
    r->root = host ? json_tokener_parse(host) : NULL;
    r->lroot = lib ? json_tokener_parse(lib) : NULL;
    free(host);
    free(lib);
    const char *type = field_text(r->root, "type");
    if (type == NULL || strcmp(type, "report") != 0 || field(r->root, "report") == NULL) {
        /* Kotlin's probe had no failure of its own to report here; the daemon's report says why */
        const char *why = field_text(r->root, "reason");
        refuse(p, "%s", why ? why : "The host capabilities could not be read");
        return -1;
    }
    r->host = field(r->root, "report");
    type = field_text(r->lroot, "type");
    if (type != NULL && strcmp(type, "report") == 0 && field(r->lroot, "report") != NULL) {
        r->lib = field(r->lroot, "report");
        json_object *version = field(r->lib, "libvirtVersion");
        r->libvirt_version = version != NULL && json_object_is_type(version, json_type_int) ? json_object_get_int64(version) : 0;
        json_object *guests = field(r->lib, "guests");
        for (size_t i = 0; guests != NULL && i < json_object_array_length(guests); i++) {
            json_object *g = json_object_array_get_idx(guests, i);
            const char *arch = field_text(g, "arch");
            if (arch != NULL && strcmp(arch, ARCH_NAMES[s->arch]) == 0) {
                r->guest = g;
                break;
            }
        }
    } else {
        r->lib_unavailable = field_text(r->lroot, "reason");
        if (r->lib_unavailable == NULL) {
            r->lib_unavailable = "The libvirt capabilities could not be read";
        }
    }
    return 0;
}

/* Kotlin requiredHostCapabilities, by ordinal. */
static void required_capabilities(const vm_spec *s, int required[CAP_COUNT])
{
    memset(required, 0, CAP_COUNT * sizeof *required);
    required[CAP_QEMU_SYSTEM] = 1;
    required[s->system ? CAP_LIBVIRT_SYSTEM : CAP_LIBVIRT_SESSION] = 1;
    if (!s->tcg) required[CAP_KVM_DEVICE] = 1;
    if (s->firmware != FW_BIOS) required[CAP_OVMF_UEFI] = 1;
    if (s->firmware == FW_SECURE) required[CAP_OVMF_SECURE_BOOT] = 1;
    if (s->tpm) required[CAP_SWTPM] = 1;
    if (s->video == VIDEO_VIRTIO_3D) {
        required[CAP_DRI_RENDER_NODE] = 1;
        required[CAP_VIRTIO_GL] = 1;
    }
    if (s->usb_count > 0 || s->camera_count > 0) required[CAP_USB_DEVICE] = 1;
    if (s->camera_count > 0) required[CAP_VIDEO_DEVICE] = 1;
    if (s->microphone && s->has_pipewire) required[CAP_PIPEWIRE_SOCKET] = 1;
    if (uses_host_folders(s)) required[CAP_VIRTIOFS] = 1;
    if (s->system && uses_host_folders(s)) {
        required[CAP_VIRTIOFS_TRANSLATE_IDS] = 1;
        if (needs_read_only_share(s)) required[CAP_VIRTIOFS_READONLY] = 1;
    }
    if (s->network == NET_BRIDGE && !s->system) required[CAP_QEMU_BRIDGE_HELPER] = 1;
    if (s->display == DISPLAY_SPICE) required[CAP_SPICE] = 1;
    if (s->display == DISPLAY_VNC) required[CAP_VNC] = 1;
}

static int bridge_allowed(const char *bridge, json_object *bridges)
{
    char denial[20];
    snprintf(denial, sizeof denial, "!%s", bridge);
    return list_has(bridges, bridge) || (list_has(bridges, "all") && !list_has(bridges, denial));
}

static json_object *camera_route(const reports *r, const char *video)
{
    json_object *cameras = field(r->host, "cameras");
    for (size_t i = 0; cameras != NULL && i < json_object_array_length(cameras); i++) {
        json_object *c = json_object_array_get_idx(cameras, i);
        const char *node = field_text(c, "videoNode");
        if (node != NULL && strcmp(node, video) == 0) {
            return c;
        }
    }
    return NULL;
}

/* Kotlin cameraProblem */
static void camera_problem(const vm_camera *camera, const reports *r, lines *out)
{
    json_object *route = list_has(field(r->host, "videoNodes"), camera->video) ? camera_route(r, camera->video) : NULL;
    if (route == NULL) {
        say(out, "Camera is no longer accessible: %s", camera->video);
        return;
    }
    const char *now = field_text(route, "usbNode");
    if (now == NULL) {
        const char *reason = field_text(route, "reason");
        if (reason != NULL) {
            say(out, "%s Nothing is attached.", reason);
        } else {
            say(out, "%s is not a USB camera. Nothing is attached.", camera->video);
        }
        return;
    }
    if (strcmp(now, camera->usb) != 0) {
        say(out, "Camera %s now belongs to USB device %s, not %s that was chosen; choose it again.", camera->video, now,
            camera->usb);
        return;
    }
    if (!list_has(field(r->host, "usbNodes"), now)) {
        say(out, "The USB device of %s (%s) is not one this computer lets the service use right now", camera->video, now);
    }
}

/* Kotlin unmetHostRequirements */
static void unmet_host(const vm_spec *s, const reports *r, lines *out)
{
    int required[CAP_COUNT];
    required_capabilities(s, required);
    int libvirt_decides_uefi = r->guest != NULL && field_true(r->guest, "domainCapabilitiesKnown");
    for (int c = 0; c < CAP_COUNT; c++) {
        if (!required[c] || (c == CAP_OVMF_UEFI && libvirt_decides_uefi)) {
            continue;
        }
        json_object *e = evidence(r, c);
        const char *status = field_text(e, "status");
        int acceptable = status != NULL && (strcmp(status, "AVAILABLE") == 0 ||
                                            (c == CAP_LIBVIRT_SESSION && strcmp(status, "UNKNOWN") == 0));
        if (!acceptable) {
            const char *detail = e ? field_text(e, "detail") : NULL;
            say(out, "%s: %s", CAPABILITIES[c], detail ? detail : "not probed");
        }
    }
    for (size_t i = 0; i < s->usb_count; i++) {
        if (!list_has(field(r->host, "usbNodes"), s->usb[i])) {
            say(out,
                "USB device is not among the devices this computer lets the service use right now (unplugged, renumbered or "
                "not permitted): %s",
                s->usb[i]);
        }
    }
    for (size_t i = 0; i < s->camera_count; i++) {
        camera_problem(&s->cameras[i], r, out);
    }
    json_object *bridges = field(r->host, "bridges");
    if (s->has_bridge && !s->system && !bridge_allowed(s->bridge, bridges)) {
        text t = {0};
        size_t count = bridges && json_object_is_type(bridges, json_type_array) ? json_object_array_length(bridges) : 0;
        for (size_t i = 0; i < count; i++) {
            json_object *b = json_object_array_get_idx(bridges, i);
            add(&t, "%s%s", i ? ", " : "", json_object_is_type(b, json_type_string) ? json_object_get_string(b) : "");
        }
        say(out, "Bridge %s is not allowed by QEMU's bridge helper policy (allowed: %s)", s->bridge,
            count && t.data ? t.data : "none");
        free(t.data);
    }
}

/* Kotlin unmetGuestRequirements */
static void unmet_guest(const vm_spec *s, const reports *r, lines *out)
{
    const char *arch = ARCH_NAMES[s->arch];
    json_object *g = r->guest;
    if (g == NULL) {
        say(out, "%s: libvirt reports no emulator for this architecture", arch);
        return;
    }
    if (!s->tcg && !field_true(g, "kvm")) {
        const char *host_arch = field_text(r->lib, "hostArch");
        say(out, "%s: not available under KVM on this %s host; ask for TCG emulation", arch, host_arch ? host_arch : "");
    } else if (s->tcg && !field_true(g, "tcg")) {
        say(out, "%s: libvirt does not offer TCG emulation for it", arch);
    }
    json_object *machines = field(g, "machines");
    if (s->machine[0] != '\0' && machines != NULL && json_object_array_length(machines) > 0 &&
        !list_has(machines, s->machine)) {
        say(out, "%s: machine '%s' is not among the machines libvirt lists", arch, s->machine);
    }
    json_object *loaders = field(g, "firmwareLoaders");
    int known = field_true(g, "domainCapabilitiesKnown");
    if (s->firmware != FW_BIOS && known && !field_true(g, "firmwareAutoselect") &&
        (loaders == NULL || json_object_array_length(loaders) == 0)) {
        json_object *e = evidence(r, CAP_OVMF_UEFI);
        const char *status = field_text(e, "status");
        int descriptors = status != NULL && strcmp(status, "AVAILABLE") == 0;
        say(out, "%s: libvirt reports no UEFI firmware for it%s", arch,
            descriptors ? " (the host lists firmware descriptors, which libvirt did not use)" : "");
    }
    if ((s->usb_count > 0 || s->camera_count > 0) && known && !list_has(field(g, "hostdevSubsystems"), "usb")) {
        say(out, "%s: libvirt does not offer USB host devices on this connection", arch);
    }
}

/* ----- system shares (SystemVirtiofs.kt) ----- */

typedef struct {
    long uid, gid;
    int known;
} identity;

typedef struct {
    identity id;
    char path[PATH_TEXT];
    int read_only_allowed;
    int present;
} sharing;

/* parseServiceIdentity of /proc/self/status */
static identity read_identity(void)
{
    identity result = {0, 0, 0};
    FILE *f = fopen("/proc/self/status", "re");
    if (f == NULL) {
        return result;
    }
    char line[512];
    long values[2] = {0, 0};
    int seen[2] = {0, 0}, ok = 1;
    while (fgets(line, sizeof line, f) != NULL) {
        int which = strncmp(line, "Uid:", 4) == 0 ? 0 : strncmp(line, "Gid:", 4) == 0 ? 1 : -1;
        if (which < 0) {
            continue;
        }
        seen[which]++;
        char *save = NULL;
        long fields[4] = {0, 0, 0, 0};
        int count = 0;
        for (char *word = strtok_r(line + 4, " \t\n", &save); word != NULL; word = strtok_r(NULL, " \t\n", &save)) {
            size_t n = strlen(word);
            int digits = n >= 1 && n <= 10;
            for (size_t i = 0; i < n; i++) {
                digits &= isdigit((unsigned char)word[i]) != 0;
            }
            if (!digits || count == 4) {
                ok = 0;
                break;
            }
            fields[count++] = strtol(word, NULL, 10);
        }
        if (count != 4 || fields[0] != fields[1] || fields[0] != fields[2] || fields[0] != fields[3] || fields[0] < 1 ||
            fields[0] > 4294967294L) {
            ok = 0;
        }
        values[which] = fields[0];
    }
    fclose(f);
    if (ok && seen[0] == 1 && seen[1] == 1) {
        result.uid = values[0];
        result.gid = values[1];
        result.known = 1;
    }
    return result;
}

static const char *SYSTEM_SHARE_IDENTITY_REFUSAL =
    "Shared folders and home access on qemu:///system need the service to run as one ordinary account: its real, "
    "effective, saved and filesystem user IDs, and its group IDs, must each be equal and not root. They are not here, so "
    "nothing was created or changed.";

static const char *SYSTEM_SHARE_NO_DAEMON_REFUSAL =
    "Shared folders and home access on qemu:///system need one exact virtiofsd that was found as a plain file owned by "
    "root that only root can write, and whose own help lists --translate-uid and --translate-gid. None was verified, so "
    "nothing was created or changed.";

#define LIBVIRT_READONLY_VIRTIOFS 11000000LL

/* systemSharing */
static sharing system_sharing(const reports *r, identity id)
{
    sharing result;
    memset(&result, 0, sizeof result);
    json_object *facts = field(r->host, "virtiofsd");
    if (facts == NULL || json_object_is_type(facts, json_type_null) || !id.known || !field_true(facts, "translateIds")) {
        return result;
    }
    const char *path = field_text(facts, "path");
    snprintf(result.path, sizeof result.path, "%s", path ? path : "");
    result.id = id;
    result.read_only_allowed = field_true(facts, "readOnly") && r->libvirt_version >= LIBVIRT_READONLY_VIRTIOFS;
    result.present = 1;
    return result;
}

static void system_share_problems(const vm_spec *s, const reports *r, identity id, const int unmet[CAP_COUNT],
                                  lines *out)
{
    if (!s->system || !uses_host_folders(s)) {
        return;
    }
    if (!id.known) {
        say(out, "%s", SYSTEM_SHARE_IDENTITY_REFUSAL);
    }
    json_object *facts = field(r->host, "virtiofsd");
    int read_only = needs_read_only_share(s);
    if (facts == NULL || json_object_is_type(facts, json_type_null)) {
        if (!unmet[CAP_VIRTIOFS] && !unmet[CAP_VIRTIOFS_TRANSLATE_IDS]) {
            say(out, "%s", SYSTEM_SHARE_NO_DAEMON_REFUSAL);
        }
    } else {
        const char *path = field_text(facts, "path");
        if (!field_true(facts, "translateIds") && !unmet[CAP_VIRTIOFS_TRANSLATE_IDS]) {
            say(out,
                "%s does not list --translate-uid and --translate-gid, so its shares cannot be mapped to your account on "
                "qemu:///system. Nothing was created or changed.",
                path ? path : "");
        }
        if (read_only && !field_true(facts, "readOnly") && !unmet[CAP_VIRTIOFS_READONLY]) {
            say(out,
                "%s does not list --readonly, so a read-only share on qemu:///system cannot be enforced. The share was "
                "not made writable instead; nothing was created or changed.",
                path ? path : "");
        }
    }
    if (read_only && r->libvirt_version < LIBVIRT_READONLY_VIRTIOFS) {
        char version[64];
        if (r->lib == NULL || r->libvirt_version == 0) {
            snprintf(version, sizeof version, "an unknown version");
        } else {
            snprintf(version, sizeof version, "%lld.%lld.%lld", r->libvirt_version / 1000000,
                     r->libvirt_version / 1000 % 1000, r->libvirt_version % 1000);
        }
        say(out,
            "A read-only share on qemu:///system needs libvirt 11 or newer to pass --readonly to virtiofsd, and this "
            "libvirt is %s. The share was not made writable instead; nothing was created or changed.",
            version);
    }
}

/* ----- files ----- */

static int exists_nofollow(const char *path)
{
    struct stat info;
    return lstat(path, &info) == 0;
}

static int exists_follow(const char *path)
{
    struct stat info;
    return stat(path, &info) == 0;
}

static int is_directory(const char *path)
{
    struct stat info;
    return stat(path, &info) == 0 && S_ISDIR(info.st_mode);
}

static void parent_of(const char *path, char *out, size_t size)
{
    const char *slash = strrchr(path, '/');
    if (slash == NULL || slash == path) {
        snprintf(out, size, "/");
    } else {
        snprintf(out, size, "%.*s", (int)(slash - path), path);
    }
}

/* VmProvisioner.diskProblems */
static void disk_problems(const vm_spec *s, lines *out)
{
    char parent[PATH_TEXT];
    for (size_t i = 0; i < s->disk_count; i++) {
        const vm_disk *d = &s->disks[i];
        parent_of(d->path, parent, sizeof parent);
        if (d->create_gib != -1) {
            if (exists_nofollow(d->path)) {
                say(out, "%s: already exists; refusing to overwrite it", d->path);
            } else if (!is_directory(parent)) {
                say(out, "%s: its folder does not exist", d->path);
            }
        } else if (!exists_nofollow(d->path)) {
            say(out, "%s: no such image", d->path);
        }
    }
    if (s->provisioning == PROV_CLOUD_INIT) {
        if (s->mount_home || s->mount_folders || s->install_agent) {
            parent_of(s->seed, parent, sizeof parent);
            if (exists_nofollow(s->seed)) {
                say(out, "%s: already exists; refusing to overwrite it", s->seed);
            } else if (!is_directory(parent)) {
                say(out, "%s: its folder does not exist", s->seed);
            }
        } else if (!exists_nofollow(s->seed)) {
            say(out, "%s: no such seed image", s->seed);
        }
    } else if (s->provisioning == PROV_IGNITION && !exists_nofollow(s->ignition)) {
        say(out, "%s: no such config", s->ignition);
    }
    for (size_t i = 0; i < s->share_count; i++) {
        if (!is_directory(s->shares[i].host)) {
            say(out, "%s: no such folder to share", s->shares[i].host);
        }
    }
}

/* ----- the domain XML (renderDomainXml) ----- */

static void indent(text *t, int depth)
{
    for (int i = 0; i < depth; i++) {
        add(t, "  ");
    }
}

/* One element: `attrs` alternate names and values, NULL-terminated. With `body` NULL and `empty`, self-closing. */
static void element(text *t, int depth, const char *name, const char *const *attrs, const char *body)
{
    indent(t, depth);
    add(t, "<%s", name);
    for (size_t i = 0; attrs != NULL && attrs[i] != NULL; i += 2) {
        add(t, " %s=\"", attrs[i]);
        add_xml(t, attrs[i + 1]);
        add(t, "\"");
    }
    if (body == NULL) {
        add(t, "/>\n");
    } else {
        add(t, ">");
        add_xml(t, body);
        add(t, "</%s>\n", name);
    }
}

static void open_element(text *t, int depth, const char *name, const char *const *attrs)
{
    indent(t, depth);
    add(t, "<%s", name);
    for (size_t i = 0; attrs != NULL && attrs[i] != NULL; i += 2) {
        add(t, " %s=\"", attrs[i]);
        add_xml(t, attrs[i + 1]);
        add(t, "\"");
    }
    add(t, ">\n");
}

static void close_element(text *t, int depth, const char *name)
{
    indent(t, depth);
    add(t, "</%s>\n", name);
}

#define A(...) ((const char *const[]){__VA_ARGS__, NULL})

static void virtiofsd_arguments(const sharing *sh, char out[8][64])
{
    snprintf(out[0], 64, "--translate-uid");
    snprintf(out[1], 64, "squash-guest:0:%ld:4294967295", sh->id.uid);
    snprintf(out[2], 64, "--translate-uid");
    snprintf(out[3], 64, "host:%ld:%ld:1", sh->id.uid, sh->id.uid);
    snprintf(out[4], 64, "--translate-gid");
    snprintf(out[5], 64, "squash-guest:0:%ld:4294967295", sh->id.gid);
    snprintf(out[6], 64, "--translate-gid");
    snprintf(out[7], 64, "host:%ld:%ld:1", sh->id.gid, sh->id.gid);
}

static char *render_xml(const vm_spec *s, const sharing *sh, problem *p)
{
    int has_home = 0;
    for (size_t i = 0; i < s->share_count; i++) {
        has_home |= strcmp(s->shares[i].tag, "home") == 0;
    }
    if (s->home != HOME_NONE && !has_home) {
        refuse(p, "The home folder share must be resolved before the domain is rendered");
        return NULL;
    }
    int system_shares = s->system && s->share_count > 0;
    if (system_shares) {
        if (sh == NULL || !sh->present) {
            refuse(p, "Shares on qemu:///system need the service identity and a verified virtiofsd");
            return NULL;
        }
        for (size_t i = 0; i < s->share_count; i++) {
            if (s->shares[i].read_only && !sh->read_only_allowed) {
                refuse(p, "A read-only share on qemu:///system needs a virtiofsd with --readonly and libvirt 11 or newer");
                return NULL;
            }
        }
    }
    int x86 = s->arch == ARCH_X86_64;
    int kvm = !s->tcg;
    int windows = s->guest == GUEST_WINDOWS_11;
    int uefi = s->firmware != FW_BIOS;
    int has_usb = s->arch != ARCH_S390X;
    vm_disk disks[MAX_DISKS];
    size_t disk_count = s->disk_count;
    memcpy(disks, s->disks, s->disk_count * sizeof *disks);
    if (s->provisioning == PROV_CLOUD_INIT) {
        vm_disk *seed = &disks[disk_count++];
        memset(seed, 0, sizeof *seed);
        snprintf(seed->path, sizeof seed->path, "%s", s->seed);
        seed->raw = 1;
        seed->bus = x86 ? BUS_SATA : BUS_VIRTIO;
        seed->cdrom = x86;
        seed->read_only = 1;
        seed->create_gib = -1;
    }
    char number[32], number2[32];
    text t = {0};
    if (s->provisioning == PROV_IGNITION || system_shares) {
        open_element(&t, 0, "domain", A("type", kvm ? "kvm" : "qemu", "xmlns:qemu", "http://libvirt.org/schemas/domain/qemu/1.0"));
    } else {
        open_element(&t, 0, "domain", A("type", kvm ? "kvm" : "qemu"));
    }
    element(&t, 1, "name", NULL, s->name);
    snprintf(number, sizeof number, "%lld", s->memory);
    element(&t, 1, "memory", A("unit", "MiB"), number);
    element(&t, 1, "currentMemory", A("unit", "MiB"), number);
    if (s->share_count > 0 || s->hugepages) {
        open_element(&t, 1, "memoryBacking", NULL);
        if (s->hugepages) element(&t, 2, "hugepages", NULL, NULL);
        if (s->share_count > 0) {
            element(&t, 2, "source", A("type", "memfd"), NULL);
            element(&t, 2, "access", A("mode", "shared"), NULL);
        }
        close_element(&t, 1, "memoryBacking");
    }
    snprintf(number, sizeof number, "%lld", s->cpus);
    element(&t, 1, "vcpu", A("placement", "static"), number);
    if (s->iothreads) element(&t, 1, "iothreads", NULL, "1");
    if (s->pinning_count > 0 || s->emulator_count > 0) {
        open_element(&t, 1, "cputune", NULL);
        for (size_t i = 0; i < s->pinning_count; i++) {
            snprintf(number, sizeof number, "%zu", i);
            snprintf(number2, sizeof number2, "%lld", s->pinning[i]);
            element(&t, 2, "vcpupin", A("vcpu", number, "cpuset", number2), NULL);
        }
        if (s->emulator_count > 0) {
            text set = {0};
            for (size_t i = 0; i < s->emulator_count; i++) {
                add(&set, "%s%lld", i ? "," : "", s->emulator[i]);
            }
            element(&t, 2, "emulatorpin", A("cpuset", set.data ? set.data : ""), NULL);
            free(set.data);
        }
        close_element(&t, 1, "cputune");
    }
    if (uefi) {
        open_element(&t, 1, "os", A("firmware", "efi"));
    } else {
        open_element(&t, 1, "os", NULL);
    }
    element(&t, 2, "type", A("arch", ARCH_NAMES[s->arch], "machine", s->machine[0] ? s->machine : ARCH_MACHINES[s->arch]), "hvm");
    if (uefi && x86) {
        const char *secure = s->firmware == FW_SECURE ? "yes" : "no";
        open_element(&t, 2, "firmware", NULL);
        element(&t, 3, "feature", A("enabled", secure, "name", "enrolled-keys"), NULL);
        element(&t, 3, "feature", A("enabled", secure, "name", "secure-boot"), NULL);
        close_element(&t, 2, "firmware");
        if (s->firmware == FW_SECURE) element(&t, 2, "loader", A("secure", "yes"), NULL);
    }
    close_element(&t, 1, "os");
    int features = x86 || s->arch == ARCH_AARCH64 || s->firmware == FW_SECURE || windows;
    if (features) {
        open_element(&t, 1, "features", NULL);
        if (x86) {
            element(&t, 2, "acpi", NULL, NULL);
            element(&t, 2, "apic", NULL, NULL);
        } else if (s->arch == ARCH_AARCH64) {
            element(&t, 2, "acpi", NULL, NULL);
            element(&t, 2, "gic", A("version", "3"), NULL);
        }
        if (s->firmware == FW_SECURE) element(&t, 2, "smm", A("state", "on"), NULL);
        if (windows) {
            open_element(&t, 2, "hyperv", A("mode", "custom"));
            element(&t, 3, "relaxed", A("state", "on"), NULL);
            element(&t, 3, "vapic", A("state", "on"), NULL);
            element(&t, 3, "spinlocks", A("state", "on", "retries", "8191"), NULL);
            close_element(&t, 2, "hyperv");
        }
        close_element(&t, 1, "features");
    }
    if (kvm) {
        element(&t, 1, "cpu", A("mode", "host-passthrough", "check", "none"), NULL);
    } else if (x86 || s->arch == ARCH_AARCH64) {
        open_element(&t, 1, "cpu", A("mode", "custom"));
        element(&t, 2, "model", A("fallback", "allow"), x86 ? "qemu64" : "max");
        close_element(&t, 1, "cpu");
    }
    if (windows) {
        open_element(&t, 1, "clock", A("offset", "localtime"));
        element(&t, 2, "timer", A("name", "hypervclock", "present", "yes"), NULL);
        close_element(&t, 1, "clock");
    } else {
        element(&t, 1, "clock", A("offset", "utc"), NULL);
    }
    element(&t, 1, "on_poweroff", NULL, "destroy");
    element(&t, 1, "on_reboot", NULL, "restart");
    element(&t, 1, "on_crash", NULL, "destroy");

    open_element(&t, 1, "devices", NULL);
    if (has_usb) element(&t, 2, "controller", A("type", "usb", "model", "qemu-xhci"), NULL);
    int vd = 0, sd = 0;
    for (size_t i = 0; i < disk_count; i++) {
        const vm_disk *d = &disks[i];
        int index = d->bus == BUS_VIRTIO ? vd++ : sd++;
        char dev[8];
        snprintf(dev, sizeof dev, "%s%c", d->bus == BUS_VIRTIO ? "vd" : "sd", 'a' + index);
        open_element(&t, 2, "disk", A("type", "file", "device", d->cdrom ? "cdrom" : "disk"));
        const char *type = d->cdrom ? "raw" : FORMAT_NAMES[d->raw];
        if (s->iothreads && d->bus == BUS_VIRTIO) {
            element(&t, 3, "driver", A("name", "qemu", "type", type, "iothread", "1"), NULL);
        } else {
            element(&t, 3, "driver", A("name", "qemu", "type", type), NULL);
        }
        element(&t, 3, "source", A("file", d->path), NULL);
        element(&t, 3, "target", A("dev", dev, "bus", BUS_NAMES[d->bus]), NULL);
        if (d->read_only || d->cdrom) element(&t, 3, "readonly", NULL, NULL);
        if (s->discard && !d->read_only && !d->cdrom) element(&t, 3, "transient", NULL, NULL);
        if (d->boot_order) {
            snprintf(number, sizeof number, "%d", d->boot_order);
            element(&t, 3, "boot", A("order", number), NULL);
        }
        close_element(&t, 2, "disk");
    }
    for (size_t i = 0; i < s->share_count; i++) {
        const vm_share *share = &s->shares[i];
        open_element(&t, 2, "filesystem", A("type", "mount", "accessmode", "passthrough"));
        element(&t, 3, "driver", A("type", "virtiofs"), NULL);
        if (system_shares) element(&t, 3, "binary", A("path", sh->path), NULL);
        element(&t, 3, "source", A("dir", share->host), NULL);
        element(&t, 3, "target", A("dir", share->tag), NULL);
        if (share->read_only) element(&t, 3, "readonly", NULL, NULL);
        if (system_shares) {
            char arguments[8][64];
            virtiofsd_arguments(sh, arguments);
            open_element(&t, 3, "qemu:commandline", NULL);
            for (int a = 0; a < 8; a++) {
                element(&t, 4, "qemu:arg", A("value", arguments[a]), NULL);
            }
            close_element(&t, 3, "qemu:commandline");
        }
        close_element(&t, 2, "filesystem");
    }
    if (s->network == NET_USER) {
        open_element(&t, 2, "interface", A("type", "user"));
        element(&t, 3, "model", A("type", "virtio"), NULL);
        close_element(&t, 2, "interface");
    } else if (s->network == NET_BRIDGE) {
        open_element(&t, 2, "interface", A("type", "bridge"));
        element(&t, 3, "source", A("bridge", s->bridge), NULL);
        element(&t, 3, "model", A("type", "virtio"), NULL);
        close_element(&t, 2, "interface");
    }
    if (s->tpm) {
        open_element(&t, 2, "tpm", A("model", "tpm-crb"));
        element(&t, 3, "backend", A("type", "emulator", "version", "2.0"), NULL);
        close_element(&t, 2, "tpm");
    }
    if (s->arch == ARCH_S390X) {
        open_element(&t, 2, "console", A("type", "pty"));
        element(&t, 3, "target", A("type", "sclp", "port", "0"), NULL);
        close_element(&t, 2, "console");
    } else {
        open_element(&t, 2, "serial", A("type", "pty"));
        element(&t, 3, "target", A("port", "0"), NULL);
        close_element(&t, 2, "serial");
        open_element(&t, 2, "console", A("type", "pty"));
        element(&t, 3, "target", A("type", "serial", "port", "0"), NULL);
        close_element(&t, 2, "console");
    }
    open_element(&t, 2, "channel", A("type", "unix"));
    element(&t, 3, "target", A("type", "virtio", "name", "org.qemu.guest_agent.0"), NULL);
    close_element(&t, 2, "channel");
    if (has_usb) {
        element(&t, 2, "input", A("type", "tablet", "bus", "usb"), NULL);
        if (!x86) element(&t, 2, "input", A("type", "keyboard", "bus", "usb"), NULL);
    }
    if (s->display != DISPLAY_NONE) {
        int spice = s->display == DISPLAY_SPICE;
        int gl = s->video == VIDEO_VIRTIO_3D;
        open_element(&t, 2, "graphics", A("type", spice ? "spice" : "vnc"));
        element(&t, 3, "listen", A("type", "none"), NULL);
        if (spice) {
            element(&t, 3, "image", A("compression", "off"), NULL);
            element(&t, 3, "gl", A("enable", gl ? "yes" : "no"), NULL);
        }
        close_element(&t, 2, "graphics");
        if (spice) {
            open_element(&t, 2, "channel", A("type", "spicevmc"));
            element(&t, 3, "target", A("type", "virtio", "name", "com.redhat.spice.0"), NULL);
            close_element(&t, 2, "channel");
        }
        const char *model = s->video == VIDEO_QXL ? "qxl" : s->video == VIDEO_VGA ? "vga" : "virtio";
        open_element(&t, 2, "video", NULL);
        if (gl) {
            open_element(&t, 3, "model", A("type", model, "heads", "1", "primary", "yes"));
            element(&t, 4, "acceleration", A("accel3d", "yes"), NULL);
            close_element(&t, 3, "model");
        } else {
            element(&t, 3, "model", A("type", model, "heads", "1", "primary", "yes"), NULL);
        }
        close_element(&t, 2, "video");
    }
    if (s->spice_audio || s->has_pipewire) {
        if (s->spice_audio) {
            element(&t, 2, "audio", A("id", "1", "type", "spice"), NULL);
        } else {
            element(&t, 2, "audio", A("id", "1", "type", "pipewire", "runtimeDir", s->pipewire), NULL);
        }
        open_element(&t, 2, "sound", A("model", x86 ? "ich9" : "usb"));
        if (x86) element(&t, 3, "codec", A("type", s->microphone ? "duplex" : "output"), NULL);
        element(&t, 3, "audio", A("id", "1"), NULL);
        close_element(&t, 2, "sound");
    }
    for (size_t i = 0; i < s->usb_count + s->camera_count; i++) {
        const char *node = i < s->usb_count ? s->usb[i] : s->cameras[i - s->usb_count].usb;
        snprintf(number, sizeof number, "%d", atoi(node + 13));
        snprintf(number2, sizeof number2, "%d", atoi(node + 17));
        open_element(&t, 2, "hostdev", A("mode", "subsystem", "type", "usb", "managed", "no"));
        open_element(&t, 3, "source", NULL);
        element(&t, 4, "address", A("bus", number, "device", number2), NULL);
        close_element(&t, 3, "source");
        close_element(&t, 2, "hostdev");
    }
    open_element(&t, 2, "rng", A("model", "virtio"));
    element(&t, 3, "backend", A("model", "random"), "/dev/urandom");
    close_element(&t, 2, "rng");
    element(&t, 2, "memballoon", A("model", "virtio"), NULL);
    close_element(&t, 1, "devices");
    if (s->provisioning == PROV_IGNITION) {
        char value[PATH_TEXT + 64];
        snprintf(value, sizeof value, "name=opt/com.coreos/config,file=%s", s->ignition);
        open_element(&t, 1, "qemu:commandline", NULL);
        element(&t, 2, "qemu:arg", A("value", "-fw_cfg"), NULL);
        element(&t, 2, "qemu:arg", A("value", value), NULL);
        close_element(&t, 1, "qemu:commandline");
    }
    close_element(&t, 0, "domain");
    if (t.failed) {
        free(t.data);
        refuse(p, "Could not render the domain");
        return NULL;
    }
    return t.data;
}

/* ----- the cloud-init seed (GuestHome.kt) ----- */

static char *seed_user_data(const vm_spec *s)
{
    char tags[MAX_SHARES + 1][37], paths[MAX_SHARES + 1][40];
    int read_only[MAX_SHARES + 1];
    size_t count = 0;
    if (s->mount_home) {
        snprintf(tags[count], 37, "home");
        snprintf(paths[count], 40, "/mnt/host-home");
        read_only[count++] = s->home == HOME_READ_ONLY;
    }
    if (s->mount_folders) {
        size_t n = 0;
        for (size_t i = 0; i < s->share_count; i++) {
            if (s->home != HOME_NONE && strcmp(s->shares[i].tag, "home") == 0) {
                continue;
            }
            snprintf(tags[count], 37, "%s", s->shares[i].tag);
            snprintf(paths[count], 40, "/mnt/host-folder-%zu", ++n);
            read_only[count++] = s->shares[i].read_only;
        }
    }
    text t = {0};
    add(&t, "#cloud-config\n");
    if (s->install_agent) add(&t, "packages: [qemu-guest-agent]\n");
    if (count > 0) {
        add(&t, "mounts:\n");
        for (size_t i = 0; i < count; i++) {
            add(&t, "  - [ '%s', '%s', virtiofs, '%s,nofail,nodev,nosuid', '0', '0' ]\n", tags[i], paths[i],
                read_only[i] ? "ro" : "rw");
        }
    }
    add(&t, "runcmd:\n");
    for (size_t i = 0; i < count; i++) {
        add(&t, "  - [ mkdir, -p, %s ]\n", paths[i]);
        add(&t, "  - [ sh, -c, \"mountpoint -q %s || mount %s || echo 'rainbow: mount failed at %s' > /dev/console\" ]\n",
            paths[i], paths[i], paths[i]);
    }
    if (s->install_agent) {
        add(&t, "  - [ sh, -c, \"systemctl enable --now qemu-guest-agent.service || echo 'rainbow: guest agent startup "
                "failed' > /dev/console\" ]\n");
    }
    if (t.failed) {
        free(t.data);
        return NULL;
    }
    return t.data;
}

static int write_file(const char *path, const char *content)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        return -1;
    }
    size_t length = strlen(content), done = 0;
    while (done < length) {
        ssize_t n = write(fd, content + done, length - done);
        if (n <= 0) {
            close(fd);
            return -1;
        }
        done += (size_t)n;
    }
    return close(fd);
}

static int run_command(char *const argv[])
{
    char output[4097];
    size_t length;
    int code;
    return rvd_run(argv, 600 * 1000, output, 4096, &length, &code) == RVD_RUN_OK && code == 0;
}

/* buildHomeSeed: null on success, or what went wrong (in `reason`). */
static int build_seed(const vm_spec *s, char *reason, size_t size)
{
    if (exists_follow(s->seed)) {
        snprintf(reason, size, "%s: already exists; refusing to overwrite it", s->seed);
        return -1;
    }
    const char *tmp = getenv("TMPDIR");
    char dir[PATH_MAX];
    snprintf(dir, sizeof dir, "%.3000s/rainbow-seedXXXXXX", tmp && tmp[0] == '/' ? tmp : "/tmp");
    if (mkdtemp(dir) == NULL) {
        snprintf(reason, size, "Could not make a working folder for the cloud-init seed: %s", strerror(errno));
        return -1;
    }
    char user_data[PATH_MAX + 16], meta_data[PATH_MAX + 16], meta[200];
    snprintf(user_data, sizeof user_data, "%s/user-data", dir);
    snprintf(meta_data, sizeof meta_data, "%s/meta-data", dir);
    snprintf(meta, sizeof meta, "instance-id: %s-home\nlocal-hostname: %s\n", s->name, s->name);
    char *data = seed_user_data(s);
    int result = -1;
    if (data == NULL || write_file(user_data, data) != 0 || write_file(meta_data, meta) != 0) {
        snprintf(reason, size, "Could not write the cloud-init seed files: %s", strerror(errno ? errno : EIO));
        goto done;
    }
    static const char *const TOOLS[] = {"/usr/bin/xorriso", "/usr/bin/genisoimage", "/usr/bin/mkisofs"};
    const char *tool = NULL;
    for (int i = 0; i < 3 && tool == NULL; i++) {
        if (exists_follow(TOOLS[i])) {
            tool = TOOLS[i];
        }
    }
    if (tool == NULL) {
        snprintf(reason, size, "Cannot write the cloud-init seed: none of /usr/bin/xorriso, /usr/bin/genisoimage, "
                               "/usr/bin/mkisofs is installed");
        goto done;
    }
    int ok;
    if (strcmp(tool, "/usr/bin/xorriso") == 0) {
        char *argv[] = {(char *)tool, "-as", "mkisofs", "-output", (char *)s->seed, "-volid", "cidata", "-joliet", "-rock",
                        dir, NULL};
        ok = run_command(argv);
    } else {
        char *argv[] = {(char *)tool, "-output", (char *)s->seed, "-volid", "cidata", "-joliet", "-rock", dir, NULL};
        ok = run_command(argv);
    }
    if (!ok) {
        unlink(s->seed);
        snprintf(reason, size, "Could not write the cloud-init seed %s with %s", s->seed, tool);
        goto done;
    }
    result = 0;
done:
    free(data);
    unlink(user_data);
    unlink(meta_data);
    rmdir(dir);
    return result;
}

/* ----- defining (LibvirtDomainManager.define) ----- */

static void quiet(void *data, virErrorPtr error)
{
    (void)data;
    (void)error;
}

static int canonical_uuid(const char *s)
{
    if (strlen(s) != 36) {
        return 0;
    }
    for (int i = 0; i < 36; i++) {
        int dash = i == 8 || i == 13 || i == 18 || i == 23;
        if (dash ? s[i] != '-' : !((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

static const char *connection_hint(int system)
{
    return system ? "Check that libvirt's own authorization lets this user open qemu:///system (polkit, or membership of "
                    "the group that owns /run/libvirt/libvirt-sock). Nothing is run as root for you."
                  : "Check that the service user can open qemu:///session.";
}

/* Returns 0 with the UUID, or -1 with the reason. */
static int define_domain(const vm_spec *s, const char *xml, char uuid[VIR_UUID_STRING_BUFLEN], char *reason, size_t size)
{
    virSetErrorFunc(NULL, quiet);
    const char *uri = uri_of(s);
    char said[320] = "";
    int ok = 0;
    virConnectPtr conn = virConnectOpen(uri);
    if (conn != NULL) {
        const char *type = virConnectGetType(conn);
        char *actual = virConnectGetURI(conn);
        if (type != NULL && strcmp(type, "QEMU") == 0 && actual != NULL && strcmp(actual, uri) == 0) {
            /* an existing name with another UUID is an error, so this never replaces someone else's domain */
            virDomainPtr dom = virDomainDefineXML(conn, xml);
            if (dom != NULL) {
                ok = virDomainGetUUIDString(dom, uuid) == 0;
                virDomainFree(dom);
            }
        }
        free(actual);
    }
    if (!ok) {
        const char *message = virGetLastErrorMessage();
        size_t n = 0;
        for (const unsigned char *c = (const unsigned char *)(message ? message : ""); *c && n < 300; c++) {
            if (*c == '\n') {
                said[n++] = ' ';
            } else if (*c >= 0x20 && *c != 0x7f) {
                said[n++] = (char)*c;
            }
        }
        said[n] = '\0';
        while (n > 0 && said[n - 1] == ' ') {
            said[--n] = '\0';
        }
        char *start = said;
        while (*start == ' ') {
            start++;
        }
        if (strcmp(start, "no error") == 0) {
            start[0] = '\0';
        }
        if (start[0] != '\0') {
            snprintf(reason, size, "libvirt could not define the domain on %s. libvirt said: %s. %s Also check that the name is unused.",
                     uri, start, connection_hint(s->system));
        } else {
            snprintf(reason, size, "libvirt could not define the domain on %s. %s Also check that the name is unused.", uri,
                     connection_hint(s->system));
        }
    } else if (!canonical_uuid(uuid)) {
        snprintf(reason, size, "libvirt did not confirm the domain UUID");
        ok = 0;
    }
    if (conn != NULL) {
        virConnectClose(conn);
    }
    return ok ? 0 : -1;
}

/* ----- notes ----- */

static void home_guest_notes(const vm_spec *s, lines *notes)
{
    if (s->home == HOME_NONE) {
        return;
    }
    char shared[200];
    snprintf(shared, sizeof shared, "Your home folder is attached to the VM as the virtiofs share \"home\" (%s).",
             s->home == HOME_READ_ONLY ? "read-only" : "read and write");
    if (s->guest == GUEST_WINDOWS_11) {
        say(notes, "%s Windows does not mount it by itself: it needs the virtio-win virtiofs driver and WinFsp installed in the guest.", shared);
    } else if (s->provisioning == PROV_CLOUD_INIT && s->mount_home) {
        say(notes, "%s A cloud-init seed asks the guest to mount it at /mnt/host-home at boot. That only happens in a guest that runs cloud-init, and a failure is written to the guest console.", shared);
    } else {
        say(notes, "%s It is not mounted for you in an installed Linux guest. Inside the guest, run: sudo mkdir -p /mnt/host-home && sudo mount -t virtiofs home /mnt/host-home", shared);
    }
}

static void initialization_notes(const vm_spec *s, lines *notes)
{
    int cloud = s->provisioning == PROV_CLOUD_INIT;
    if (cloud && s->install_agent) {
        say(notes, "The NoCloud seed requests qemu-guest-agent on first boot. Check its status in the guest.");
    }
    size_t n = 0;
    for (size_t i = 0; i < s->share_count; i++) {
        if (s->home != HOME_NONE && strcmp(s->shares[i].tag, "home") == 0) {
            continue;
        }
        n++;
        char target[80];
        if (cloud && s->mount_folders) {
            snprintf(target, sizeof target, "Cloud-init will try /mnt/host-folder-%zu.", n);
        } else {
            snprintf(target, sizeof target, "Mount it in the guest.");
        }
        say(notes, "Virtiofs share %s (%s). %s", s->shares[i].tag, s->shares[i].read_only ? "read-only" : "read and write",
            target);
    }
}

static void system_share_notes(const vm_spec *s, const sharing *sh, lines *notes)
{
    if (!s->system || !uses_host_folders(s) || !sh->present) {
        return;
    }
    text readonly = {0};
    size_t count = 0;
    for (size_t i = 0; i < s->share_count; i++) {
        if (s->shares[i].read_only) {
            add(&readonly, "%s%s", count++ ? ", " : "", s->shares[i].tag);
        }
    }
    char access[1400];
    if (count == 0) {
        snprintf(access, sizeof access, "These shares are writable.");
    } else if (count == s->share_count) {
        snprintf(access, sizeof access, "These shares are read-only: libvirt's <readonly/> asks virtiofsd for --readonly.");
    } else {
        snprintf(access, sizeof access, "Read-only: %.1200s, by libvirt's <readonly/>. The other shares are writable.",
                 readonly.data ? readonly.data : "");
    }
    free(readonly.data);
    say(notes,
        "Shared folders on qemu:///system are served by libvirt's root-run virtiofsd, started with --translate-uid and "
        "--translate-gid. Every user and group in the guest, root included, is squashed to your own account on this computer "
        "(user ID %ld, group ID %ld), and that account appears in the guest under the same IDs. Files made from the guest "
        "are owned by you here, and the guest cannot tell its own users apart in the share: file permissions inside the "
        "guest are not a boundary between guest users. %s",
        sh->id.uid, sh->id.gid, access);
}

static void device_notes(const vm_spec *s, const reports *r, lines *notes)
{
    if (s->microphone && s->spice_audio) {
        say(notes, "The microphone reaches the guest through the SPICE record channel. It records from this computer's "
                   "microphone only while the VM viewer is open, and the viewer says so in its title. With no viewer the "
                   "guest hears silence.");
    } else if (s->microphone) {
        say(notes, "The guest can record from this desktop's microphone through PipeWire while the VM runs.");
    }
    for (size_t i = 0; i < s->camera_count; i++) {
        const vm_camera *c = &s->cameras[i];
        json_object *route = camera_route(r, c->video);
        const char *product = field_text(route, "product");
        char name[400];
        if (product != NULL) {
            snprintf(name, sizeof name, "%.300s (%s)", product, c->video);
        } else {
            snprintf(name, sizeof name, "%s", c->video);
        }
        json_object *extra = field(route, "alsoCarries");
        text carried = {0};
        size_t count = extra && json_object_is_type(extra, json_type_array) ? json_object_array_length(extra) : 0;
        for (size_t j = 0; j < count; j++) {
            json_object *e = json_object_array_get_idx(extra, j);
            add(&carried, "%s%s", j ? "; " : "", json_object_is_type(e, json_type_string) ? json_object_get_string(e) : "");
        }
        if (count == 0) {
            say(notes, "Camera %s is passed to the guest as its whole USB device %s. This computer cannot use it while the VM runs.",
                name, c->usb);
        } else {
            say(notes, "Camera %s is passed to the guest as its whole USB device %s. This computer cannot use it while the VM runs, and the guest also gets what else it carries: %s.",
                name, c->usb, carried.data ? carried.data : "");
        }
        free(carried.data);
    }
}

static void system_image_notes(const vm_spec *s, const char *home, lines *notes)
{
    if (!s->system || home == NULL) {
        return;
    }
    char trimmed[PATH_TEXT];
    snprintf(trimmed, sizeof trimmed, "%.4096s", home);
    size_t n = strlen(trimmed);
    while (n > 0 && trimmed[n - 1] == '/') {
        trimmed[--n] = '\0';
    }
    if (n == 0) {
        return;
    }
    const char *first = NULL;
    for (size_t i = 0; i < s->disk_count + 1 && first == NULL; i++) {
        const char *path = i < s->disk_count ? s->disks[i].path
                           : s->provisioning == PROV_CLOUD_INIT ? s->seed
                           : s->provisioning == PROV_IGNITION   ? s->ignition
                                                                : NULL;
        if (path != NULL && strncmp(path, trimmed, n) == 0 && path[n] == '/') {
            first = path;
        }
    }
    if (first != NULL) {
        say(notes,
            "The VM runs as libvirt's QEMU account. If it cannot start because it cannot read %s, move the image to a "
            "folder libvirt can read, such as /var/lib/libvirt/images, or grant that access yourself. This manager changes "
            "no permissions.",
            first);
    }
}

/* ----- the reply ----- */

static void add_list(text *t, const lines *l)
{
    add(t, "[");
    for (size_t i = 0; i < l->count; i++) {
        if (i) add(t, ",");
        add_json(t, l->items[i]);
    }
    add(t, "]");
}

static int finish(text *t, char **reply)
{
    if (t->failed) {
        free(t->data);
        *reply = NULL;
        return -1;
    }
    *reply = t->data;
    return (int)t->used;
}

static int reply_failed(const char *reason, char **reply)
{
    text t = {0};
    add(&t, "{\"type\":\"failed\",\"reason\":");
    add_json(&t, reason);
    add(&t, "}");
    return finish(&t, reply);
}

static int reply_refused(const lines *reasons, char **reply)
{
    text t = {0};
    add(&t, "{\"type\":\"refused\",\"reasons\":");
    add_list(&t, reasons);
    add(&t, "}");
    return finish(&t, reply);
}

static char *home_folder(void)
{
    struct passwd pw, *found = NULL;
    char buffer[16384];
    if (getpwuid_r(getuid(), &pw, buffer, sizeof buffer, &found) != 0 || found == NULL || pw.pw_dir == NULL) {
        return NULL;
    }
    return strdup(pw.pw_dir);
}

static void remove_all(char (*paths)[PATH_TEXT], size_t count)
{
    for (size_t i = 0; i < count; i++) {
        unlink(paths[i]);
    }
}

int rvd_vm_define(const char *spec_text, char **reply)
{
    char reason[9000];
    problem p = {reason, sizeof reason};
    vm_spec *s = calloc(1, sizeof *s);
    if (s == NULL) {
        return reply_failed("Could not read the spec", reply);
    }
    int length;
    reports r;
    memset(&r, 0, sizeof r);
    lines reasons = {0}, notes = {0};
    char *home = NULL, *xml = NULL;
    char (*created)[PATH_TEXT] = NULL;
    if (parse_spec(spec_text, s, &p) != 0) {
        /* Kotlin's decoding failure ended the command with the reason; a daemon operation answers it as a failure */
        length = reply_failed(reason, reply);
        goto done;
    }
    home = home_folder();
    if (resolve_home(s, home, &p) != 0) {
        say(&reasons, "%s", reason);
        length = reply_refused(&reasons, reply);
        goto done;
    }
    if (read_reports(s, &r, &p) != 0) {
        length = reply_failed(reason, reply);
        goto done;
    }
    unmet_host(s, &r, &reasons);
    identity id = {0, 0, 0};
    if (s->system && uses_host_folders(s)) {
        id = read_identity();
    }
    int required[CAP_COUNT], unmet[CAP_COUNT];
    required_capabilities(s, required);
    for (int c = 0; c < CAP_COUNT; c++) {
        unmet[c] = required[c] && !usable(&r, c);
    }
    if (s->discard && r.libvirt_version < 6009000LL) {
        say(&reasons, "Discarding disk changes needs libvirt 6.9 or newer on the selected connection.");
    }
    system_share_problems(s, &r, id, unmet, &reasons);
    sharing sh = system_sharing(&r, id);
    if (r.lib != NULL) {
        unmet_guest(s, &r, &reasons);
    } else {
        say(&reasons, "libvirt: %s", r.lib_unavailable);
    }
    disk_problems(s, &reasons);
    if (reasons.failed) {
        length = reply_failed("Could not check the spec", reply);
        goto done;
    }
    if (reasons.count > 0) {
        length = reply_refused(&reasons, reply);
        goto done;
    }
    xml = render_xml(s, &sh, &p);
    if (xml == NULL) {
        length = reply_failed(reason, reply);
        goto done;
    }
    created = calloc(MAX_DISKS + 1, sizeof *created);
    size_t created_count = 0;
    if (created == NULL) {
        length = reply_failed("Could not read the spec", reply);
        goto done;
    }
    for (size_t i = 0; i < s->disk_count; i++) {
        const vm_disk *d = &s->disks[i];
        if (d->create_gib == -1) {
            continue;
        }
        char size_text[32];
        snprintf(size_text, sizeof size_text, "%lldG", d->create_gib);
        char *argv[] = {"/usr/bin/qemu-img", "create", "-f", (char *)FORMAT_NAMES[d->raw], "--", (char *)d->path, size_text, NULL};
        if (!run_command(argv)) {
            remove_all(created, created_count);
            unlink(d->path);
            snprintf(reason, sizeof reason, "Could not create the disk image %s", d->path);
            length = reply_failed(reason, reply);
            goto done;
        }
        snprintf(created[created_count++], PATH_TEXT, "%s", d->path);
    }
    if (s->provisioning == PROV_CLOUD_INIT && (s->mount_home || s->mount_folders || s->install_agent)) {
        if (build_seed(s, reason, sizeof reason) != 0) {
            remove_all(created, created_count);
            length = reply_failed(reason, reply);
            goto done;
        }
        snprintf(created[created_count++], PATH_TEXT, "%s", s->seed);
    }
    char uuid[VIR_UUID_STRING_BUFLEN] = "";
    if (define_domain(s, xml, uuid, reason, sizeof reason) != 0) {
        remove_all(created, created_count);
        length = reply_failed(reason, reply);
        goto done;
    }
    home_guest_notes(s, &notes);
    initialization_notes(s, &notes);
    system_share_notes(s, &sh, &notes);
    if (s->spice_audio) {
        say(&notes, "SPICE sound plays on this computer while a SPICE viewer is connected.");
    }
    device_notes(s, &r, &notes);
    if (s->discard) {
        say(&notes, "Guest disk changes are discarded at power off. Writes to shared host folders persist.");
    }
    system_image_notes(s, home, &notes);
    text t = {0};
    add(&t, "{\"type\":\"defined\",\"uuid\":");
    add_json(&t, uuid);
    add(&t, ",\"createdDisks\":[");
    for (size_t i = 0; i < created_count; i++) {
        if (i) add(&t, ",");
        add_json(&t, created[i]);
    }
    add(&t, "],\"notes\":");
    add_list(&t, &notes);
    add(&t, "}");
    length = finish(&t, reply);
done:
    free(created);
    free(xml);
    free(home);
    lines_free(&reasons);
    lines_free(&notes);
    reports_free(&r);
    free(s);
    return length;
}

char *rvd_vm_render_spec(const char *spec_text, const char *home, const char *sharing_path, long uid, long gid,
                         int read_only_allowed, char *reason, size_t size)
{
    problem p = {reason, size};
    vm_spec *s = calloc(1, sizeof *s);
    if (s == NULL) {
        refuse(&p, "Could not read the spec");
        return NULL;
    }
    char *xml = NULL;
    if (parse_spec(spec_text, s, &p) == 0 && resolve_home(s, home, &p) == 0) {
        sharing sh;
        memset(&sh, 0, sizeof sh);
        if (sharing_path != NULL) {
            sh.present = 1;
            sh.id.uid = uid;
            sh.id.gid = gid;
            sh.id.known = 1;
            sh.read_only_allowed = read_only_allowed;
            snprintf(sh.path, sizeof sh.path, "%s", sharing_path);
        }
        xml = render_xml(s, &sh, &p);
    }
    free(s);
    return xml;
}
