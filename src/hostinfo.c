#define _GNU_SOURCE

#include "rvd_hostinfo.h"
#include "rvd_providers.h"

#include <dirent.h>
#include <errno.h>
#include <json-c/json.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* The `info` and `host-capabilities` replies, as the Kotlin daemon wrote them (LinuxInfo.kt, HostCapabilityProbe.kt,
 * SystemVirtiofs.kt). The host is read only: files, directory listings, access checks, and the --help of a trusted
 * virtiofsd. */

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
        } else if (c == '\r') {
            put(out, "\\r");
        } else if (c == '\b') {
            put(out, "\\b");
        } else if (c == '\f') {
            put(out, "\\f");
        } else if (c < 0x20) {
            put(out, "\\u%04x", c);
        } else {
            put(out, "%c", c);
        }
    }
    put(out, "\"");
}

/* ----- the host, read only ----- */

static char *read_text(const char *path, size_t limit)
{
    FILE *f = fopen(path, "re");
    if (f == NULL) {
        return NULL;
    }
    char *text = malloc(limit + 1);
    size_t n = text ? fread(text, 1, limit, f) : 0;
    int failed = ferror(f);
    fclose(f);
    if (text == NULL || failed) {
        free(text);
        return NULL;
    }
    text[n] = '\0';
    return text;
}

static int exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

static int accessible(const char *path, int write)
{
    return access(path, write ? R_OK | W_OK : R_OK) == 0;
}

static int executable(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode) && access(path, X_OK) == 0;
}

/* Kotlin RealHost.trustedExecutable: an exact, symlink-free regular executable owned by root that no one else can write. */
static int trusted_executable(const char *path)
{
    struct stat st;
    char real[PATH_MAX];
    return path[0] == '/' && lstat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 &&
           (st.st_mode & (S_IWGRP | S_IWOTH)) == 0 && access(path, X_OK) == 0 && realpath(path, real) != NULL &&
           strcmp(real, path) == 0;
}

typedef struct {
    char **items;
    size_t count;
} listing;

static int compare_names(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/* The entries of `dir` as full paths, sorted, or none when it cannot be read. */
static listing list_dir(const char *dir)
{
    listing l = {NULL, 0};
    DIR *d = opendir(dir);
    if (d == NULL) {
        return l;
    }
    size_t capacity = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) {
            continue;
        }
        if (l.count == capacity) {
            capacity = capacity ? capacity * 2 : 32;
            char **grown = realloc(l.items, capacity * sizeof *grown);
            if (grown == NULL) {
                break;
            }
            l.items = grown;
        }
        if (asprintf(&l.items[l.count], "%s/%s", dir, e->d_name) >= 0) {
            l.count++;
        }
    }
    closedir(d);
    if (l.count > 1) {
        qsort(l.items, l.count, sizeof *l.items, compare_names);
    }
    return l;
}

static void free_listing(listing *l)
{
    for (size_t i = 0; i < l->count; i++) {
        free(l->items[i]);
    }
    free(l->items);
    l->items = NULL;
    l->count = 0;
}

static const char *base_name(const char *path)
{
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

static int digits_only(const char *text, size_t min, size_t max)
{
    size_t n = strlen(text);
    if (n < min || n > max) {
        return 0;
    }
    for (size_t i = 0; i < n; i++) {
        if (text[i] < '0' || text[i] > '9') {
            return 0;
        }
    }
    return 1;
}

static void trim(char *text)
{
    char *start = text;
    while (*start == ' ' || *start == '\n' || *start == '\t' || *start == '\r' || *start == '\f' || *start == '\v') {
        start++;
    }
    size_t n = strlen(start);
    while (n > 0 && (start[n - 1] == ' ' || start[n - 1] == '\n' || start[n - 1] == '\t' || start[n - 1] == '\r' ||
                     start[n - 1] == '\f' || start[n - 1] == '\v')) {
        n--;
    }
    memmove(text, start, n);
    text[n] = '\0';
}

/* ----- info ----- */

static int has_word(const char *list, const char *word)
{
    size_t n = strlen(word);
    for (const char *p = list; *p;) {
        while (*p == ' ' || *p == '\t' || *p == '\n') {
            p++;
        }
        size_t len = strcspn(p, " \t\n");
        if (len == n && strncmp(p, word, n) == 0) {
            return 1;
        }
        p += len;
    }
    return 0;
}

/* Kotlin LinuxKernelFacts.filesystemNames: the last whitespace-separated word of each line. */
static int filesystem_listed(const char *filesystems, const char *name)
{
    const char *line = filesystems;
    while (*line) {
        size_t length = strcspn(line, "\n");
        const char *end = line + length;
        while (end > line && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r')) {
            end--;
        }
        const char *word = end;
        while (word > line && word[-1] != ' ' && word[-1] != '\t') {
            word--;
        }
        if ((size_t)(end - word) == strlen(name) && strncmp(word, name, strlen(name)) == 0) {
            return 1;
        }
        line += length;
        if (*line == '\n') {
            line++;
        }
    }
    return 0;
}

static int clean_absolute(const char *path)
{
    if (path[0] != '/') {
        return 0;
    }
    for (const char *p = path; *p;) {
        p++;
        size_t len = strcspn(p, "/");
        if ((len == 1 && p[0] == '.') || (len == 2 && p[0] == '.' && p[1] == '.')) {
            return 0;
        }
        p += len;
    }
    return 1;
}

static void decode_mount_path(const char *in, char *out, size_t size)
{
    size_t o = 0;
    for (size_t i = 0; in[i] && o + 1 < size; i++) {
        if (in[i] == '\\' && (strncmp(in + i + 1, "040", 3) == 0 || strncmp(in + i + 1, "011", 3) == 0 ||
                              strncmp(in + i + 1, "012", 3) == 0 || strncmp(in + i + 1, "134", 3) == 0)) {
            out[o++] = (char)((in[i + 1] - '0') * 64 + (in[i + 2] - '0') * 8 + (in[i + 3] - '0'));
            i += 3;
        } else {
            out[o++] = in[i];
        }
    }
    out[o] = '\0';
}

/* Kotlin LinuxKernelFacts.cgroup2ControllerPaths: the cgroup.controllers candidates for a unified membership, most
 * specific mount first, without repeats. The caller frees each path. */
size_t rvd_cgroup2_candidates(const char *membership, const char *mountinfo_text, char **paths, size_t max)
{
    char group[PATH_MAX] = "";
    for (const char *line = membership; line && *line;) {
        size_t length = strcspn(line, "\n");
        if (strncmp(line, "0::", 3) == 0 && length - 3 < sizeof group) {
            memcpy(group, line + 3, length - 3);
            group[length - 3] = '\0';
            break;
        }
        line += length + (line[length] == '\n');
    }
    size_t count = 0;
    if (mountinfo_text == NULL || group[0] == '\0' || !clean_absolute(group)) {
        return 0;
    }
    char *mountinfo = strdup(mountinfo_text);
    size_t lengths[256];
    for (char *line = mountinfo; line && *line && count < max && count < 256;) {
        size_t length = strcspn(line, "\n");
        char saved = line[length];
        line[length] = '\0';
        char *separator = strstr(line, " - ");
        if (separator != NULL && strncmp(separator + 3, "cgroup2", 7) == 0 &&
            (separator[10] == ' ' || separator[10] == '\0')) {
            char fields[6][PATH_MAX];
            size_t n = 0;
            for (char *p = line; p < separator && n < 6;) {
                size_t len = strcspn(p, " ");
                if (p + len > separator) {
                    len = (size_t)(separator - p);
                }
                if (len >= PATH_MAX) {
                    len = PATH_MAX - 1;
                }
                memcpy(fields[n], p, len);
                fields[n][len] = '\0';
                n++;
                p += len + 1;
            }
            if (n >= 5) {
                char root[PATH_MAX], mount[PATH_MAX];
                decode_mount_path(fields[3], root, sizeof root);
                decode_mount_path(fields[4], mount, sizeof mount);
                const char *suffix = NULL;
                size_t root_length = strlen(root);
                if (clean_absolute(root) && clean_absolute(mount)) {
                    if (strcmp(root, "/") == 0) {
                        suffix = group;
                    } else if (strcmp(group, root) == 0) {
                        suffix = "";
                    } else if (strncmp(group, root, root_length) == 0 && group[root_length] == '/') {
                        suffix = group + root_length;
                    }
                }
                if (suffix != NULL) {
                    size_t mount_length = strlen(mount), suffix_length = strlen(suffix);
                    while (mount_length > 0 && mount[mount_length - 1] == '/') {
                        mount_length--;
                    }
                    while (suffix_length > 0 && suffix[suffix_length - 1] == '/') {
                        suffix_length--;
                    }
                    char *path = NULL;
                    if (asprintf(&path, "%.*s%.*s/cgroup.controllers", (int)mount_length, mount, (int)suffix_length,
                                 suffix) >= 0) {
                        int repeat = 0;
                        for (size_t i = 0; i < count; i++) {
                            repeat |= strcmp(paths[i], path) == 0;
                        }
                        if (repeat) {
                            free(path);
                        } else {
                            /* stable: after every candidate whose mount root is as long or longer */
                            size_t at = count;
                            while (at > 0 && lengths[at - 1] < root_length) {
                                paths[at] = paths[at - 1];
                                lengths[at] = lengths[at - 1];
                                at--;
                            }
                            paths[at] = path;
                            lengths[at] = root_length;
                            count++;
                        }
                    }
                }
            }
        }
        line[length] = saved;
        line += length + (saved == '\n');
    }
    free(mountinfo);
    return count;
}

/* Kotlin readCurrentControllers: the first candidate that reads. Caller frees. */
static char *current_controllers(void)
{
    char *membership = read_text("/proc/self/cgroup", 64 * 1024);
    char *mountinfo = read_text("/proc/self/mountinfo", 1024 * 1024);
    char *paths[64];
    size_t count = rvd_cgroup2_candidates(membership, mountinfo, paths, 64);
    char *result = NULL;
    for (size_t i = 0; i < count; i++) {
        if (result == NULL) {
            result = read_text(paths[i], 64 * 1024);
        }
        free(paths[i]);
    }
    free(membership);
    free(mountinfo);
    return result;
}

/* The Kotlin daemon listed /proc/self/ns. A daemon with file capabilities cannot list its own /proc directories, so each
 * name is looked up instead, which needs only search permission. */
static int namespace_present(const char *name)
{
    char path[64];
    struct stat st;
    snprintf(path, sizeof path, "/proc/self/ns/%s", name);
    return lstat(path, &st) == 0;
}

int rvd_info_reply(int protocol, char *buf, size_t capacity)
{
    output out = {buf, capacity, 0};
    char *boot = read_text("/proc/sys/kernel/random/boot_id", 256);
    char *filesystems = read_text("/proc/filesystems", 64 * 1024);
    if (boot == NULL || filesystems == NULL) {
        free(boot);
        free(filesystems);
        put(&out, "{\"type\":\"unavailable\",\"reason\":\"Required Linux procfs observations could not be read\"}");
        return out.used;
    }
    trim(boot);
    if (boot[0] == '\0') {
        free(boot);
        free(filesystems);
        put(&out, "{\"type\":\"unavailable\",\"reason\":\"The Linux boot ID is empty\"}");
        return out.used;
    }
    static const char *const features[] = {"USER_NAMESPACES", "MOUNT_NAMESPACES", "PID_NAMESPACES", "NETWORK_NAMESPACES",
                                           "HOSTNAME_NAMESPACES", "CGROUPS", "OVERLAYFS"};
    static const char *const namespaces[] = {"user", "mnt", "pid", "net", "uts"};
    int cgroups = filesystem_listed(filesystems, "cgroup2");
    put(&out, "{\"type\":\"info\",\"observations\":{\"bootId\":");
    put_string(&out, boot);
    put(&out, ",\"states\":{");
    for (size_t i = 0; i < 7; i++) {
        int kernel = i < 5 ? namespace_present(namespaces[i])
                           : i == 5 ? cgroups : filesystem_listed(filesystems, "overlay");
        put(&out, "%s\"%s\":{\"kernel\":%s}", i ? "," : "", features[i], kernel ? "true" : "false");
    }
    char *controllers = cgroups ? current_controllers() : NULL;
    put(&out, "},\"cgroupControllers\":[");
    if (controllers != NULL) {
        const char *sep = "";
        for (char *p = controllers; *p;) {
            while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
                p++;
            }
            size_t len = strcspn(p, " \t\n\r");
            if (len > 0) {
                put(&out, "%s\"%.*s\"", sep, (int)len, p);
                sep = ",";
            }
            p += len;
        }
    }
    put(&out, "]},\"controllersRead\":%s", controllers != NULL ? "true" : "false");
    if (protocol >= 2) {
        put(&out, ",\"compartmentKinds\":[\"ROOTLESS_PODMAN\",\"LIBVIRT_QEMU_SESSION\",\"LIBVIRT_QEMU_SYSTEM\","
                  "\"INTEGRATED_CONTAINER\"]");
    }
    put(&out, "}");
    free(controllers);
    free(boot);
    free(filesystems);
    return out.used;
}

/* ----- host-capabilities ----- */

static const char *const QEMU_MODULE_DIRS[] = {"/usr/lib64/qemu-kvm", "/usr/lib/qemu", "/usr/lib64/qemu",
                                               "/usr/lib/x86_64-linux-gnu/qemu"};
static const char *const QEMU_BINARIES[] = {"/usr/bin/qemu-system-x86_64", "/usr/bin/qemu-kvm", "/usr/libexec/qemu-kvm"};
static const char *const VIRTIOFSD[] = {"/usr/libexec/virtiofsd", "/usr/lib/qemu/virtiofsd", "/usr/lib/virtiofsd",
                                        "/usr/bin/virtiofsd"};
static const char *const FIRMWARE_DIRS[] = {"/etc/qemu/firmware", "/usr/share/qemu/firmware"};
static const char *const SEED_ISO_TOOLS[] = {"/usr/bin/xorriso", "/usr/bin/genisoimage", "/usr/bin/mkisofs"};
static const char *const CDI_SPECS[] = {"/etc/cdi/nvidia.yaml", "/var/run/cdi/nvidia.yaml", "/run/cdi/nvidia.yaml",
                                        "/etc/cdi/nvidia.json"};
static const char *const BRIDGE_CONF[] = {"/etc/qemu/bridge.conf", "/etc/qemu-kvm/bridge.conf"};
static const char *const BRIDGE_HELPERS[] = {"/usr/libexec/qemu-bridge-helper", "/usr/lib/qemu/qemu-bridge-helper",
                                             "/usr/lib64/qemu-kvm/qemu-bridge-helper"};

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static const char *first_existing(const char *const *paths, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        if (exists(paths[i])) {
            return paths[i];
        }
    }
    return NULL;
}

static void evidence(output *out, int *first, const char *capability, const char *status, const char *basis,
                     const char *format, ...)
{
    char detail[2048];
    va_list args;
    va_start(args, format);
    vsnprintf(detail, sizeof detail, format, args);
    va_end(args);
    put(out, "%s{\"capability\":\"%s\",\"status\":\"%s\",\"basis\":\"%s\",\"detail\":", *first ? "" : ",", capability,
        status, basis);
    put_string(out, detail);
    put(out, "}");
    *first = 0;
}

#define OBSERVED "OBSERVED"
#define INFERRED "INFERRED"
#define AVAILABLE "AVAILABLE"
#define UNAVAILABLE "UNAVAILABLE"
#define UNKNOWN "UNKNOWN"

static void probe_kvm(output *out, int *first)
{
    if (!exists("/dev/kvm")) {
        char *cpuinfo = read_text("/proc/cpuinfo", 4 * 1024 * 1024);
        int flag = -1;
        if (cpuinfo != NULL) {
            for (char *line = cpuinfo; *line;) {
                size_t length = strcspn(line, "\n");
                if (strncmp(line, "flags", 5) == 0) {
                    char saved = line[length];
                    line[length] = '\0';
                    char *colon = strchr(line, ':');
                    char *flags = colon ? colon + 1 : line;
                    flag = has_word(flags, "vmx") || has_word(flags, "svm");
                    line[length] = saved;
                    break;
                }
                line += length + (line[length] == '\n');
            }
        }
        free(cpuinfo);
        evidence(out, first, "KVM_DEVICE", UNAVAILABLE, OBSERVED, "%s",
                 flag < 0 ? "/dev/kvm is absent and the CPU flags could not be read"
                 : flag == 0
                     ? "/dev/kvm is absent and the CPU reports no vmx or svm flag"
                     : "/dev/kvm is absent although the CPU reports hardware virtualization; enable it in firmware or load "
                       "the kvm module");
        return;
    }
    if (accessible("/dev/kvm", 1)) {
        evidence(out, first, "KVM_DEVICE", AVAILABLE, OBSERVED, "/dev/kvm opens read-write for the service user");
    } else {
        evidence(out, first, "KVM_DEVICE", UNAVAILABLE, OBSERVED,
                 "/dev/kvm exists but the service user cannot open it read-write; check the kvm group");
    }
}

static void probe_nested(output *out, int *first)
{
    static const char *const modules[] = {"kvm_intel", "kvm_amd"};
    for (size_t i = 0; i < 2; i++) {
        char path[96];
        snprintf(path, sizeof path, "/sys/module/%s/parameters/nested", modules[i]);
        char *value = read_text(path, 64);
        if (value == NULL) {
            continue;
        }
        trim(value);
        int yes = strcmp(value, "Y") == 0 || strcmp(value, "y") == 0 || strcmp(value, "1") == 0;
        int no = strcmp(value, "N") == 0 || strcmp(value, "n") == 0 || strcmp(value, "0") == 0;
        if (yes || no) {
            evidence(out, first, "NESTED_VIRTUALIZATION", yes ? AVAILABLE : UNAVAILABLE, OBSERVED, "%s nested=%s",
                     modules[i], value);
        } else {
            evidence(out, first, "NESTED_VIRTUALIZATION", UNKNOWN, OBSERVED, "%s reported an unrecognized nested value",
                     modules[i]);
        }
        free(value);
        return;
    }
    evidence(out, first, "NESTED_VIRTUALIZATION", UNKNOWN, OBSERVED,
             "No kvm_intel or kvm_amd module parameter is readable");
}

/* XDG_RUNTIME_DIR when absolute, without trailing slashes, or NULL. */
static const char *runtime_dir(char *buf, size_t size)
{
    const char *dir = getenv("XDG_RUNTIME_DIR");
    if (dir == NULL || dir[0] != '/') {
        return NULL;
    }
    size_t n = strlen(dir);
    while (n > 0 && dir[n - 1] == '/') {
        n--;
    }
    snprintf(buf, size, "%.*s", (int)n, dir);
    return buf;
}

static void probe_libvirt_session(output *out, int *first)
{
    char dir[PATH_MAX];
    if (runtime_dir(dir, sizeof dir) == NULL) {
        evidence(out, first, "LIBVIRT_SESSION", UNKNOWN, OBSERVED, "XDG_RUNTIME_DIR is not an absolute path");
        return;
    }
    char sockets[2][PATH_MAX + 32];
    snprintf(sockets[0], sizeof sockets[0], "%s/libvirt/virtqemud-sock", dir);
    snprintf(sockets[1], sizeof sockets[1], "%s/libvirt/libvirt-sock", dir);
    for (size_t i = 0; i < 2; i++) {
        if (exists(sockets[i])) {
            evidence(out, first, "LIBVIRT_SESSION", AVAILABLE, OBSERVED, "qemu:///session socket %s exists", sockets[i]);
            return;
        }
    }
    int installed = exists("/usr/bin/virsh") || exists("/usr/sbin/virtqemud") || exists("/usr/sbin/libvirtd");
    evidence(out, first, "LIBVIRT_SESSION", installed ? UNKNOWN : UNAVAILABLE, INFERRED, "%s",
             installed ? "No session socket yet; libvirt is installed and may start its user daemon on first use"
                       : "No session socket and no libvirt client or daemon is installed");
}

static void probe_libvirt_system(output *out, int *first)
{
    static const char *const sockets[] = {"/run/libvirt/virtqemud-sock", "/run/libvirt/libvirt-sock"};
    const char *socket = first_existing(sockets, COUNT(sockets));
    if (socket == NULL) {
        evidence(out, first, "LIBVIRT_SYSTEM", UNAVAILABLE, OBSERVED, "No qemu:///system socket under /run/libvirt");
    } else if (accessible(socket, 1)) {
        evidence(out, first, "LIBVIRT_SYSTEM", AVAILABLE, OBSERVED,
                 "%s is reachable by file permission; whether libvirt authorizes this user is decided by opening "
                 "qemu:///system, not by this check",
                 socket);
    } else {
        evidence(out, first, "LIBVIRT_SYSTEM", UNAVAILABLE, OBSERVED,
                 "%s exists but the service user cannot open it; the libvirt group grants that", socket);
    }
}

static void probe_swtpm(output *out, int *first)
{
    static const char *const tpms[] = {"/usr/bin/swtpm", "/usr/local/bin/swtpm"};
    static const char *const setups[] = {"/usr/bin/swtpm_setup", "/usr/local/bin/swtpm_setup"};
    const char *tpm = first_existing(tpms, 2);
    const char *setup = first_existing(setups, 2);
    if (tpm != NULL && setup != NULL) {
        evidence(out, first, "SWTPM", AVAILABLE, OBSERVED, "Found %s and %s", tpm, setup);
    } else if (tpm != NULL) {
        evidence(out, first, "SWTPM", UNAVAILABLE, OBSERVED, "swtpm is installed but swtpm_setup is missing");
    } else {
        evidence(out, first, "SWTPM", UNAVAILABLE, OBSERVED, "swtpm is not installed");
    }
}

static int json_string_listed(json_object *array, const char *wanted)
{
    if (array == NULL || !json_object_is_type(array, json_type_array)) {
        return 0;
    }
    for (size_t i = 0; i < json_object_array_length(array); i++) {
        json_object *item = json_object_array_get_idx(array, i);
        if (item != NULL && json_object_is_type(item, json_type_string) && strcmp(json_object_get_string(item), wanted) == 0) {
            return 1;
        }
    }
    return 0;
}

/* Kotlin parseFirmwareDescriptor: -1 when not a descriptor, else bit 1 = x86_64 UEFI, bit 2 = secure boot enrolled. */
static int firmware_descriptor(const char *text)
{
    json_object *root = json_tokener_parse(text);
    if (root == NULL || !json_object_is_type(root, json_type_object)) {
        json_object_put(root);
        return -1;
    }
    json_object *interfaces = NULL, *features = NULL, *targets = NULL;
    json_object_object_get_ex(root, "interface-types", &interfaces);
    json_object_object_get_ex(root, "features", &features);
    json_object_object_get_ex(root, "targets", &targets);
    int x86 = 0, bad = 0;
    if (targets != NULL && json_object_is_type(targets, json_type_array)) {
        for (size_t i = 0; i < json_object_array_length(targets); i++) {
            json_object *target = json_object_array_get_idx(targets, i), *arch = NULL;
            if (target != NULL && json_object_is_type(target, json_type_object) &&
                json_object_object_get_ex(target, "architecture", &arch)) {
                /* Kotlin's jsonPrimitive throws on an object or array: the descriptor is then unreadable */
                if (arch != NULL && (json_object_is_type(arch, json_type_object) || json_object_is_type(arch, json_type_array))) {
                    bad = 1;
                } else if (json_object_is_type(arch, json_type_string) && strcmp(json_object_get_string(arch), "x86_64") == 0) {
                    x86 = 1;
                }
            }
        }
    }
    int uefi = json_string_listed(interfaces, "uefi") && x86;
    int secure = uefi && json_string_listed(features, "secure-boot") && json_string_listed(features, "enrolled-keys");
    json_object_put(root);
    return bad ? -1 : (uefi ? 1 : 0) | (secure ? 2 : 0);
}

static void probe_firmware(output *out, int *first)
{
    char uefi[4096] = "", secure[4096] = "";
    char seen[64][256];
    size_t seen_count = 0;
    int unreadable = 0;
    for (size_t d = 0; d < COUNT(FIRMWARE_DIRS); d++) {
        listing l = list_dir(FIRMWARE_DIRS[d]);
        for (size_t i = 0; i < l.count; i++) {
            size_t n = strlen(l.items[i]);
            if (n < 5 || strcmp(l.items[i] + n - 5, ".json") != 0) {
                continue;
            }
            const char *name = base_name(l.items[i]);
            int repeat = 0;
            for (size_t s = 0; s < seen_count; s++) {
                repeat |= strcmp(seen[s], name) == 0;
            }
            if (repeat) {
                continue;
            }
            if (seen_count < 64) {
                snprintf(seen[seen_count++], sizeof seen[0], "%s", name);
            }
            char *text = read_text(l.items[i], 1024 * 1024);
            int parsed = text ? firmware_descriptor(text) : -1;
            free(text);
            if (parsed < 0) {
                unreadable++;
                continue;
            }
            if (parsed & 1) {
                snprintf(uefi + strlen(uefi), sizeof uefi - strlen(uefi), "%s%s", uefi[0] ? ", " : "", name);
            }
            if (parsed & 2) {
                snprintf(secure + strlen(secure), sizeof secure - strlen(secure), "%s%s", secure[0] ? ", " : "", name);
            }
        }
        free_listing(&l);
    }
    if (uefi[0]) {
        evidence(out, first, "OVMF_UEFI", AVAILABLE, OBSERVED, "x86_64 UEFI descriptors: %s", uefi);
    } else if (unreadable > 0) {
        evidence(out, first, "OVMF_UEFI", UNAVAILABLE, OBSERVED, "No x86_64 UEFI firmware descriptor found (%d unreadable)",
                 unreadable);
    } else {
        evidence(out, first, "OVMF_UEFI", UNAVAILABLE, OBSERVED, "No x86_64 UEFI firmware descriptor found");
    }
    if (secure[0]) {
        evidence(out, first, "OVMF_SECURE_BOOT", AVAILABLE, OBSERVED, "Secure boot with enrolled keys: %s", secure);
    } else {
        evidence(out, first, "OVMF_SECURE_BOOT", UNAVAILABLE, OBSERVED, "No descriptor offers secure boot with enrolled keys");
    }
}

/* Kotlin's lists(help, option): the option, not inside a longer word or option. */
static int lists_option(const char *help, const char *option)
{
    size_t n = strlen(option);
    for (const char *p = strstr(help, option); p != NULL; p = strstr(p + 1, option)) {
        int before = p > help && (p[-1] == '-' || p[-1] == '_' || (p[-1] >= '0' && p[-1] <= '9') ||
                                  (p[-1] >= 'a' && p[-1] <= 'z') || (p[-1] >= 'A' && p[-1] <= 'Z'));
        char c = p[n];
        int after = c == '-' || c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
        if (!before && !after) {
            return 1;
        }
    }
    return 0;
}

typedef struct {
    char path[64];
    int found;          /* facts are valid */
    int translate_ids;
    int read_only;
    char problem[256];
} virtiofsd_findings;

static void probe_virtiofsd(virtiofsd_findings *f)
{
    memset(f, 0, sizeof *f);
    const char *path = first_existing(VIRTIOFSD, COUNT(VIRTIOFSD));
    if (path == NULL) {
        snprintf(f->problem, sizeof f->problem, "virtiofsd is not installed");
        return;
    }
    if (!trusted_executable(path)) {
        snprintf(f->problem, sizeof f->problem,
                 "%s is not an exact executable owned by root that only root can write, so it was not run or trusted", path);
        return;
    }
    size_t capacity = 256 * 1024;
    char *help = malloc(capacity + 1);
    size_t length = 0;
    int code = -1;
    char *argv[] = {(char *)path, "--help", NULL};
    if (help == NULL || rvd_run(argv, 5000, help, capacity, &length, &code) != RVD_RUN_OK || code != 0) {
        free(help);
        snprintf(f->problem, sizeof f->problem, "%s --help did not answer, so what it supports is not known", path);
        return;
    }
    help[length] = '\0';
    snprintf(f->path, sizeof f->path, "%s", path);
    f->found = 1;
    f->translate_ids = lists_option(help, "--translate-uid") && lists_option(help, "--translate-gid");
    f->read_only = lists_option(help, "--readonly");
    free(help);
}

static void daemon_evidence(output *out, int *first, const char *capability, const virtiofsd_findings *f,
                            const char *options, const char *tail, int supported)
{
    if (!f->found) {
        evidence(out, first, capability, UNAVAILABLE, OBSERVED, "%s", f->problem[0] ? f->problem : "virtiofsd was not verified");
    } else if (supported) {
        evidence(out, first, capability, AVAILABLE, OBSERVED, "%s lists %s%s", f->path, options, tail);
    } else {
        evidence(out, first, capability, UNAVAILABLE, OBSERVED, "%s does not list %s", f->path, options);
    }
}

static void probe_module(output *out, int *first, const char *capability, const char *file, const char *label)
{
    for (size_t i = 0; i < COUNT(QEMU_MODULE_DIRS); i++) {
        char path[256];
        snprintf(path, sizeof path, "%s/%s", QEMU_MODULE_DIRS[i], file);
        if (exists(path)) {
            evidence(out, first, capability, AVAILABLE, OBSERVED, "Found %s", path);
            return;
        }
    }
    if (first_existing(QEMU_BINARIES, COUNT(QEMU_BINARIES)) == NULL) {
        evidence(out, first, capability, UNKNOWN, INFERRED, "QEMU is not installed, so the %s could not be checked", label);
    } else {
        evidence(out, first, capability, UNAVAILABLE, OBSERVED, "%s is not installed under any QEMU module directory", file);
    }
}

static void probe_nvidia_cdi(output *out, int *first)
{
    const char *spec = first_existing(CDI_SPECS, COUNT(CDI_SPECS));
    if (spec != NULL) {
        evidence(out, first, "NVIDIA_CDI", AVAILABLE, OBSERVED, "CDI spec %s exists", spec);
        return;
    }
    static const char *const tools[] = {"/usr/bin/nvidia-ctk", "/usr/local/bin/nvidia-ctk"};
    const char *tool = first_existing(tools, 2);
    if (tool != NULL) {
        evidence(out, first, "NVIDIA_CDI", UNAVAILABLE, OBSERVED,
                 "No CDI spec yet; %s can generate /etc/cdi/nvidia.yaml (a host change, not made here)", tool);
    } else {
        evidence(out, first, "NVIDIA_CDI", UNAVAILABLE, OBSERVED, "No NVIDIA CDI spec and no nvidia-ctk to generate one");
    }
}

static void probe_nvidia_nodes(output *out, int *first)
{
    const char *control = "/dev/nvidiactl";
    if (!exists(control)) {
        evidence(out, first, "NVIDIA_DEVICE_NODES", UNAVAILABLE, OBSERVED, "No %s; the NVIDIA driver is not loaded", control);
        return;
    }
    listing dev = list_dir("/dev");
    size_t gpus = 0, open = 0;
    for (size_t i = 0; i < dev.count; i++) {
        const char *name = base_name(dev.items[i]);
        if (strncmp(name, "nvidia", 6) == 0 && digits_only(name + 6, 1, 64)) {
            gpus++;
            open += accessible(dev.items[i], 1);
        }
    }
    free_listing(&dev);
    if (!accessible(control, 1)) {
        evidence(out, first, "NVIDIA_DEVICE_NODES", UNAVAILABLE, OBSERVED, "%s exists but the service user cannot open it",
                 control);
    } else if (gpus == 0) {
        evidence(out, first, "NVIDIA_DEVICE_NODES", UNAVAILABLE, OBSERVED, "%s opens but no /dev/nvidiaN device exists",
                 control);
    } else if (open == 0) {
        evidence(out, first, "NVIDIA_DEVICE_NODES", UNAVAILABLE, OBSERVED,
                 "%zu NVIDIA device node(s) exist but none opens for the service user", gpus);
    } else {
        evidence(out, first, "NVIDIA_DEVICE_NODES", AVAILABLE, OBSERVED, "%s and %zu GPU node(s) open for the service user",
                 control, gpus);
    }
}

static void probe_render_node(output *out, int *first)
{
    listing dri = list_dir("/dev/dri");
    size_t nodes = 0;
    const char *open = NULL;
    for (size_t i = 0; i < dri.count; i++) {
        if (strncmp(base_name(dri.items[i]), "renderD", 7) == 0) {
            nodes++;
            if (open == NULL && accessible(dri.items[i], 1)) {
                open = dri.items[i];
            }
        }
    }
    if (nodes == 0) {
        evidence(out, first, "DRI_RENDER_NODE", UNAVAILABLE, OBSERVED, "No DRM render node under /dev/dri");
    } else if (open != NULL) {
        evidence(out, first, "DRI_RENDER_NODE", AVAILABLE, OBSERVED, "Render node %s opens for the service user", open);
    } else {
        evidence(out, first, "DRI_RENDER_NODE", UNAVAILABLE, OBSERVED,
                 "%zu render node(s) exist but none opens for the service user; check the render group", nodes);
    }
    free_listing(&dri);
}

/* ----- bridges (Kotlin parseBridgePolicy, allowedBridges) ----- */

typedef struct {
    char names[64][64];
    size_t count;
} name_set;

static void name_add(name_set *set, const char *name)
{
    for (size_t i = 0; i < set->count; i++) {
        if (strcmp(set->names[i], name) == 0) {
            return;
        }
    }
    if (set->count < 64 && strlen(name) < 64) {
        snprintf(set->names[set->count++], 64, "%s", name);
    }
}

static int name_has(const name_set *set, const char *name)
{
    for (size_t i = 0; i < set->count; i++) {
        if (strcmp(set->names[i], name) == 0) {
            return 1;
        }
    }
    return 0;
}

static void bridge_policy(const char *text, name_set *allow, name_set *deny, int depth)
{
    char *copy = strdup(text);
    if (copy == NULL) {
        return;
    }
    for (char *line = copy; *line;) {
        size_t length = strcspn(line, "\n");
        char saved = line[length];
        line[length] = '\0';
        char *hash = strchr(line, '#');
        if (hash) {
            *hash = '\0';
        }
        char words[3][256];
        size_t n = 0;
        for (char *p = line; *p && n < 3;) {
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\f' || *p == '\v') {
                p++;
            }
            if (!*p) {
                break;
            }
            size_t len = strcspn(p, " \t\r\f\v");
            snprintf(words[n++], sizeof words[0], "%.*s", (int)len, p);
            p += len;
        }
        if (n == 2) {
            if (strcmp(words[0], "allow") == 0) {
                name_add(allow, words[1]);
            } else if (strcmp(words[0], "deny") == 0) {
                name_add(deny, words[1]);
            } else if (strcmp(words[0], "include") == 0 && depth < 4) {
                char *included = read_text(words[1], 64 * 1024);
                if (included != NULL) {
                    bridge_policy(included, allow, deny, depth + 1);
                    free(included);
                }
            }
        }
        line[length] = saved;
        line += length + (saved == '\n');
    }
    free(copy);
}

static int compare_strings(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

typedef struct {
    name_set names;
    int readable;
    const char *source;
} bridges;

static void allowed_bridges(bridges *b)
{
    memset(b, 0, sizeof *b);
    b->source = first_existing(BRIDGE_CONF, COUNT(BRIDGE_CONF));
    if (b->source == NULL) {
        return;
    }
    char *text = read_text(b->source, 64 * 1024);
    if (text == NULL) {
        return;
    }
    b->readable = 1;
    name_set allow = {{{0}}, 0}, deny = {{{0}}, 0};
    bridge_policy(text, &allow, &deny, 0);
    free(text);
    if (name_has(&deny, "all")) {
        return;
    }
    if (name_has(&allow, "all")) {
        qsort(deny.names, deny.count, sizeof deny.names[0], compare_strings);
        name_add(&b->names, "all");
        for (size_t i = 0; i < deny.count; i++) {
            char negated[64];
            if (strlen(deny.names[i]) < 63) {
                snprintf(negated, sizeof negated, "!%s", deny.names[i]);
                name_add(&b->names, negated);
            }
        }
        return;
    }
    for (size_t i = 0; i < allow.count; i++) {
        if (!name_has(&deny, allow.names[i])) {
            name_add(&b->names, allow.names[i]);
        }
    }
    qsort(b->names.names, b->names.count, sizeof b->names.names[0], compare_strings);
}

static void probe_bridge_helper(output *out, int *first, const bridges *b)
{
    const char *helper = first_existing(BRIDGE_HELPERS, COUNT(BRIDGE_HELPERS));
    if (helper == NULL) {
        evidence(out, first, "QEMU_BRIDGE_HELPER", UNAVAILABLE, OBSERVED, "qemu-bridge-helper is not installed");
    } else if (b->source == NULL) {
        evidence(out, first, "QEMU_BRIDGE_HELPER", UNAVAILABLE, OBSERVED, "%s exists but no bridge.conf allows any bridge",
                 helper);
    } else if (!b->readable) {
        evidence(out, first, "QEMU_BRIDGE_HELPER", UNKNOWN, OBSERVED, "%s could not be read", b->source);
    } else if (b->names.count == 0) {
        evidence(out, first, "QEMU_BRIDGE_HELPER", UNAVAILABLE, OBSERVED, "%s allows no bridge", b->source);
    } else {
        char names[1024] = "";
        for (size_t i = 0; i < b->names.count; i++) {
            snprintf(names + strlen(names), sizeof names - strlen(names), "%s%s", i ? ", " : "", b->names.names[i]);
        }
        evidence(out, first, "QEMU_BRIDGE_HELPER", AVAILABLE, OBSERVED,
                 "%s with %s allowing %s; the helper must also be setuid, which was not checked", helper, b->source, names);
    }
}

/* ----- devices and cameras ----- */

static int video_node(const char *path)
{
    return strncmp(path, "/dev/video", 10) == 0 && digits_only(path + 10, 1, 32);
}

static int usb_bus_dir(const char *path)
{
    return strncmp(path, "/dev/bus/usb/", 13) == 0 && digits_only(path + 13, 3, 3);
}

static int usb_device_node(const char *path)
{
    return strncmp(path, "/dev/bus/usb/", 13) == 0 && strlen(path) == 20 && path[16] == '/' &&
           strspn(path + 13, "0123456789") == 3 && digits_only(path + 17, 3, 3);
}

static const char *usb_function_name(const char *class_code, char *buf, size_t size)
{
    char code[64];
    snprintf(code, sizeof code, "%s", class_code);
    trim(code);
    for (char *p = code; *p; p++) {
        if (*p >= 'A' && *p <= 'Z') {
            *p = (char)(*p - 'A' + 'a');
        }
    }
    if (strcmp(code, "0e") == 0) {
        return NULL;
    }
    if (strcmp(code, "01") == 0) {
        return "audio, such as a microphone";
    }
    if (strcmp(code, "03") == 0) {
        return "input, such as buttons";
    }
    if (strcmp(code, "08") == 0) {
        return "storage";
    }
    if (strcmp(code, "ff") == 0) {
        return "a vendor-specific function";
    }
    if (code[0] == '\0') {
        return "a function the probe could not read";
    }
    snprintf(buf, size, "another function (USB class %s)", code);
    return buf;
}

static int usb_device_dir(const char *dir)
{
    char path[PATH_MAX + 16];
    snprintf(path, sizeof path, "%s/busnum", dir);
    if (!exists(path)) {
        return 0;
    }
    snprintf(path, sizeof path, "%s/devnum", dir);
    return exists(path);
}

static int small_number(const char *dir, const char *file)
{
    char path[PATH_MAX + 16];
    snprintf(path, sizeof path, "%s/%s", dir, file);
    char *text = read_text(path, 64);
    if (text == NULL) {
        return -1;
    }
    trim(text);
    int ok = (text[0] == '-' || text[0] == '+') ? digits_only(text + 1, 1, 9) : digits_only(text, 1, 10);
    long value = ok ? strtol(text, NULL, 10) : -1;
    free(text);
    return ok && value >= 0 && value <= 999 ? (int)value : -1;
}

static void camera_route(output *out, const char *node, const listing *usb)
{
    const char *name = base_name(node);
    char link_path[PATH_MAX], dir[PATH_MAX], reason[600];
    snprintf(link_path, sizeof link_path, "/sys/class/video4linux/%s/device", name);
    put(out, "{\"videoNode\":");
    put_string(out, node);
    if (realpath(link_path, dir) == NULL) {
        snprintf(reason, sizeof reason,
                 "This computer does not say which device %s belongs to, so it cannot be given to a virtual machine.", node);
        goto none;
    }
    for (int depth = 0; strncmp(dir, "/sys/", 5) == 0 && depth < 8 && !usb_device_dir(dir); depth++) {
        char *slash = strrchr(dir, '/');
        if (slash == NULL || slash == dir) {
            dir[0] = '\0';
            break;
        }
        *slash = '\0';
    }
    if (strncmp(dir, "/sys/", 5) != 0 || !usb_device_dir(dir)) {
        snprintf(reason, sizeof reason,
                 "%s is not a USB camera (built-in, PCI or virtual), and a virtual machine can be given a USB device only.",
                 node);
        goto none;
    }
    int bus = small_number(dir, "busnum"), device = small_number(dir, "devnum");
    if (bus < 0 || device < 0) {
        snprintf(reason, sizeof reason, "The USB bus position of %s could not be read.", node);
        goto none;
    }
    char usb_node[32];
    snprintf(usb_node, sizeof usb_node, "/dev/bus/usb/%03d/%03d", bus, device);
    int listed = 0;
    for (size_t i = 0; i < usb->count; i++) {
        listed |= strcmp(usb->items[i], usb_node) == 0;
    }
    if (!listed) {
        snprintf(reason, sizeof reason, "The USB device of %s (%s) is not one this computer lets the service use.", node,
                 usb_node);
        goto none;
    }
    put(out, ",\"usbNode\":\"%s\",\"product\":", usb_node);
    char product_path[PATH_MAX + 16];
    snprintf(product_path, sizeof product_path, "%s/product", dir);
    char *product = read_text(product_path, 4096);
    int product_ok = 0;
    if (product != NULL) {
        trim(product);
        product_ok = product[0] != '\0' && strlen(product) <= 128;
        for (const char *p = product; product_ok && *p; p++) {
            product_ok = (unsigned char)*p >= 0x20 && *p != 0x7f;
        }
    }
    if (product_ok) {
        put_string(out, product);
    } else {
        put(out, "null");
    }
    free(product);
    put(out, ",\"alsoCarries\":[");
    const char *device_name = base_name(dir);
    size_t device_length = strlen(device_name);
    listing children = list_dir(dir);
    char carried[16][96];
    size_t carried_count = 0;
    for (size_t i = 0; i < children.count; i++) {
        const char *child = base_name(children.items[i]);
        /* DEVICE:N.M */
        if (strncmp(child, device_name, device_length) != 0 || child[device_length] != ':') {
            continue;
        }
        const char *rest = child + device_length + 1;
        size_t major = strspn(rest, "0123456789");
        if (major == 0 || rest[major] != '.' || !digits_only(rest + major + 1, 1, 16)) {
            continue;
        }
        char class_path[PATH_MAX + 32], buf[96];
        snprintf(class_path, sizeof class_path, "%s/bInterfaceClass", children.items[i]);
        char *code = read_text(class_path, 64);
        const char *function = usb_function_name(code ? code : "", buf, sizeof buf);
        free(code);
        if (function == NULL) {
            continue;
        }
        int seen = 0;
        for (size_t c = 0; c < carried_count; c++) {
            seen |= strcmp(carried[c], function) == 0;
        }
        if (!seen && carried_count < 16) {
            put(out, "%s", carried_count ? "," : "");
            put_string(out, function);
            snprintf(carried[carried_count++], sizeof carried[0], "%s", function);
        }
    }
    free_listing(&children);
    put(out, "],\"reason\":null}");
    return;
none:
    put(out, ",\"usbNode\":null,\"product\":null,\"alsoCarries\":[],\"reason\":");
    put_string(out, reason);
    put(out, "}");
}

/* ----- tools ----- */

static void tool(output *out, int *first, const char *id, const char *status, const char *format, ...)
{
    char detail[512];
    va_list args;
    va_start(args, format);
    vsnprintf(detail, sizeof detail, format, args);
    va_end(args);
    put(out, "%s{\"id\":\"%s\",\"status\":\"%s\",\"detail\":", *first ? "" : ",", id, status);
    put_string(out, detail);
    put(out, "}");
    *first = 0;
}

static const char PYTHON_TOOL_PROBE[] =
    "import json\n"
    "def check(kind):\n"
    "    try:\n"
    "        if kind == \"libvirt\":\n"
    "            import libvirt\n"
    "        else:\n"
    "            import gi\n"
    "            gi.require_version(\"Gtk\", \"3.0\")\n"
    "            if kind == \"spice\":\n"
    "                gi.require_version(\"SpiceClientGLib\", \"2.0\")\n"
    "                gi.require_version(\"SpiceClientGtk\", \"3.0\")\n"
    "                from gi.repository import Gtk, SpiceClientGLib, SpiceClientGtk\n"
    "            else:\n"
    "                gi.require_version(\"GtkVnc\", \"2.0\")\n"
    "                from gi.repository import Gtk, GtkVnc\n"
    "        return True\n"
    "    except Exception:\n"
    "        return False\n"
    "print(json.dumps({kind: check(kind) for kind in (\"libvirt\", \"spice\", \"vnc\")}))";

static void probe_tools(output *out)
{
    int first = 1;
    char dir[PATH_MAX];
    const char *runtime = runtime_dir(dir, sizeof dir);
    const char *display = getenv("WAYLAND_DISPLAY");
    int wayland = 0;
    if (runtime != NULL && display != NULL && strncmp(display, "wayland-", 8) == 0 && digits_only(display + 8, 1, 32)) {
        char socket[PATH_MAX + 64];
        snprintf(socket, sizeof socket, "%s/%s", runtime, display);
        wayland = accessible(socket, 1);
    }
    tool(out, &first, "WAYLAND_SOCKET", wayland ? AVAILABLE : UNAVAILABLE, "%s",
         wayland ? "The desktop Wayland socket is accessible" : "No accessible session Wayland socket was reported");
    int img = executable("/usr/bin/qemu-img");
    tool(out, &first, "QEMU_IMG", img ? AVAILABLE : UNAVAILABLE, img ? "Executable at %s" : "No executable at %s",
         "/usr/bin/qemu-img");
    int python = executable("/usr/bin/python3");
    /* -1 unknown (could not ask), 0 or 1 per module */
    int modules[3] = {-1, -1, -1};
    if (python) {
        char text[8193];
        size_t length = 0;
        int code = -1;
        char *argv[] = {"/usr/bin/python3", "-I", "-c", (char *)PYTHON_TOOL_PROBE, NULL};
        if (rvd_run(argv, 4000, text, sizeof text - 1, &length, &code) == RVD_RUN_OK && code == 0) {
            text[length] = '\0';
            json_object *map = json_tokener_parse(text);
            if (map != NULL && json_object_is_type(map, json_type_object)) {
                static const char *const keys[] = {"libvirt", "spice", "vnc"};
                int valid = 1;
                struct json_object_iterator it = json_object_iter_begin(map), end = json_object_iter_end(map);
                while (!json_object_iter_equal(&it, &end)) {
                    valid &= json_object_is_type(json_object_iter_peek_value(&it), json_type_boolean);
                    json_object_iter_next(&it);
                }
                for (size_t i = 0; valid && i < 3; i++) {
                    json_object *value = NULL;
                    if (json_object_object_get_ex(map, keys[i], &value)) {
                        modules[i] = json_object_get_boolean(value);
                    }
                }
            }
            json_object_put(map);
        }
    }
    static const char *const ids[] = {"LIBVIRT_PYTHON", "SPICE_VIEWER", "VNC_VIEWER"};
    static const char *const labels[] = {"libvirt bindings", "SPICE viewer bindings", "VNC viewer bindings"};
    for (size_t i = 0; i < 3; i++) {
        if (!python) {
            tool(out, &first, ids[i], UNAVAILABLE, "%s is not available to system Python", labels[i]);
        } else if (modules[i] < 0) {
            tool(out, &first, ids[i], UNKNOWN, "System Python could not verify %s", labels[i]);
        } else if (modules[i]) {
            tool(out, &first, ids[i], AVAILABLE, "%s imports with system Python", labels[i]);
        } else {
            tool(out, &first, ids[i], UNAVAILABLE, "%s is not available to system Python", labels[i]);
        }
    }
    const char *helper = executable("/usr/bin/pasta") ? "/usr/bin/pasta"
                         : executable("/usr/bin/slirp4netns") ? "/usr/bin/slirp4netns" : NULL;
    if (helper != NULL) {
        tool(out, &first, "ROOTLESS_NETWORK", AVAILABLE, "Found %s; Podman still checks its network configuration", helper);
    } else {
        tool(out, &first, "ROOTLESS_NETWORK", UNAVAILABLE, "Neither pasta nor slirp4netns was found");
    }
}

static void put_distribution(output *out)
{
    char *release = read_text("/etc/os-release", 64 * 1024);
    if (release == NULL) {
        release = read_text("/usr/lib/os-release", 64 * 1024);
    }
    char id[128] = "";
    int found = 0;
    for (char *line = release; line && *line;) {
        size_t length = strcspn(line, "\n");
        if (strncmp(line, "ID=", 3) == 0) {
            snprintf(id, sizeof id, "%.*s", (int)(length - 3), line + 3);
            trim(id);
            size_t n = strlen(id);
            if (n >= 2 && id[0] == '"' && id[n - 1] == '"') {
                memmove(id, id + 1, n - 2);
                id[n - 2] = '\0';
            }
            n = strlen(id);
            if (n >= 2 && id[0] == '\'' && id[n - 1] == '\'') {
                memmove(id, id + 1, n - 2);
                id[n - 2] = '\0';
            }
            for (char *p = id; *p; p++) {
                if (*p >= 'A' && *p <= 'Z') {
                    *p = (char)(*p - 'A' + 'a');
                }
            }
            found = 1;
            break;
        }
        line += length + (line[length] == '\n');
    }
    free(release);
    size_t n = strlen(id);
    int valid = found && n >= 1 && n <= 64 && ((id[0] >= 'a' && id[0] <= 'z') || (id[0] >= '0' && id[0] <= '9'));
    for (size_t i = 0; valid && i < n; i++) {
        valid = (id[i] >= 'a' && id[i] <= 'z') || (id[i] >= '0' && id[i] <= '9') || id[i] == '_' || id[i] == '-';
    }
    if (!valid) {
        put(out, "null");
        return;
    }
    put(out, "{\"id\":\"%s\",\"imageBased\":%s}", id, exists("/run/ostree-booted") ? "true" : "false");
}

int rvd_host_capabilities_reply(char *buf, size_t capacity)
{
    output out = {buf, capacity, 0};
    bridges b;
    allowed_bridges(&b);
    virtiofsd_findings daemon;
    probe_virtiofsd(&daemon);
    listing dev = list_dir("/dev");
    listing videos = {NULL, 0};
    videos.items = calloc(64, sizeof *videos.items);
    for (size_t i = 0; videos.items && i < dev.count && videos.count < 64; i++) {
        if (video_node(dev.items[i]) && accessible(dev.items[i], 1)) {
            videos.items[videos.count++] = strdup(dev.items[i]);
        }
    }
    free_listing(&dev);
    listing usb = {calloc(128, sizeof(char *)), 0};
    listing buses = list_dir("/dev/bus/usb");
    for (size_t i = 0; usb.items && i < buses.count && usb.count < 128; i++) {
        if (!usb_bus_dir(buses.items[i])) {
            continue;
        }
        listing devices = list_dir(buses.items[i]);
        for (size_t j = 0; j < devices.count && usb.count < 128; j++) {
            if (usb_device_node(devices.items[j]) && accessible(devices.items[j], 1)) {
                usb.items[usb.count++] = strdup(devices.items[j]);
            }
        }
        free_listing(&devices);
    }
    free_listing(&buses);
    const char *xdg = getenv("XDG_RUNTIME_DIR");
    int pipewire = 0;
    if (xdg != NULL) {
        char socket[PATH_MAX + 16];
        snprintf(socket, sizeof socket, "%s/pipewire-0", xdg);
        pipewire = accessible(socket, 1);
    }

    put(&out, "{\"type\":\"report\",\"report\":{\"evidence\":[");
    int first = 1;
    probe_kvm(&out, &first);
    probe_nested(&out, &first);
    const char *qemu = first_existing(QEMU_BINARIES, COUNT(QEMU_BINARIES));
    if (qemu != NULL) {
        evidence(&out, &first, "QEMU_SYSTEM", AVAILABLE, OBSERVED, "Found %s", qemu);
    } else {
        evidence(&out, &first, "QEMU_SYSTEM", UNAVAILABLE, OBSERVED, "No qemu-system-x86_64 or qemu-kvm binary found");
    }
    probe_libvirt_session(&out, &first);
    probe_libvirt_system(&out, &first);
    probe_swtpm(&out, &first);
    probe_firmware(&out, &first);
    const char *virtiofsd = first_existing(VIRTIOFSD, COUNT(VIRTIOFSD));
    if (virtiofsd != NULL) {
        evidence(&out, &first, "VIRTIOFS", AVAILABLE, OBSERVED, "Found %s", virtiofsd);
    } else {
        evidence(&out, &first, "VIRTIOFS", UNAVAILABLE, OBSERVED, "virtiofsd is not installed");
    }
    daemon_evidence(&out, &first, "VIRTIOFS_TRANSLATE_IDS", &daemon, "--translate-uid and --translate-gid", "",
                    daemon.translate_ids);
    daemon_evidence(&out, &first, "VIRTIOFS_READONLY", &daemon, "--readonly",
                    "; qemu:///system also needs libvirt 11 or newer, which is checked when the VM is created",
                    daemon.read_only);
    probe_module(&out, &first, "SPICE", "ui-spice-core.so", "SPICE display module");
    if (qemu != NULL) {
        evidence(&out, &first, "VNC", AVAILABLE, INFERRED, "VNC is built into the QEMU emulator; its build options were not queried");
    } else {
        evidence(&out, &first, "VNC", UNKNOWN, INFERRED, "QEMU is not installed");
    }
    probe_module(&out, &first, "USB_REDIRECT", "hw-usb-redirect.so", "USB redirection module");
    probe_nvidia_cdi(&out, &first);
    probe_nvidia_nodes(&out, &first);
    probe_render_node(&out, &first);
    evidence(&out, &first, "VIDEO_DEVICE", videos.count ? AVAILABLE : UNAVAILABLE, OBSERVED, "%zu accessible video nodes",
             videos.count);
    evidence(&out, &first, "USB_DEVICE", usb.count ? AVAILABLE : UNAVAILABLE, OBSERVED, "%zu accessible USB device nodes",
             usb.count);
    evidence(&out, &first, "PIPEWIRE_SOCKET", pipewire ? AVAILABLE : UNAVAILABLE, OBSERVED, "%s",
             pipewire ? "PipeWire socket accessible" : "No accessible PipeWire socket");
    probe_module(&out, &first, "VIRTIO_GL", "hw-display-virtio-gpu-gl.so", "virtio GPU OpenGL module");
    const char *seed = NULL;
    for (size_t i = 0; i < COUNT(SEED_ISO_TOOLS) && seed == NULL; i++) {
        if (trusted_executable(SEED_ISO_TOOLS[i])) {
            seed = SEED_ISO_TOOLS[i];
        }
    }
    if (seed != NULL) {
        evidence(&out, &first, "SEED_ISO", AVAILABLE, OBSERVED, "Found %s", seed);
    } else {
        evidence(&out, &first, "SEED_ISO", UNAVAILABLE, OBSERVED, "Install xorriso to create NoCloud media");
    }
    probe_bridge_helper(&out, &first, &b);

    put(&out, "],\"bridges\":[");
    for (size_t i = 0; i < b.names.count; i++) {
        put(&out, "%s", i ? "," : "");
        put_string(&out, b.names.names[i]);
    }
    put(&out, "],\"virtiofsd\":");
    if (daemon.found) {
        put(&out, "{\"path\":\"%s\",\"translateIds\":%s,\"readOnly\":%s}", daemon.path, daemon.translate_ids ? "true" : "false",
            daemon.read_only ? "true" : "false");
    } else {
        put(&out, "null");
    }
    put(&out, ",\"videoNodes\":[");
    for (size_t i = 0; i < videos.count; i++) {
        put(&out, "%s\"%s\"", i ? "," : "", videos.items[i]);
    }
    put(&out, "],\"usbNodes\":[");
    for (size_t i = 0; i < usb.count; i++) {
        put(&out, "%s\"%s\"", i ? "," : "", usb.items[i]);
    }
    put(&out, "],\"cameras\":[");
    for (size_t i = 0; i < videos.count; i++) {
        put(&out, "%s", i ? "," : "");
        camera_route(&out, videos.items[i], &usb);
    }
    put(&out, "],\"tools\":[");
    probe_tools(&out);
    put(&out, "],\"distribution\":");
    put_distribution(&out);
    put(&out, "}}");
    free_listing(&videos);
    free_listing(&usb);
    return out.used;
}
