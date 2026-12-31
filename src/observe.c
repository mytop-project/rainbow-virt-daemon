#define _GNU_SOURCE

#include "rvd_observe.h"
#include "rvd_hostinfo.h"
#include "rvd_providers.h"

#include <errno.h>
#include <libvirt/libvirt.h>
#include <libvirt/virterror.h>
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <openssl/evp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <json-c/json.h>
#include <pwd.h>
#include <pthread.h>
#include <unistd.h>

/* ----- small helpers ----- */

static void sha256_hex(const char *text, char out[65])
{
    unsigned char digest[32];
    unsigned int length = 0;
    out[0] = '\0';
    if (EVP_Digest(text, strlen(text), digest, &length, EVP_sha256(), NULL) != 1 || length != 32) {
        return;
    }
    for (int i = 0; i < 32; i++) {
        snprintf(out + i * 2, 3, "%02x", digest[i]);
    }
}

static int read_small_file(const char *path, char *out, size_t size)
{
    FILE *f = fopen(path, "re");
    if (f == NULL) {
        return -1;
    }
    size_t n = fread(out, 1, size - 1, f);
    fclose(f);
    out[n] = '\0';
    return (int)n;
}

static void quiet_errors(void *data, virErrorPtr error)
{
    (void)data;
    (void)error;
}

static virConnectPtr open_checked(const char *uri)
{
    virSetErrorFunc(NULL, quiet_errors);
    virConnectPtr connection = virConnectOpenReadOnly(uri);
    if (connection == NULL) {
        return NULL;
    }
    const char *type = virConnectGetType(connection);
    char *actual = virConnectGetURI(connection);
    int ok = type != NULL && strcmp(type, "QEMU") == 0 && actual != NULL && strcmp(actual, uri) == 0;
    free(actual);
    if (!ok) {
        virConnectClose(connection);
        return NULL;
    }
    return connection;
}

/* ----- residual authority ----- */

static const char *const RESIDUAL_NAMES[RVD_RESIDUALS] = {
    "SHARED_HOST_KERNEL", "HOST_FILESYSTEM_PASSTHROUGH", "EXTERNAL_FILESYSTEM_SERVICE", "SHARED_HOME_DIRECTORY",
    "SHARED_USER_RUNTIME_DIR", "SHARED_DISPLAY_SOCKET", "SHARED_AUDIO_SOCKET", "HOST_DEVICE_NODES", "HOST_GPU_DRI",
    "HOST_GPU_NVIDIA", "CONTAINER_ENGINE_SOCKET", "HOST_NAMESPACES", "PRIVILEGED_CONTAINER", "RELAXED_CONFINEMENT",
    "HOST_INTEGRATION_UNVERIFIED",
};

static const char *const RESIDUAL_TEXTS[RVD_RESIDUALS] = {
    "Shares the host kernel: a kernel flaw affects the host.",
    "Has host files passed through.",
    "Reaches files through an external filesystem service.",
    "Shares your home directory.",
    "Shares your user runtime directory.",
    "Shares the display socket: it can see and inject into your windows.",
    "Shares the audio socket.",
    "Has host device nodes.",
    "Has direct access to the GPU render nodes.",
    "Has direct access to the NVIDIA devices.",
    "Holds a container engine socket: it can start containers with the engine's access.",
    "Shares host namespaces.",
    "Runs privileged.",
    "Runs with confinement relaxed.",
    "Its configuration could not be read, so none of the sharing listed here can be ruled out.",
};

const char *rvd_residual_name(int residual)
{
    return residual >= 0 && residual < RVD_RESIDUALS ? RESIDUAL_NAMES[residual] : "";
}

const char *rvd_residual_text(int residual)
{
    return residual >= 0 && residual < RVD_RESIDUALS ? RESIDUAL_TEXTS[residual] : "";
}

int rvd_residuals_has(const rvd_residuals *set, int residual)
{
    for (int i = 0; i < set->count; i++) {
        if (set->items[i] == residual) {
            return 1;
        }
    }
    return 0;
}

void rvd_residuals_add(rvd_residuals *set, int residual)
{
    if (residual >= 0 && residual < RVD_RESIDUALS && !rvd_residuals_has(set, residual) && set->count < RVD_RESIDUALS) {
        set->items[set->count++] = residual;
    }
}

static void fail(rvd_observation *out, rvd_obs_reply reply, int code, const char *reason)
{
    out->reply = reply;
    out->code = code;
    snprintf(out->reason, sizeof out->reason, "%s", reason);
}

/* ----- Podman ----- */

/* The Kotlin runningPodmanExecutionId: a digest of the container, the boot, and the process with its start time. */
void rvd_podman_execution_id(const char *container_id, long long pid, long long started_at, char out[65])
{
    char path[64];
    char stat[1024];
    char boot[64];
    out[0] = '\0';
    snprintf(path, sizeof path, "/proc/%lld/stat", pid);
    if (read_small_file(path, stat, sizeof stat) <= 0 ||
        read_small_file("/proc/sys/kernel/random/boot_id", boot, sizeof boot) <= 0) {
        return;
    }
    boot[strcspn(boot, "\n")] = '\0';
    if (boot[0] == '\0') {
        return;
    }
    char *rest = strrchr(stat, ')');
    if (rest == NULL || rest[1] != ' ') {
        return;
    }
    rest += 2;
    /* field 3 is the state, field 22 the start time in ticks */
    char state = rest[0];
    if (rest[1] != ' ' || state == 'Z' || state == 'X' || state == 'x') {
        return;
    }
    const char *field = rest;
    for (int i = 0; i < 19 && field != NULL; i++) {
        field = strchr(field, ' ');
        field = field ? field + 1 : NULL;
    }
    if (field == NULL) {
        return;
    }
    char *end;
    long long ticks = strtoll(field, &end, 10);
    if (ticks <= 0 || (*end != ' ' && *end != '\n' && *end != '\0')) {
        return;
    }
    char evidence[512];
    snprintf(evidence, sizeof evidence, "rootless-podman:%s:%s:%lld:%lld:%lld", container_id, boot, pid, ticks, started_at);
    sha256_hex(evidence, out);
}

static int whole_number(const char *text, long long *value)
{
    char *end;
    errno = 0;
    *value = strtoll(text, &end, 10);
    return errno == 0 && end != text && *end == '\0' && (text[0] == '-' || (text[0] >= '0' && text[0] <= '9'));
}

#define PODMAN_INSPECT_FORMAT                                                                                           \
    "{{.ID}} {{.State.Status}} {{.State.Pid}} {{.State.StartedAt.UnixNano}} "                                          \
    "{{range .Mounts}}{{if eq .Type \"bind\"}}x{{break}}{{end}}{{end}}-"
#define PODMAN_CGROUP_FORMAT " {{if .State.CgroupPath}}{{.State.CgroupPath}}{{else}}-{{end}}"

static void observe_podman(const char *container_id, int extras, rvd_observation *out, rvd_podman_detail *detail)
{
    memset(out, 0, sizeof *out);
    out->code = -1;
    if (detail != NULL) {
        memset(detail, 0, sizeof *detail);
    }
    const char *formats[] = {
        PODMAN_INSPECT_FORMAT,
        PODMAN_INSPECT_FORMAT PODMAN_CGROUP_FORMAT,
        PODMAN_INSPECT_FORMAT PODMAN_CGROUP_FORMAT " {{.HostConfig.CpuShares}}",
        PODMAN_INSPECT_FORMAT PODMAN_CGROUP_FORMAT " {{.HostConfig.CpuShares}} {{.HostConfig.Memory}} {{.HostConfig.MemorySwap}}",
    };
    char *argv[] = {"/usr/bin/podman", "--remote=false", "container", "inspect", "--format",
                    (char *)formats[extras < 0 || extras > 3 ? 0 : extras], "--", (char *)container_id, NULL};
    static _Thread_local char text[8193];
    size_t length;
    int code;
    int run = rvd_run(argv, 5000, text, sizeof text - 1, &length, &code);
    if (run == RVD_RUN_NOT_STARTED || run == RVD_RUN_FAILED) {
        fail(out, RVD_OBS_UNAVAILABLE, -1, "Could not start the local Podman provider");
        return;
    }
    if (run == RVD_RUN_TIMED_OUT) {
        fail(out, RVD_OBS_FAILED, -1, "Podman timed out. The runtime state is unconfirmed");
        return;
    }
    if (run == RVD_RUN_TOO_LONG) {
        fail(out, RVD_OBS_FAILED, -1, "Podman exceeded the output limit");
        return;
    }
    if (code != 0) {
        fail(out, RVD_OBS_FAILED, code,
             "Podman could not inspect this container. Check that the configured ID exists in the service user's "
             "rootless Podman store");
        return;
    }
    text[length] = '\0';
    char *start = text;
    while (*start == ' ' || *start == '\n' || *start == '\r' || *start == '\t') {
        start++;
    }
    while (length > 0 && (text[length - 1] == '\n' || text[length - 1] == ' ' || text[length - 1] == '\r' ||
                          text[length - 1] == '\t')) {
        text[--length] = '\0';
    }
    char *fields[10];
    size_t n = 0;
    for (char *p = start; n < 10;) {
        fields[n++] = p;
        char *space = strchr(p, ' ');
        if (space == NULL) {
            break;
        }
        *space = '\0';
        p = space + 1;
    }
    if (!(n == 5 || n == 6 || n == 7 || n == 9) || strcmp(fields[0], container_id) != 0 ||
        !rvd_state_name(fields[1], strlen(fields[1])) || (strcmp(fields[4], "-") != 0 && strcmp(fields[4], "x-") != 0)) {
        fail(out, RVD_OBS_FAILED, -1, "Podman returned an invalid runtime observation");
        return;
    }
    out->reply = RVD_OBS_COMPLETED;
    out->observed = 1;
    snprintf(out->state, sizeof out->state, "%s", fields[1]);
    long long pid = 0, started = 0;
    int pid_ok = whole_number(fields[2], &pid);
    int started_ok = whole_number(fields[3], &started);
    int running = strcmp(out->state, "running") == 0 || strcmp(out->state, "paused") == 0;
    int active = running || (pid_ok && pid > 0);
    if (running && pid_ok && pid > 0 && started_ok && started > 0) {
        rvd_podman_execution_id(container_id, pid, started, out->execution);
    }
    if (strcmp(fields[4], "x-") == 0) {
        rvd_residuals_add(active ? &out->residual : &out->planned_residual, RVD_HOST_FILESYSTEM_PASSTHROUGH);
    }
    if (detail == NULL) {
        return;
    }
    long long value;
    detail->pid = pid_ok ? pid : 0;
    if (pid_ok && out->execution[0] != '\0' && n > 5 && rvd_podman_cgroup_path_valid(container_id, fields[5])) {
        detail->has_identity = 1;
        snprintf(detail->cgroup, sizeof detail->cgroup, "%s", fields[5]);
    }
    if (n > 6 && whole_number(fields[6], &value) && (value == 0 || (value >= 2 && value <= 262144))) {
        detail->has_cpu_shares = 1;
        detail->cpu_shares = value;
    }
    if (n > 7 && whole_number(fields[7], &value) && value >= 0) {
        detail->has_memory = 1;
        detail->memory = value;
    }
    if (n > 8 && whole_number(fields[8], &value) && value >= -1) {
        detail->has_combined = 1;
        detail->combined = value;
    }
}

void rvd_observe_podman(const char *container_id, rvd_observation *out)
{
    observe_podman(container_id, 0, out, NULL);
}

void rvd_observe_podman_detail(const char *container_id, int extras, rvd_observation *out, rvd_podman_detail *detail)
{
    observe_podman(container_id, extras, out, detail);
}

/* ----- integrated containers (Kotlin IntegratedContainer.kt) ----- */

static int under(const char *source, const char *dir)
{
    size_t length = strlen(dir);
    while (length > 0 && dir[length - 1] == '/') {
        length--;
    }
    return strcmp(source, dir) == 0 || (strncmp(source, dir, length) == 0 && source[length] == '/');
}

static void classify_device(const char *path, rvd_residuals *found)
{
    if (strncmp(path, "nvidia.com/", 11) == 0 || strncmp(path, "/dev/nvidia", 11) == 0) {
        rvd_residuals_add(found, RVD_HOST_GPU_NVIDIA);
    } else if (strcmp(path, "/dev/dri") == 0 || strncmp(path, "/dev/dri/", 9) == 0) {
        rvd_residuals_add(found, RVD_HOST_GPU_DRI);
    }
    rvd_residuals_add(found, RVD_HOST_DEVICE_NODES);
}

static size_t trimmed_length(const char *text)
{
    size_t length = strlen(text);
    while (length > 0 && text[length - 1] == '/') {
        length--;
    }
    return length;
}

static void classify_bind(const char *source, const char *home, const char *runtime_dir, rvd_residuals *found)
{
    char runtime[4096] = "";
    int have_runtime = runtime_dir != NULL;
    if (have_runtime) {
        snprintf(runtime, sizeof runtime, "%.*s", (int)trimmed_length(runtime_dir), runtime_dir);
    }
    size_t source_trimmed = trimmed_length(source);
    size_t runtime_length = strlen(runtime);
    if (have_runtime && source_trimmed == runtime_length && strncmp(source, runtime, runtime_length) == 0) {
        rvd_residuals_add(found, RVD_SHARED_USER_RUNTIME_DIR);
        rvd_residuals_add(found, RVD_SHARED_DISPLAY_SOCKET);
        rvd_residuals_add(found, RVD_SHARED_AUDIO_SOCKET);
        rvd_residuals_add(found, RVD_CONTAINER_ENGINE_SOCKET);
        return;
    }
    if (have_runtime && under(source, runtime)) {
        const char *name = source;
        if (strncmp(source, runtime, runtime_length) == 0 && source[runtime_length] == '/') {
            name = source + runtime_length + 1;
        }
        size_t name_length = strcspn(name, "/");
        if (strncmp(name, "wayland-", 8) == 0) {
            rvd_residuals_add(found, RVD_SHARED_DISPLAY_SOCKET);
        } else if (strncmp(name, "pipewire-", 9) == 0 || (name_length == 5 && strncmp(name, "pulse", 5) == 0)) {
            rvd_residuals_add(found, RVD_SHARED_AUDIO_SOCKET);
        } else if ((name_length == 6 && strncmp(name, "podman", 6) == 0) ||
                   (name_length == 11 && strncmp(name, "docker.sock", 11) == 0)) {
            rvd_residuals_add(found, RVD_CONTAINER_ENGINE_SOCKET);
        } else {
            rvd_residuals_add(found, RVD_HOST_FILESYSTEM_PASSTHROUGH);
        }
        return;
    }
    if (under(source, "/tmp/.X11-unix")) {
        rvd_residuals_add(found, RVD_SHARED_DISPLAY_SOCKET);
        return;
    }
    if (strcmp(source, "/dev") == 0 || strncmp(source, "/dev/", 5) == 0) {
        classify_device(source, found);
        return;
    }
    if (strcmp(source, "/run/podman/podman.sock") == 0 || strcmp(source, "/var/run/docker.sock") == 0 ||
        strcmp(source, "/run/docker.sock") == 0) {
        rvd_residuals_add(found, RVD_CONTAINER_ENGINE_SOCKET);
        return;
    }
    size_t home_length = trimmed_length(home);
    int is_home = source_trimmed == 0 || (source_trimmed == home_length && strncmp(source, home, home_length) == 0) ||
                  (strncmp(home, source, source_trimmed) == 0 && home[source_trimmed] == '/');
    if (is_home) {
        rvd_residuals_add(found, RVD_SHARED_HOME_DIRECTORY);
    }
    rvd_residuals_add(found, RVD_HOST_FILESYSTEM_PASSTHROUGH);
}

static const char *json_text(json_object *value)
{
    return value != NULL && json_object_is_type(value, json_type_string) ? json_object_get_string(value) : NULL;
}

static json_object *json_field(json_object *object, const char *name)
{
    json_object *value = NULL;
    if (object != NULL && json_object_is_type(object, json_type_object)) {
        json_object_object_get_ex(object, name, &value);
    }
    return value;
}

static size_t json_length(json_object *array)
{
    return array != NULL && json_object_is_type(array, json_type_array) ? json_object_array_length(array) : 0;
}

static int json_flag(json_object *value)
{
    if (value == NULL) {
        return 0;
    }
    if (json_object_is_type(value, json_type_boolean)) {
        return json_object_get_boolean(value);
    }
    const char *text = json_text(value);
    return text != NULL && strcmp(text, "true") == 0;
}

/* Returns 0, or -1 when the configuration is not one container object. */
int rvd_integrated_residuals(const char *text, const char *home, const char *runtime_dir, rvd_residuals *found)
{
    json_object *parsed = json_tokener_parse(text);
    if (parsed == NULL) {
        return -1;
    }
    json_object *root = parsed;
    if (json_object_is_type(parsed, json_type_array)) {
        root = json_length(parsed) > 0 ? json_object_array_get_idx(parsed, 0) : NULL;
    }
    if (root == NULL || !json_object_is_type(root, json_type_object)) {
        json_object_put(parsed);
        return -1;
    }
    rvd_residuals_add(found, RVD_SHARED_HOST_KERNEL);
    json_object *host = json_field(root, "HostConfig");
    json_object *mounts = json_field(root, "Mounts");
    for (size_t i = 0; i < json_length(mounts); i++) {
        json_object *mount = json_object_array_get_idx(mounts, i);
        const char *type = json_text(json_field(mount, "Type"));
        const char *source = json_text(json_field(mount, "Source"));
        if (type != NULL && strcmp(type, "bind") == 0 && source != NULL) {
            classify_bind(source, home, runtime_dir, found);
        }
    }
    json_object *devices = json_field(host, "Devices");
    for (size_t i = 0; i < json_length(devices); i++) {
        const char *path = json_text(json_field(json_object_array_get_idx(devices, i), "PathOnHost"));
        if (path != NULL) {
            classify_device(path, found);
        }
    }
    /* Podman keeps the command line it was created with, which is where CDI device names and --gpus survive. */
    json_object *create = json_field(json_field(root, "Config"), "CreateCommand");
    const char *args[512];
    size_t count = 0;
    for (size_t i = 0; i < json_length(create) && count < 512; i++) {
        const char *arg = json_text(json_object_array_get_idx(create, i));
        if (arg != NULL) {
            args[count++] = arg;
        }
    }
    for (size_t i = 0; i < count; i++) {
        const char *value = NULL;
        if (strcmp(args[i], "--device") == 0) {
            value = i + 1 < count ? args[i + 1] : NULL;
        } else if (strncmp(args[i], "--device=", 9) == 0) {
            value = args[i] + 9;
        } else if (strncmp(args[i], "--gpus", 6) == 0) {
            value = "nvidia.com/gpu";
        }
        if (value != NULL) {
            char path[4096];
            snprintf(path, sizeof path, "%.*s", (int)strcspn(value, ":"), value);
            classify_device(path, found);
        }
    }
    if (json_flag(json_field(host, "Privileged"))) {
        rvd_residuals_add(found, RVD_PRIVILEGED_CONTAINER);
    }
    static const char *const modes[] = {"NetworkMode", "PidMode", "IpcMode", "UTSMode", "CgroupMode"};
    for (size_t i = 0; i < sizeof modes / sizeof modes[0]; i++) {
        const char *mode = json_text(json_field(host, modes[i]));
        if (mode != NULL && strcmp(mode, "host") == 0) {
            rvd_residuals_add(found, RVD_HOST_NAMESPACES);
            break;
        }
    }
    json_object *security = json_field(host, "SecurityOpt");
    for (size_t i = 0; i < json_length(security); i++) {
        const char *option = json_text(json_object_array_get_idx(security, i));
        size_t length = option ? strlen(option) : 0;
        if (option != NULL && (strcmp(option, "label=disable") == 0 ||
                               (length >= 11 && strcmp(option + length - 11, "=unconfined") == 0))) {
            rvd_residuals_add(found, RVD_RELAXED_CONFINEMENT);
            break;
        }
    }
    json_object *caps = json_field(host, "CapAdd");
    for (size_t i = 0; i < json_length(caps); i++) {
        const char *cap = json_text(json_object_array_get_idx(caps, i));
        if (cap == NULL) {
            continue;
        }
        if (strncmp(cap, "CAP_", 4) == 0) {
            cap += 4;
        }
        if (strcmp(cap, "SYS_ADMIN") == 0 || strcmp(cap, "ALL") == 0) {
            rvd_residuals_add(found, RVD_RELAXED_CONFINEMENT);
            break;
        }
    }
    json_object_put(parsed);
    return 0;
}

void rvd_observe_integrated(const char *container_id, rvd_observation *out)
{
    rvd_observe_podman(container_id, out);
    if (!out->observed) {
        return;
    }
    rvd_residuals shared = {{0}, 0};
    char *argv[] = {"/usr/bin/podman", "--remote=false", "container", "inspect", "--format", "json", "--",
                    (char *)container_id, NULL};
    size_t capacity = 1024 * 1024;
    char *text = malloc(capacity + 1);
    size_t length = 0;
    int code = -1;
    int ok = text != NULL && rvd_run(argv, 10000, text, capacity, &length, &code) == RVD_RUN_OK && code == 0;
    if (ok) {
        text[length] = '\0';
        struct passwd *user = getpwuid(geteuid());
        const char *home = user != NULL && user->pw_dir != NULL ? user->pw_dir : "/";
        const char *runtime_dir = getenv("XDG_RUNTIME_DIR");
        if (runtime_dir != NULL && runtime_dir[0] != '/') {
            runtime_dir = NULL;
        }
        ok = rvd_integrated_residuals(text, home, runtime_dir, &shared) == 0;
    }
    free(text);
    if (!ok) {
        shared.count = 0;
        rvd_residuals_add(&shared, RVD_SHARED_HOST_KERNEL);
        rvd_residuals_add(&shared, RVD_HOST_INTEGRATION_UNVERIFIED);
    }
    /* The configuration holds from creation on, so it is both the plan and, when running, the fact. */
    int running = strcmp(out->state, "running") == 0 || strcmp(out->state, "paused") == 0;
    for (int i = 0; i < shared.count; i++) {
        if (running) {
            rvd_residuals_add(&out->residual, shared.items[i]);
        }
        rvd_residuals_add(&out->planned_residual, shared.items[i]);
    }
}

/* ----- box facts and Distrobox (Kotlin DistroboxProvider.kt) ----- */

int rvd_inspect_box(const char *container_id, rvd_box_facts *out)
{
    memset(out, 0, sizeof *out);
    char *argv[] = {"/usr/bin/podman", "--remote=false", "container", "inspect", "--format",
                    "{{.State.Status}}|{{.Name}}|{{index .Config.Labels \"manager\"}}", "--", (char *)container_id, NULL};
    char text[64 * 1024 + 1];
    size_t length;
    int code;
    if (rvd_run(argv, 10000, text, sizeof text - 1, &length, &code) != RVD_RUN_OK || code != 0) {
        return -1;
    }
    text[length] = '\0';
    while (length > 0 && (text[length - 1] == '\n' || text[length - 1] == '\r' || text[length - 1] == ' ' ||
                          text[length - 1] == '\t')) {
        text[--length] = '\0';
    }
    char *line = strrchr(text, '\n');
    line = line ? line + 1 : text;
    char *fields[4];
    size_t n = 0;
    for (char *p = line; n < 4;) {
        fields[n++] = p;
        char *bar = strchr(p, '|');
        if (bar == NULL) {
            break;
        }
        *bar = '\0';
        p = bar + 1;
    }
    if (n != 3) {
        return -1;
    }
    for (size_t i = 0; i < 3; i++) {
        while (*fields[i] == ' ' || *fields[i] == '\t' || *fields[i] == '\r') {
            fields[i]++;
        }
        size_t l = strlen(fields[i]);
        while (l > 0 && (fields[i][l - 1] == ' ' || fields[i][l - 1] == '\t' || fields[i][l - 1] == '\r')) {
            fields[i][--l] = '\0';
        }
    }
    const char *name = fields[1][0] == '/' ? fields[1] + 1 : fields[1];
    if (fields[0][0] == '\0' || name[0] == '\0' || strlen(fields[0]) >= sizeof out->state || strlen(name) >= sizeof out->name) {
        return -1;
    }
    for (const char *p = fields[0]; *p; p++) {
        if (*p < 'a' || *p > 'z') {
            return -1;
        }
    }
    snprintf(out->state, sizeof out->state, "%s", fields[0]);
    snprintf(out->name, sizeof out->name, "%s", name);
    out->distrobox = strcmp(fields[2], "distrobox") == 0;
    return 0;
}

const char *rvd_find_distrobox(char *buf, size_t size)
{
    const char *fixed[] = {"/usr/bin/distrobox", "/usr/local/bin/distrobox"};
    for (size_t i = 0; i < 2; i++) {
        if (access(fixed[i], F_OK) == 0) {
            snprintf(buf, size, "%s", fixed[i]);
            return buf;
        }
    }
    const char *home = getenv("HOME");
    if (home != NULL && home[0] == '/' && strstr(home, "..") == NULL) {
        snprintf(buf, size, "%.*s/.local/bin/distrobox", (int)trimmed_length(home), home);
        if (access(buf, F_OK) == 0) {
            return buf;
        }
    }
    return NULL;
}

/* ----- libvirt domains ----- */

static xmlNodePtr only_child(xmlNodePtr parent, const char *name)
{
    xmlNodePtr found = NULL;
    for (xmlNodePtr child = parent ? parent->children : NULL; child != NULL; child = child->next) {
        if (child->type == XML_ELEMENT_NODE && strcmp((const char *)child->name, name) == 0) {
            if (found != NULL) {
                return NULL; /* more than one: not the single element Kotlin required */
            }
            found = child;
        }
    }
    return found;
}

static xmlNodePtr first_child(xmlNodePtr parent, const char *name)
{
    for (xmlNodePtr child = parent ? parent->children : NULL; child != NULL; child = child->next) {
        if (child->type == XML_ELEMENT_NODE && strcmp((const char *)child->name, name) == 0) {
            return child;
        }
    }
    return NULL;
}

/* Python's findtext: the element's own leading text, compared exactly. */
static int findtext_equals(xmlNodePtr node, const char *wanted)
{
    if (node == NULL) {
        return 0;
    }
    xmlChar *text = xmlNodeGetContent(node->children && node->children->type == XML_TEXT_NODE ? node->children : NULL);
    int same = strcmp(text ? (const char *)text : "", wanted) == 0;
    xmlFree(text);
    return same;
}

/* Java's textContent.trim(), compared exactly. */
static int trimmed_equals(xmlNodePtr node, const char *wanted)
{
    if (node == NULL) {
        return 0;
    }
    xmlChar *text = xmlNodeGetContent(node);
    int same = 0;
    if (text != NULL) {
        const char *start = (const char *)text;
        while (*start != '\0' && (unsigned char)*start <= ' ') {
            start++;
        }
        size_t length = strlen(start);
        while (length > 0 && (unsigned char)start[length - 1] <= ' ') {
            length--;
        }
        same = strlen(wanted) == length && strncmp(start, wanted, length) == 0;
        xmlFree(text);
    }
    return same;
}

static xmlDocPtr parse_xml(const char *xml, xmlNodePtr *root)
{
    xmlDocPtr doc = xmlReadMemory(xml, (int)strlen(xml), "domain.xml", NULL, XML_PARSE_NONET | XML_PARSE_NOERROR |
                                                                              XML_PARSE_NOWARNING);
    if (doc == NULL) {
        return NULL;
    }
    *root = xmlDocGetRootElement(doc);
    if (*root == NULL || strcmp((const char *)(*root)->name, "domain") != 0) {
        xmlFreeDoc(doc);
        return NULL;
    }
    return doc;
}

/* The domain's description for the inspect (Python domain_configuration), or NULL. */
static xmlDocPtr domain_configuration(virDomainPtr domain, int inactive, const char *uuid, xmlNodePtr *root)
{
    char *xml;
    if (inactive && virDomainHasManagedSaveImage(domain, 0) == 1) {
        xml = virDomainManagedSaveGetXMLDesc(domain, 0);
    } else {
        xml = virDomainGetXMLDesc(domain, inactive ? VIR_DOMAIN_XML_INACTIVE : 0);
    }
    if (xml == NULL) {
        return NULL;
    }
    xmlDocPtr doc = parse_xml(xml, root);
    free(xml);
    if (doc != NULL && !findtext_equals(first_child(*root, "uuid"), uuid)) {
        xmlFreeDoc(doc);
        doc = NULL;
    }
    if (doc == NULL) {
        *root = NULL;
    }
    return doc;
}

static int full_system(xmlNodePtr root)
{
    if (root == NULL) {
        return 0;
    }
    xmlChar *type = xmlGetProp(root, (const xmlChar *)"type");
    int ok = type != NULL && (strcmp((const char *)type, "qemu") == 0 || strcmp((const char *)type, "kvm") == 0);
    xmlFree(type);
    return ok && findtext_equals(first_child(first_child(root, "os"), "type"), "hvm");
}

/* sorted(filesystem_exposures(root)): external-filesystem before host-filesystem. */
static void filesystem_exposures(xmlNodePtr root, rvd_residuals *out)
{
    int host = 0, external = 0;
    for (xmlNodePtr devices = root ? root->children : NULL; devices != NULL; devices = devices->next) {
        if (devices->type != XML_ELEMENT_NODE || strcmp((const char *)devices->name, "devices") != 0) {
            continue;
        }
        for (xmlNodePtr fs = devices->children; fs != NULL; fs = fs->next) {
            if (fs->type != XML_ELEMENT_NODE || strcmp((const char *)fs->name, "filesystem") != 0) {
                continue;
            }
            xmlChar *type = xmlGetProp(fs, (const xmlChar *)"type");
            int mount = type == NULL || strcmp((const char *)type, "mount") == 0;
            xmlFree(type);
            xmlNodePtr source = first_child(fs, "source");
            if (!mount || source == NULL) {
                continue;
            }
            xmlChar *dir = xmlGetProp(source, (const xmlChar *)"dir");
            xmlChar *socket = xmlGetProp(source, (const xmlChar *)"socket");
            host |= dir != NULL && dir[0] != '\0';
            external |= socket != NULL && socket[0] != '\0';
            xmlFree(dir);
            xmlFree(socket);
        }
    }
    if (external) {
        rvd_residuals_add(out, RVD_EXTERNAL_FILESYSTEM_SERVICE);
    }
    if (host) {
        rvd_residuals_add(out, RVD_HOST_FILESYSTEM_PASSTHROUGH);
    }
}

static void vm_failure(const char *uri, rvd_observation *out)
{
    fail(out, RVD_OBS_FAILED, 1,
         strcmp(uri, "qemu:///system") == 0
             ? "The libvirt QEMU operation failed. Check that python3-libvirt is installed and that libvirt's own "
               "authorization lets this user open qemu:///system (polkit, or membership of the group that owns "
               "/run/libvirt/libvirt-sock). Nothing is run as root for you. Check that the domain UUID exists"
             : "The libvirt QEMU operation failed. Check that python3-libvirt is installed and the service user can open "
               "qemu:///session. Check that the domain UUID exists");
}

/* ----- execution identities: one per activation of a domain, while this daemon runs ----- */

#define EXECUTIONS 128

static struct {
    char uri[32];
    char uuid[37];
    int domain_id;
    char id[65];
} executions[EXECUTIONS];
static size_t next_execution;
static pthread_mutex_t executions_lock = PTHREAD_MUTEX_INITIALIZER;

static void forget_executions_locked(const char *uri, const char *uuid)
{
    for (size_t i = 0; i < EXECUTIONS; i++) {
        if (strcmp(executions[i].uri, uri) == 0 && strcmp(executions[i].uuid, uuid) == 0) {
            memset(&executions[i], 0, sizeof executions[i]);
        }
    }
}

static void forget_executions(const char *uri, const char *uuid)
{
    pthread_mutex_lock(&executions_lock);
    forget_executions_locked(uri, uuid);
    pthread_mutex_unlock(&executions_lock);
}

static void execution_for_locked(const char *uri, const char *uuid, int domain_id, char out[65]);

static void execution_for(const char *uri, const char *uuid, int domain_id, char out[65])
{
    pthread_mutex_lock(&executions_lock);
    execution_for_locked(uri, uuid, domain_id, out);
    pthread_mutex_unlock(&executions_lock);
}

static void execution_for_locked(const char *uri, const char *uuid, int domain_id, char out[65])
{
    for (size_t i = 0; i < EXECUTIONS; i++) {
        if (executions[i].domain_id == domain_id && strcmp(executions[i].uri, uri) == 0 &&
            strcmp(executions[i].uuid, uuid) == 0) {
            memcpy(out, executions[i].id, 65);
            return;
        }
    }
    out[0] = '\0';
    unsigned char random[16];
    if (getrandom(random, sizeof random, 0) != (ssize_t)sizeof random) {
        return;
    }
    forget_executions_locked(uri, uuid); /* a new activation replaces the old one */
    char evidence[160];
    int used = snprintf(evidence, sizeof evidence, "libvirt-qemu:");
    for (size_t i = 0; i < sizeof random; i++) {
        used += snprintf(evidence + used, sizeof evidence - (size_t)used, "%02x", random[i]);
    }
    snprintf(evidence + used, sizeof evidence - (size_t)used, ":%s:%d", uuid, domain_id);
    size_t slot = next_execution++ % EXECUTIONS;
    snprintf(executions[slot].uri, sizeof executions[slot].uri, "%s", uri);
    snprintf(executions[slot].uuid, sizeof executions[slot].uuid, "%s", uuid);
    executions[slot].domain_id = domain_id;
    sha256_hex(evidence, executions[slot].id);
    memcpy(out, executions[slot].id, 65);
}

/* The active domain's execution, from an open connection. */
static void current_execution(virConnectPtr connection, const char *uri, const char *uuid, char execution[65], int *id)
{
    execution[0] = '\0';
    *id = 0;
    virDomainPtr domain = virDomainLookupByUUIDString(connection, uuid);
    if (domain == NULL) {
        return;
    }
    if (virDomainIsActive(domain) == 1) {
        unsigned int domain_id = virDomainGetID(domain);
        if (domain_id != (unsigned int)-1 && domain_id > 0) {
            *id = (int)domain_id;
            execution_for(uri, uuid, *id, execution);
        }
    }
    virDomainFree(domain);
}

void rvd_vm_forget_execution(const char *uri, const char *uuid)
{
    forget_executions(uri, uuid);
}

void rvd_vm_execution(const char *uri, const char *uuid, char execution[65], int *domain_id)
{
    execution[0] = '\0';
    *domain_id = 0;
    virConnectPtr connection = open_checked(uri);
    if (connection != NULL) {
        current_execution(connection, uri, uuid, execution, domain_id);
        virConnectClose(connection);
    }
}

void rvd_observe_vm(const char *uri, const char *uuid, const char *expected, rvd_observation *out)
{
    memset(out, 0, sizeof *out);
    out->code = -1;
    virConnectPtr connection = open_checked(uri);
    if (connection == NULL) {
        vm_failure(uri, out);
        return;
    }
    char before[65];
    int before_id;
    current_execution(connection, uri, uuid, before, &before_id);
    if (expected != NULL && expected[0] != '\0' && strcmp(before, expected) != 0) {
        fail(out, RVD_OBS_UNAVAILABLE, -1, RVD_EXECUTION_CHANGED);
        virConnectClose(connection);
        return;
    }
    virDomainPtr domain = virDomainLookupByUUIDString(connection, uuid);
    if (domain == NULL) {
        vm_failure(uri, out);
        virConnectClose(connection);
        return;
    }
    int active = virDomainIsActive(domain) == 1;
    int active_id = active ? (int)virDomainGetID(domain) : -1;
    int state_value, reason;
    const char *state = virDomainGetState(domain, &state_value, &reason, 0) == 0 ? rvd_domain_state_name(state_value) : NULL;
    xmlNodePtr root = NULL;
    xmlDocPtr doc = state ? domain_configuration(domain, !active, uuid, &root) : NULL;
    virDomainPtr current = state ? virDomainLookupByUUIDString(connection, uuid) : NULL;
    if (state == NULL || current == NULL) {
        vm_failure(uri, out);
    } else {
        int same = (virDomainIsActive(current) == 1) == active && (!active || (int)virDomainGetID(current) == active_id);
        out->reply = RVD_OBS_COMPLETED;
        out->observed = 1;
        snprintf(out->state, sizeof out->state, "%s", same ? state : "unknown");
        rvd_residuals exposures = {{0}, 0};
        filesystem_exposures(root, &exposures);
        int kernel = full_system(root);
        if (same && active) {
            out->separate_kernel = kernel;
            out->residual = exposures;
            out->domain_id = active_id > 0 ? active_id : 0;
        } else if (same && root != NULL) {
            out->planned_separate_kernel = kernel;
            out->planned_residual = exposures;
        }
        if (out->domain_id == 0 && strcmp(out->state, "shutoff") == 0) {
            forget_executions(uri, uuid);
        }
        if (out->domain_id > 0) {
            /* The execution counts only if it was the one before the read and still is after it. */
            char after[65];
            int after_id;
            current_execution(connection, uri, uuid, after, &after_id);
            if (before_id == out->domain_id && after_id == before_id && strcmp(after, before) == 0) {
                memcpy(out->execution, before, 65);
            }
        }
    }
    if (doc != NULL) {
        xmlFreeDoc(doc);
    }
    if (current != NULL) {
        virDomainFree(current);
    }
    virDomainFree(domain);
    virConnectClose(connection);
}

/* ----- compartment-vm-config (Kotlin LibvirtVmConfiguration.kt) ----- */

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

/* An attribute that matches [A-Za-z0-9_.-]{1,64}, or NULL. */
static void put_token(output *out, xmlNodePtr node, const char *attribute)
{
    xmlChar *value = node ? xmlGetProp(node, (const xmlChar *)attribute) : NULL;
    int ok = value != NULL && strlen((const char *)value) >= 1 && strlen((const char *)value) <= 64;
    for (const xmlChar *p = value; ok && *p; p++) {
        ok = (*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '_' || *p == '.' ||
             *p == '-';
    }
    if (ok) {
        put(out, "\"%s\"", (const char *)value);
    } else {
        put(out, "null");
    }
    xmlFree(value);
}

/* Kotlin's toIntOrNull()?.takeIf { it > 0 }: an optional sign, digits, nothing else. */
static int positive_int_text(const char *text, size_t length, long long *value)
{
    if (length == 0 || length > 20) {
        return 0;
    }
    char copy[24];
    memcpy(copy, text, length);
    copy[length] = '\0';
    const char *digits = copy[0] == '+' || copy[0] == '-' ? copy + 1 : copy;
    if (*digits == '\0') {
        return 0;
    }
    for (const char *p = digits; *p; p++) {
        if (*p < '0' || *p > '9') {
            return 0;
        }
    }
    errno = 0;
    long long v = strtoll(copy, NULL, 10);
    if (errno != 0 || v <= 0 || v > INT32_MAX) {
        return 0;
    }
    *value = v;
    return 1;
}

/* An element's trimmed text content as a positive Int. */
static int positive_content(xmlNodePtr node, long long *value)
{
    if (node == NULL) {
        return 0;
    }
    xmlChar *text = xmlNodeGetContent(node);
    int ok = 0;
    if (text != NULL) {
        const char *start = (const char *)text;
        while (*start != '\0' && (unsigned char)*start <= ' ') {
            start++;
        }
        size_t length = strlen(start);
        while (length > 0 && (unsigned char)start[length - 1] <= ' ') {
            length--;
        }
        ok = positive_int_text(start, length, value);
        xmlFree(text);
    }
    return ok;
}

static int memory_bytes(xmlNodePtr node, long long *bytes)
{
    if (node == NULL) {
        return 0;
    }
    xmlChar *text = xmlNodeGetContent(node);
    xmlChar *unit = xmlGetProp(node, (const xmlChar *)"unit");
    int ok = 0;
    if (text != NULL) {
        const char *t = (const char *)text;
        while (*t == ' ' || *t == '\n' || *t == '\t') {
            t++;
        }
        char *end;
        errno = 0;
        long long amount = strtoll(t, &end, 10);
        while (*end == ' ' || *end == '\n' || *end == '\t') {
            end++;
        }
        const char *u = unit ? (const char *)unit : "";
        long long factor = 0;
        if (!strcmp(u, "b") || !strcmp(u, "bytes") || !strcmp(u, "byte")) factor = 1;
        else if (!strcmp(u, "") || !strcmp(u, "k") || !strcmp(u, "KiB")) factor = 1024;
        else if (!strcmp(u, "KB")) factor = 1000;
        else if (!strcmp(u, "m") || !strcmp(u, "MiB")) factor = 1024LL * 1024;
        else if (!strcmp(u, "MB")) factor = 1000LL * 1000;
        else if (!strcmp(u, "g") || !strcmp(u, "GiB")) factor = 1024LL * 1024 * 1024;
        else if (!strcmp(u, "GB")) factor = 1000LL * 1000 * 1000;
        else if (!strcmp(u, "t") || !strcmp(u, "TiB")) factor = 1024LL * 1024 * 1024 * 1024;
        else if (!strcmp(u, "TB")) factor = 1000LL * 1000 * 1000 * 1000;
        if (errno == 0 && *end == '\0' && end != t && amount > 0 && factor > 0 && amount <= INT64_MAX / factor) {
            *bytes = amount * factor;
            ok = 1;
        }
    }
    xmlFree(text);
    xmlFree(unit);
    return ok;
}

static void unavailable(output *out, const char *reason)
{
    put(out, "{\"type\":\"unavailable\",\"reason\":\"%s\"}", reason);
}

int rvd_vm_config(const char *uri, const char *compartment_id, const char *uuid, char *buf, size_t capacity)
{
    virConnectPtr connection = open_checked(uri);
    virDomainPtr domain = connection ? virDomainLookupByUUIDString(connection, uuid) : NULL;
    char *xml = domain && virDomainIsPersistent(domain) == 1 ? virDomainGetXMLDesc(domain, VIR_DOMAIN_XML_INACTIVE) : NULL;
    if (domain) {
        virDomainFree(domain);
    }
    if (connection) {
        virConnectClose(connection);
    }
    int length = rvd_vm_config_from_xml(xml, compartment_id, uuid, buf, capacity);
    free(xml);
    return length;
}

int rvd_vm_config_from_xml(const char *xml, const char *compartment_id, const char *uuid, char *buf, size_t capacity)
{
    output out = {buf, capacity, 0};
    if (xml == NULL) {
        unavailable(&out, "Libvirt could not read a persistent VM definition.");
        return out.used;
    }
    xmlNodePtr root = NULL;
    xmlDocPtr doc = parse_xml(xml, &root);
    if (doc != NULL && !trimmed_equals(only_child(root, "uuid"), uuid)) {
        xmlFreeDoc(doc);
        doc = NULL;
    }
    if (doc == NULL) {
        unavailable(&out, "Libvirt did not confirm the selected VM definition.");
        return out.used;
    }
    xmlNodePtr cpu = only_child(root, "vcpu");
    long long max_vcpus = 0, vcpus = 0;
    int have_max = positive_content(cpu, &max_vcpus);
    int have_vcpus;
    xmlChar *current = cpu ? xmlGetProp(cpu, (const xmlChar *)"current") : NULL;
    if (current != NULL) {
        have_vcpus = positive_int_text((const char *)current, strlen((const char *)current), &vcpus) && have_max &&
                     vcpus <= max_vcpus;
    } else {
        have_vcpus = have_max;
        vcpus = max_vcpus;
    }
    xmlFree(current);
    long long max_memory = 0, memory = 0;
    int have_max_memory = memory_bytes(only_child(root, "memory"), &max_memory);
    xmlNodePtr current_memory = only_child(root, "currentMemory");
    int have_memory;
    if (current_memory != NULL) {
        have_memory = memory_bytes(current_memory, &memory) && (!have_max_memory || memory <= max_memory);
    } else {
        have_memory = have_max_memory;
        memory = max_memory;
    }
    put(&out, "{\"type\":\"report\",\"compartmentId\":\"%s\",\"instanceId\":\"%s\",\"vcpus\":", compartment_id, uuid);
    have_vcpus ? put(&out, "%lld", vcpus) : put(&out, "null");
    put(&out, ",\"maxVcpus\":");
    have_max ? put(&out, "%lld", max_vcpus) : put(&out, "null");
    put(&out, ",\"memoryBytes\":");
    have_memory ? put(&out, "%lld", memory) : put(&out, "null");
    put(&out, ",\"maxMemoryBytes\":");
    have_max_memory ? put(&out, "%lld", max_memory) : put(&out, "null");
    xmlNodePtr devices = only_child(root, "devices");
    put(&out, ",\"disks\":");
    if (devices == NULL) {
        put(&out, "null,\"interfaces\":null}");
        xmlFreeDoc(doc);
        return out.used;
    }
    put(&out, "[");
    const char *separator = "";
    for (xmlNodePtr d = devices->children; d != NULL; d = d->next) {
        if (d->type != XML_ELEMENT_NODE || strcmp((const char *)d->name, "disk") != 0) {
            continue;
        }
        int readonly = 0;
        for (xmlNodePtr c = d->children; c != NULL; c = c->next) {
            readonly |= c->type == XML_ELEMENT_NODE && strcmp((const char *)c->name, "readonly") == 0;
        }
        xmlNodePtr target = only_child(d, "target");
        put(&out, "%s{\"target\":", separator);
        put_token(&out, target, "dev");
        put(&out, ",\"device\":");
        put_token(&out, d, "device");
        put(&out, ",\"bus\":");
        put_token(&out, target, "bus");
        put(&out, ",\"format\":");
        put_token(&out, only_child(d, "driver"), "type");
        put(&out, ",\"readOnly\":%s}", readonly ? "true" : "false");
        separator = ",";
    }
    put(&out, "],\"interfaces\":[");
    separator = "";
    for (xmlNodePtr i = devices->children; i != NULL; i = i->next) {
        if (i->type != XML_ELEMENT_NODE || strcmp((const char *)i->name, "interface") != 0) {
            continue;
        }
        put(&out, "%s{\"type\":", separator);
        put_token(&out, i, "type");
        put(&out, ",\"model\":");
        put_token(&out, only_child(i, "model"), "type");
        put(&out, "}");
        separator = ",";
    }
    put(&out, "]}");
    xmlFreeDoc(doc);
    return out.used;
}
