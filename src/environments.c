#define _GNU_SOURCE

#include "rvd_environments.h"
#include "rvd_inventory.h"
#include "rvd_libvirt_xml.h"
#include "rvd_observe.h"
#include "rvd_reply.h"

#include <json-c/json.h>
#include <libvirt/libvirt.h>
#include <libvirt/virterror.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* One environment object for every provider (tracker #1037, J5; #1008 section 5.1; #1039 section 5). Each provider is an
 * adapter behind the same `describe` entry; nothing outside its adapter knows which provider it is. */

typedef struct {
    rvd_observation observation;
    json_object *resources; /* owned; NULL when the provider reports none */
    json_object *devices;   /* owned; NULL when the provider reports none */
    json_object *definition; /* owned; the libvirt device tree, for VMs */
    int integrated;         /* the workload shares the user's home and session by design */
} provider_view;

typedef struct {
    const char *provider; /* provider instance id */
    void (*describe)(const rvd_compartment *c, provider_view *view);
} provider_adapter;

static json_object *int_or_null(int present, long long value)
{
    return present ? json_object_new_int64(value) : NULL;
}

/* ----- rootless Podman and integrated containers ----- */

static void podman_resources(const rvd_compartment *c, provider_view *view)
{
    rvd_observation detail_observation;
    rvd_podman_detail detail;
    rvd_observe_podman_detail(c->instance, 3, &detail_observation, &detail);
    if (detail_observation.reply != RVD_OBS_COMPLETED) {
        return;
    }
    json_object *r = json_object_new_object();
    json_object_object_add(r, "vcpus", NULL);
    json_object_object_add(r, "maxVcpus", NULL);
    json_object_object_add(r, "cpuShares", int_or_null(detail.has_cpu_shares && detail.cpu_shares > 0, detail.cpu_shares));
    json_object_object_add(r, "memoryBytes", NULL);
    json_object_object_add(r, "memoryLimitBytes", int_or_null(detail.has_memory && detail.memory > 0, detail.memory));
    json_object_object_add(r, "disks", NULL);
    view->resources = r;
}

static void describe_podman(const rvd_compartment *c, provider_view *view)
{
    rvd_observe_podman(c->instance, &view->observation);
    podman_resources(c, view);
}

static void describe_integrated(const rvd_compartment *c, provider_view *view)
{
    rvd_observe_integrated(c->instance, &view->observation);
    view->integrated = 1;
    podman_resources(c, view);
}

/* ----- libvirt, session and system: one adapter, the connection is its parameter ----- */

static void quiet(void *unused, virErrorPtr error)
{
    (void)unused;
    (void)error;
}

/* The persistent definition, read-only, from a connection that is the one asked for. */
static char *inactive_xml(const char *uri, const char *uuid)
{
    virSetErrorFunc(NULL, quiet);
    virConnectPtr connection = virConnectOpenReadOnly(uri);
    if (connection == NULL) {
        return NULL;
    }
    char *actual = virConnectGetURI(connection);
    const char *type = virConnectGetType(connection);
    char *xml = NULL;
    if (actual != NULL && strcmp(actual, uri) == 0 && type != NULL && strcmp(type, "QEMU") == 0) {
        virDomainPtr domain = virDomainLookupByUUIDString(connection, uuid);
        if (domain != NULL) {
            xml = virDomainGetXMLDesc(domain, VIR_DOMAIN_XML_INACTIVE);
            virDomainFree(domain);
        }
    }
    free(actual);
    virConnectClose(connection);
    return xml;
}

static json_object *member(json_object *o, const char *key)
{
    json_object *v = NULL;
    return o != NULL && json_object_object_get_ex(o, key, &v) ? v : NULL;
}

static void describe_libvirt(const char *uri, const rvd_compartment *c, provider_view *view)
{
    rvd_observe_vm(uri, c->instance, "", &view->observation);
    char *xml = inactive_xml(uri, c->instance);
    if (xml == NULL) {
        return;
    }
    char *text = rvd_xml_domain_tree(xml);
    free(xml);
    json_object *tree = text ? json_tokener_parse(text) : NULL;
    rvd_xml_free(text);
    if (tree == NULL || member(tree, "error") != NULL) {
        json_object_put(tree);
        return;
    }
    json_object *memory = member(tree, "memory"), *vcpus = member(tree, "vcpus"), *devices = member(tree, "devices");
    json_object *r = json_object_new_object();
    json_object_object_add(r, "vcpus", json_object_get(member(vcpus, "current")));
    json_object_object_add(r, "maxVcpus", json_object_get(member(vcpus, "max")));
    json_object_object_add(r, "memoryBytes", json_object_get(member(memory, "bytes")));
    json_object_object_add(r, "maxMemoryBytes", json_object_get(member(memory, "maxBytes")));
    json_object_object_add(r, "cpuShares", NULL);
    json_object_object_add(r, "memoryLimitBytes", NULL);
    json_object_object_add(r, "disks", json_object_get(member(devices, "disks")));
    view->resources = r;
    view->devices = json_object_get(devices);
    view->definition = json_object_get(tree);
    json_object_put(tree);
}

static void describe_session(const rvd_compartment *c, provider_view *view)
{
    describe_libvirt("qemu:///session", c, view);
}

static void describe_system(const rvd_compartment *c, provider_view *view)
{
    describe_libvirt("qemu:///system", c, view);
}

static const provider_adapter *adapter_for(rvd_kind kind)
{
    static const provider_adapter ADAPTERS[] = {
        [RVD_KIND_ROOTLESS_PODMAN] = {"podman:rootless", describe_podman},
        [RVD_KIND_LIBVIRT_QEMU_SESSION] = {"libvirt:qemu:///session", describe_session},
        [RVD_KIND_LIBVIRT_QEMU_SYSTEM] = {"libvirt:qemu:///system", describe_system},
        [RVD_KIND_INTEGRATED_CONTAINER] = {"podman:integrated", describe_integrated},
    };
    return (unsigned)kind < sizeof ADAPTERS / sizeof ADAPTERS[0] ? &ADAPTERS[kind] : NULL;
}

/* ----- the provider-neutral parts ----- */

/* #1008 5.1 states from the provider's own word. */
const char *rvd_environment_state(const char *provider_state)
{
    static const struct {
        const char *provider;
        const char *state;
    } MAP[] = {
        {"running", "running"},   {"blocked", "running"},   {"paused", "paused"},         {"shutoff", "stopped"},
        {"exited", "stopped"},    {"created", "stopped"},   {"configured", "stopped"},    {"stopped", "stopped"},
        {"dead", "stopped"},      {"shutting-down", "stopping"}, {"stopping", "stopping"}, {"removing", "stopping"},
        {"crashed", "crashed"},   {"suspended", "suspended"}, {"initialized", "stopped"},
    };
    for (size_t i = 0; provider_state != NULL && i < sizeof MAP / sizeof MAP[0]; i++) {
        if (strcmp(provider_state, MAP[i].provider) == 0) {
            return MAP[i].state;
        }
    }
    return "unknown";
}

/* The isolation class from evidence only (#1008 5.1, mediation 8.3 wording), never from names. */
const char *rvd_environment_isolation(int observed, int separate_kernel, int integrated, int privileged)
{
    if (!observed) {
        return "Unknown";
    }
    if (privileged) {
        return "Administrator-level";
    }
    if (separate_kernel) {
        return "Separate computer";
    }
    return integrated ? "Integrated" : "Contained";
}

static json_object *describe(const rvd_compartment *c)
{
    json_object *o = json_object_new_object();
    json_object_object_add(o, "id", json_object_new_string(c->id));
    json_object_object_add(o, "name", json_object_new_string(c->name));
    const provider_adapter *adapter = adapter_for(c->kind);
    json_object *provider = json_object_new_object();
    json_object_object_add(provider, "id", json_object_new_string(adapter ? adapter->provider : "unknown"));
    json_object_object_add(provider, "backend", json_object_new_string(rvd_kind_name(c->kind)));
    json_object_object_add(o, "provider", provider);
    json_object_object_add(o, "instanceId", json_object_new_string(c->instance));
    json_object_object_add(o, "group", c->group[0] ? json_object_new_string(c->group) : NULL);

    char fields[RVD_ENV_NOTES_BYTES * 6 + RVD_ENV_DESCRIPTION_BYTES * 6 + 1024];
    if (rvd_environment_fields_json(&c->environment, fields, sizeof fields) > 0) {
        json_object *f = json_tokener_parse(fields);
        json_object_object_foreach(f, key, value)
        {
            json_object_object_add(o, key, json_object_get(value));
        }
        json_object_put(f);
    }

    provider_view view;
    memset(&view, 0, sizeof view);
    if (adapter != NULL) {
        adapter->describe(c, &view);
    }
    const rvd_observation *obs = &view.observation;
    int observed = obs->reply == RVD_OBS_COMPLETED && obs->observed;
    json_object_object_add(o, "state", json_object_new_string(observed ? rvd_environment_state(obs->state) : "unknown"));
    json_object_object_add(o, "providerState", observed && obs->state[0] ? json_object_new_string(obs->state) : NULL);

    json_object *health = json_object_new_object();
    if (observed) {
        json_object_object_add(health, "status", json_object_new_string("ok"));
        json_object_object_add(health, "reason", NULL);
    } else {
        json_object_object_add(health, "status", json_object_new_string("needs-attention"));
        json_object_object_add(health, "reason",
                               json_object_new_string(obs->reason[0] ? obs->reason : "The provider did not report this environment."));
    }
    json_object_object_add(o, "health", health);

    /* A running workload is judged by what is in force; a stopped one by what its next start will have. */
    int active = observed && strcmp(rvd_environment_state(obs->state), "running") == 0;
    int separate = active ? obs->separate_kernel : obs->planned_separate_kernel;
    const rvd_residuals *kept = active ? &obs->residual : &obs->planned_residual;
    json_object *isolation = json_object_new_object();
    int privileged = rvd_residuals_has(kept, RVD_PRIVILEGED_CONTAINER) || rvd_residuals_has(kept, RVD_HOST_NAMESPACES);
    int integrated = view.integrated || rvd_residuals_has(kept, RVD_SHARED_HOME_DIRECTORY);
    json_object_object_add(isolation, "class",
                           json_object_new_string(rvd_environment_isolation(observed, separate, integrated, privileged)));
    json_object_object_add(isolation, "basis", observed ? json_object_new_string(active ? "in force" : "next start") : NULL);
    json_object_object_add(isolation, "separateKernel", observed ? json_object_new_boolean(separate) : NULL);
    json_object *residual = json_object_new_array();
    for (int i = 0; observed && i < kept->count; i++) {
        json_object *item = json_object_new_object();
        json_object_object_add(item, "access", json_object_new_string(rvd_residual_name(kept->items[i])));
        json_object_object_add(item, "text", json_object_new_string(rvd_residual_text(kept->items[i])));
        json_object_array_add(residual, item);
    }
    json_object_object_add(isolation, "residualAccess", residual);
    json_object_object_add(o, "isolation", isolation);

    json_object_object_add(o, "resources", view.resources);
    json_object_object_add(o, "devices", view.devices);
    json_object_object_add(o, "definition", view.definition);

    /* Filled by later jobs; present so clients can be written against the final shape. */
    static const struct {
        const char *field;
        const char *job;
    } LATER[] = {{"template", "J20"}, {"network", "J9"}, {"provides", "J19"}, {"owner", "J23"}, {"apps", "J24"},
                 {"grants", "J5a"}};
    json_object *later = json_object_new_object();
    for (size_t i = 0; i < sizeof LATER / sizeof LATER[0]; i++) {
        json_object_object_add(o, LATER[i].field, NULL);
        json_object_object_add(later, LATER[i].field, json_object_new_string(LATER[i].job));
    }
    json_object_object_add(o, "notYetProvided", later);
    return o;
}

static int emit(json_object *root, char *buf, size_t capacity)
{
    const char *text = json_object_to_json_string_ext(root, JSON_C_TO_STRING_PLAIN | JSON_C_TO_STRING_NOSLASHESCAPE);
    size_t n = strlen(text);
    int result = n + 1 <= capacity ? (int)n : -1;
    if (result >= 0) {
        memcpy(buf, text, n + 1);
    }
    json_object_put(root);
    return result;
}

static int failure(char *buf, size_t capacity, const char *format, ...)
{
    char reason[600];
    va_list args;
    va_start(args, format);
    vsnprintf(reason, sizeof reason, format, args);
    va_end(args);
    json_object *o = json_object_new_object();
    json_object_object_add(o, "type", json_object_new_string("failed"));
    json_object_object_add(o, "reason", json_object_new_string(reason));
    return emit(o, buf, capacity);
}

static rvd_inventory *read_inventory(char *reason, size_t size)
{
    rvd_inventory *inventory = calloc(1, sizeof *inventory);
    if (inventory == NULL) {
        snprintf(reason, size, "Could not read the compartment inventory");
        return NULL;
    }
    if (rvd_inventory_read_present((unsigned)geteuid(), inventory, reason, size) != 0) {
        free(inventory);
        return NULL;
    }
    return inventory;
}

int rvd_environments_reply(char *buf, size_t capacity)
{
    char reason[1200];
    rvd_inventory *inventory = read_inventory(reason, sizeof reason);
    if (inventory == NULL) {
        return failure(buf, capacity, "%s", reason);
    }
    json_object *root = json_object_new_object();
    json_object_object_add(root, "type", json_object_new_string("environments"));
    json_object *list = json_object_new_array();
    for (size_t i = 0; i < inventory->count; i++) {
        json_object_array_add(list, describe(&inventory->entries[i]));
    }
    json_object_object_add(root, "environments", list);
    free(inventory);
    int length = emit(root, buf, capacity);
    return length >= 0 ? length : failure(buf, capacity, "The environment list exceeded the reply limit.");
}

int rvd_environment_reply(const char *id, char *buf, size_t capacity)
{
    if (!rvd_inventory_valid_id(id)) {
        return failure(buf, capacity, "Use a lowercase environment ID of up to 64 characters");
    }
    char reason[1200];
    rvd_inventory *inventory = read_inventory(reason, sizeof reason);
    if (inventory == NULL) {
        return failure(buf, capacity, "%s", reason);
    }
    json_object *found = NULL;
    for (size_t i = 0; i < inventory->count && found == NULL; i++) {
        if (strcmp(inventory->entries[i].id, id) == 0) {
            found = describe(&inventory->entries[i]);
        }
    }
    free(inventory);
    if (found == NULL) {
        return failure(buf, capacity, "No enrolled environment with ID %s", id);
    }
    json_object_object_add(found, "type", json_object_new_string("environment"));
    int length = emit(found, buf, capacity);
    return length >= 0 ? length : failure(buf, capacity, "The environment exceeded the reply limit.");
}

typedef struct {
    const char *id, *field, *value;
    rvd_environment_fields result;
} set_request;

static int set_edit(rvd_inventory *inventory, void *context, char *reason, size_t size)
{
    set_request *r = context;
    for (size_t i = 0; i < inventory->count; i++) {
        if (strcmp(inventory->entries[i].id, r->id) == 0) {
            if (rvd_environment_set_field(&inventory->entries[i].environment, r->field, r->value, reason, size) != 0) {
                return -1;
            }
            r->result = inventory->entries[i].environment;
            return 0;
        }
    }
    snprintf(reason, size, "No enrolled environment with ID %s", r->id);
    return -1;
}

int rvd_environment_set_reply(const char *id, const char *field, const char *value, char *buf, size_t capacity)
{
    if (!rvd_inventory_valid_id(id)) {
        return failure(buf, capacity, "Use a lowercase environment ID of up to 64 characters");
    }
    set_request r = {id, field, value, {0}};
    char reason[1200];
    if (rvd_inventory_update((unsigned)geteuid(), 0, set_edit, &r, reason, sizeof reason) != 0) {
        return failure(buf, capacity, "%s", reason);
    }
    char fields[RVD_ENV_NOTES_BYTES * 6 + RVD_ENV_DESCRIPTION_BYTES * 6 + 1024];
    json_object *o = json_object_new_object();
    json_object_object_add(o, "type", json_object_new_string("environmentUpdated"));
    json_object_object_add(o, "id", json_object_new_string(id));
    json_object_object_add(o, "field", json_object_new_string(field));
    json_object_object_add(o, "environment",
                           rvd_environment_fields_json(&r.result, fields, sizeof fields) > 0 ? json_tokener_parse(fields) : NULL);
    return emit(o, buf, capacity);
}

/* ----- capabilities (J5 step c): what this caller can do with this environment now, and why not ----- */

#define WINDOW_ONLY "Changes to environments are made in the Environment Manager window."

static void answer(json_object *group, const char *name, const char *status, const char *reason)
{
    json_object *o = json_object_new_object();
    json_object_object_add(o, "status", json_object_new_string(status));
    json_object_object_add(o, "reason", reason ? json_object_new_string(reason) : NULL);
    json_object_object_add(group, name, o);
}

static void action(json_object *group, const char *name, int trusted, int ok, const char *why_not)
{
    if (!trusted) {
        answer(group, name, "unavailable", WINDOW_ONLY);
    } else {
        answer(group, name, ok ? "available" : "unavailable", ok ? NULL : why_not);
    }
}

int rvd_environment_capabilities_reply(const char *id, char *buf, size_t capacity)
{
    if (!rvd_inventory_valid_id(id)) {
        return failure(buf, capacity, "Use a lowercase environment ID of up to 64 characters");
    }
    char reason[1200];
    rvd_inventory *inventory = read_inventory(reason, sizeof reason);
    if (inventory == NULL) {
        return failure(buf, capacity, "%s", reason);
    }
    const rvd_compartment *c = NULL;
    for (size_t i = 0; i < inventory->count && c == NULL; i++) {
        if (strcmp(inventory->entries[i].id, id) == 0) {
            c = &inventory->entries[i];
        }
    }
    if (c == NULL) {
        free(inventory);
        return failure(buf, capacity, "No enrolled environment with ID %s", id);
    }
    int trusted = rvd_reply_caller() == RVD_CLASS_SHELL;
    int vm = c->kind == RVD_KIND_LIBVIRT_QEMU_SESSION || c->kind == RVD_KIND_LIBVIRT_QEMU_SYSTEM;
    rvd_observation obs;
    memset(&obs, 0, sizeof obs);
    if (c->kind == RVD_KIND_ROOTLESS_PODMAN) {
        rvd_observe_podman(c->instance, &obs);
    } else if (c->kind == RVD_KIND_INTEGRATED_CONTAINER) {
        rvd_observe_integrated(c->instance, &obs);
    } else {
        rvd_observe_vm(c->kind == RVD_KIND_LIBVIRT_QEMU_SYSTEM ? "qemu:///system" : "qemu:///session", c->instance, "", &obs);
    }
    int observed = obs.reply == RVD_OBS_COMPLETED && obs.observed;
    const char *state = observed ? rvd_environment_state(obs.state) : "unknown";
    int running = strcmp(state, "running") == 0, paused = strcmp(state, "paused") == 0;
    int suspended = strcmp(state, "suspended") == 0, stopping = strcmp(state, "stopping") == 0;
    int stopped = strcmp(state, "stopped") == 0 || strcmp(state, "crashed") == 0;
    const char *unknown = "The provider did not report this environment's state.";

    json_object *root = json_object_new_object();
    json_object_object_add(root, "type", json_object_new_string("capabilities"));
    json_object_object_add(root, "id", json_object_new_string(c->id));
    json_object_object_add(root, "caller", json_object_new_string(trusted ? "trusted" : "read-only"));
    json_object_object_add(root, "state", json_object_new_string(state));

    json_object *actions = json_object_new_object();
    action(actions, "start", trusted, stopped, !observed ? unknown : "It is not stopped.");
    action(actions, "stop", trusted, running || suspended, !observed ? unknown : "It is not running.");
    action(actions, "pause", trusted, running, !observed ? unknown : "It is not running.");
    action(actions, "resume", trusted, paused || suspended, !observed ? unknown : "It is not paused.");
    if (vm) {
        action(actions, "forceStop", trusted, running || paused || suspended || stopping, !observed ? unknown : "It is not running.");
        action(actions, "delete", trusted, stopped, !observed ? unknown : "Stop the VM first. It is running.");
    } else {
        answer(actions, "forceStop", "not-applicable", "A container stops at once; there is no separate forced power off.");
        action(actions, "delete", trusted, stopped, !observed ? unknown : "Stop the container first. It is running.");
    }
    action(actions, "unenrol", trusted, 1, NULL);
    action(actions, "snapshot", trusted, observed, unknown);
    static const char *const LATER_ACTIONS[][2] = {
        {"reboot", "Reboot is not available yet (tracker #1037, J7)."},
        {"forceReset", "Force reset is not available yet (tracker #1037, J7)."},
        {"saveToDisk", "Save to disk is not available yet (tracker #1037, J7)."},
        {"clone", "Clone is not available yet (tracker #1037, J7)."},
        {"rename", "Rename is not available yet (tracker #1037, J7)."},
    };
    for (size_t i = 0; i < sizeof LATER_ACTIONS / sizeof LATER_ACTIONS[0]; i++) {
        answer(actions, LATER_ACTIONS[i][0], "unavailable", LATER_ACTIONS[i][1]);
    }
    json_object_object_add(root, "actions", actions);

    json_object *settings = json_object_new_object();
    static const char *const PERSON[] = {"label", "tags", "notes", "description", "kind", "backup"};
    for (size_t i = 0; i < sizeof PERSON / sizeof PERSON[0]; i++) {
        action(settings, PERSON[i], trusted, 1, NULL);
    }
    if (!trusted) {
        answer(settings, "autostart", "unavailable", WINDOW_ONLY);
    } else {
        answer(settings, "autostart", "available", NULL);
    }
    static const char *const LATER_SETTINGS[][2] = {
        {"vcpus", "Changing processors is not available yet (tracker #1037, J6)."},
        {"memory", "Changing memory is not available yet (tracker #1037, J6)."},
        {"devices", "Changing devices is not available yet (tracker #1037, J6 and J11)."},
        {"network", "Network sources are not available yet (tracker #1037, J9)."},
        {"template", "Templates are not available yet (tracker #1037, J20)."},
    };
    for (size_t i = 0; i < sizeof LATER_SETTINGS / sizeof LATER_SETTINGS[0]; i++) {
        answer(settings, LATER_SETTINGS[i][0], "unavailable", LATER_SETTINGS[i][1]);
    }
    json_object_object_add(root, "settings", settings);
    json_object *notes = json_object_new_object();
    json_object_object_add(notes, "autostart", json_object_new_string("Stored now; starting with the session arrives with J7."));
    json_object_object_add(root, "notes", notes);
    free(inventory);
    int length = emit(root, buf, capacity);
    return length >= 0 ? length : failure(buf, capacity, "The capabilities exceeded the reply limit.");
}
