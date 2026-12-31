#define _GNU_SOURCE

#include "rvd_lifecycle.h"
#include "rvd_providers.h"

#include <libvirt/libvirt.h>
#include <libvirt/virterror.h>
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* Acting on one workload, as the Kotlin providers did: the Podman commands of RootlessPodman.kt, and the libvirt
 * LIFECYCLE script of LibvirtQemuSession.kt done with the C API, with the same exit codes. */

/* ----- one operation at a time per workload ----- */

#define BUSY_SLOTS 128

static pthread_mutex_t busy_lock = PTHREAD_MUTEX_INITIALIZER;
static char busy[BUSY_SLOTS][65];

int rvd_operation_begin(const char *instance)
{
    pthread_mutex_lock(&busy_lock);
    int free_slot = -1;
    for (int i = 0; i < BUSY_SLOTS; i++) {
        if (strcmp(busy[i], instance) == 0) {
            pthread_mutex_unlock(&busy_lock);
            return -1;
        }
        if (free_slot < 0 && busy[i][0] == '\0') {
            free_slot = i;
        }
    }
    if (free_slot >= 0) {
        snprintf(busy[free_slot], sizeof busy[free_slot], "%s", instance);
    }
    pthread_mutex_unlock(&busy_lock);
    return free_slot >= 0 ? 0 : -1;
}

void rvd_operation_end(const char *instance)
{
    pthread_mutex_lock(&busy_lock);
    for (int i = 0; i < BUSY_SLOTS; i++) {
        if (strcmp(busy[i], instance) == 0) {
            busy[i][0] = '\0';
        }
    }
    pthread_mutex_unlock(&busy_lock);
}

/* ----- Podman ----- */

static void reply_set(rvd_lifecycle_reply *r, rvd_lifecycle_kind kind, int code, const char *reason)
{
    r->kind = kind;
    r->code = code;
    snprintf(r->reason, sizeof r->reason, "%s", reason ? reason : "");
}

void rvd_podman_action(const char *container_id, const char *operation, rvd_lifecycle_reply *r)
{
    memset(r, 0, sizeof *r);
    r->code = -1;
    char filter_id[96], *argv[10];
    int n = 0;
    argv[n++] = "/usr/bin/podman";
    argv[n++] = "--remote=false";
    argv[n++] = "container";
    int pause_change = strcmp(operation, "pause") == 0 || strcmp(operation, "resume") == 0;
    if (pause_change) {
        snprintf(filter_id, sizeof filter_id, "--filter=id=%s", container_id);
        argv[n++] = strcmp(operation, "pause") == 0 ? "pause" : "unpause";
        argv[n++] = filter_id;
        argv[n++] = strcmp(operation, "pause") == 0 ? "--filter=status=running" : "--filter=status=paused";
    } else {
        argv[n++] = (char *)operation; /* start or stop */
        if (strcmp(operation, "stop") == 0) {
            argv[n++] = "--time";
            argv[n++] = "10";
        }
        argv[n++] = "--";
        argv[n++] = (char *)container_id;
    }
    argv[n] = NULL;
    char text[4097];
    size_t length = 0;
    int code = -1;
    int run = rvd_run(argv, 25000, text, 4096, &length, &code);
    if (run == RVD_RUN_NOT_STARTED || run == RVD_RUN_FAILED) {
        reply_set(r, RVD_LIFECYCLE_UNAVAILABLE, -1, "Could not start the local Podman provider");
        return;
    }
    if (run == RVD_RUN_TIMED_OUT) {
        reply_set(r, RVD_LIFECYCLE_FAILED, -1, "Podman timed out. The runtime state is unconfirmed");
        return;
    }
    if (run == RVD_RUN_TOO_LONG) {
        reply_set(r, RVD_LIFECYCLE_FAILED, -1, "Podman exceeded the output limit");
        return;
    }
    if (code != 0) {
        char reason[160];
        if (pause_change) {
            int pause = strcmp(operation, "pause") == 0;
            snprintf(reason, sizeof reason, "Podman could not %s the enrolled container. Confirm it is still %s.",
                     operation, pause ? "running" : "paused");
        } else {
            snprintf(reason, sizeof reason, "Podman rejected the operation");
        }
        reply_set(r, RVD_LIFECYCLE_FAILED, code, reason);
        return;
    }
    text[length] = '\0';
    char *start = text;
    while (*start == ' ' || *start == '\n' || *start == '\t' || *start == '\r') {
        start++;
    }
    size_t end = strlen(start);
    while (end > 0 && (start[end - 1] == ' ' || start[end - 1] == '\n' || start[end - 1] == '\t' || start[end - 1] == '\r')) {
        end--;
    }
    start[end] = '\0';
    if (strcmp(start, container_id) != 0) {
        reply_set(r, RVD_LIFECYCLE_FAILED, -1, "Podman did not confirm the operation for the enrolled runtime");
        return;
    }
    r->kind = RVD_LIFECYCLE_COMPLETED;
}

int rvd_podman_update(const char *container_id, const char *first, const char *second)
{
    char *argv[] = {"/usr/bin/podman", "--remote=false", "container", "update", (char *)first, (char *)second, "--",
                    (char *)container_id, NULL};
    if (second == NULL) {
        argv[5] = "--";
        argv[6] = (char *)container_id;
        argv[7] = NULL;
    }
    char text[4097];
    size_t length = 0;
    int code = -1;
    if (rvd_run(argv, 25000, text, 4096, &length, &code) != RVD_RUN_OK || code != 0) {
        return 0;
    }
    text[length] = '\0';
    char *start = text;
    while (*start == ' ' || *start == '\n' || *start == '\t' || *start == '\r') {
        start++;
    }
    size_t end = strlen(start);
    while (end > 0 && (start[end - 1] == ' ' || start[end - 1] == '\n' || start[end - 1] == '\t' || start[end - 1] == '\r')) {
        end--;
    }
    start[end] = '\0';
    return strcmp(start, container_id) == 0;
}

/* ----- libvirt (the LIFECYCLE script's operations) ----- */

static void quiet(void *data, virErrorPtr error)
{
    (void)data;
    (void)error;
}

typedef struct {
    virConnectPtr connection;
    const char *uuid;
    int expected;          /* the expected domain ID, or -1 for none */
    int code;              /* the script's exit code */
    char *text;            /* libvirt's message for code 85 */
    size_t text_size;
} script;

static int domain_id(virDomainPtr domain)
{
    unsigned int id = virDomainGetID(domain);
    return id == (unsigned int)-1 ? -1 : (int)id;
}

/* Python's `except libvirt.libvirtError` at the end of the script. Returns the exit code. */
static int libvirt_failure(script *s, const char *operation)
{
    virErrorPtr error = virGetLastError();
    int no_domain = error != NULL && error->code == VIR_ERR_NO_DOMAIN;
    if ((strcmp(operation, "stop") == 0 || s->expected >= 0) && no_domain) {
        return 84;
    }
    const char *message = error != NULL && error->message != NULL ? error->message : "";
    size_t o = 0;
    for (size_t i = 0; message[i] && o < 200 && o + 1 < s->text_size; i++) {
        s->text[o++] = message[i] == '\n' ? ' ' : message[i];
    }
    s->text[o] = '\0';
    return 85;
}

/* same_active_domain: the domain as it is now, still the same active execution, or an exit code (> 0). */
static int same_active(script *s, virDomainPtr domain, int unavailable, virDomainPtr *current)
{
    *current = NULL;
    int previous = domain_id(domain);
    if (s->expected >= 0) {
        unavailable = 84;
        if (previous != s->expected) {
            return 84;
        }
    }
    if (previous <= 0) {
        return unavailable;
    }
    virDomainPtr found = virDomainLookupByUUIDString(s->connection, s->uuid);
    if (found == NULL) {
        virErrorPtr error = virGetLastError();
        if (error != NULL && error->code == VIR_ERR_NO_DOMAIN) {
            return unavailable;
        }
        return -1; /* raise */
    }
    char uuid[VIR_UUID_STRING_BUFLEN];
    if (virDomainGetUUIDString(found, uuid) != 0 || strcmp(uuid, s->uuid) != 0 || virDomainIsActive(found) != 1 ||
        domain_id(found) != previous) {
        virDomainFree(found);
        return unavailable;
    }
    *current = found;
    return 0;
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

static int own_text_is(xmlNodePtr node, const char *wanted)
{
    if (node == NULL) {
        return 0;
    }
    const char *text = node->children && node->children->type == XML_TEXT_NODE && node->children->content
                           ? (const char *)node->children->content : "";
    return strcmp(text, wanted) == 0;
}

/* domain_configuration, full_system_guest and filesystem_exposures. Bit 1: full system; 2: host dir; 4: external. */
static int configuration_facts(virDomainPtr domain, int inactive, const char *uuid)
{
    char *xml;
    if (inactive && virDomainHasManagedSaveImage(domain, 0) == 1) {
        xml = virDomainManagedSaveGetXMLDesc(domain, 0);
    } else {
        xml = virDomainGetXMLDesc(domain, inactive ? VIR_DOMAIN_XML_INACTIVE : 0);
    }
    if (xml == NULL) {
        return 0;
    }
    xmlDocPtr doc = xmlReadMemory(xml, (int)strlen(xml), "domain.xml", NULL,
                                  XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING);
    free(xml);
    xmlNodePtr root = doc ? xmlDocGetRootElement(doc) : NULL;
    int facts = 0;
    if (root != NULL && strcmp((const char *)root->name, "domain") == 0 && own_text_is(first_child(root, "uuid"), uuid)) {
        xmlChar *type = xmlGetProp(root, (const xmlChar *)"type");
        if (type != NULL && (strcmp((const char *)type, "qemu") == 0 || strcmp((const char *)type, "kvm") == 0) &&
            own_text_is(first_child(first_child(root, "os"), "type"), "hvm")) {
            facts |= 1;
        }
        xmlFree(type);
        for (xmlNodePtr devices = root->children; devices != NULL; devices = devices->next) {
            if (devices->type != XML_ELEMENT_NODE || strcmp((const char *)devices->name, "devices") != 0) {
                continue;
            }
            for (xmlNodePtr fs = devices->children; fs != NULL; fs = fs->next) {
                if (fs->type != XML_ELEMENT_NODE || strcmp((const char *)fs->name, "filesystem") != 0) {
                    continue;
                }
                xmlChar *fs_type = xmlGetProp(fs, (const xmlChar *)"type");
                int mount = fs_type == NULL || strcmp((const char *)fs_type, "mount") == 0;
                xmlFree(fs_type);
                xmlNodePtr source = first_child(fs, "source");
                if (!mount || source == NULL) {
                    continue;
                }
                xmlChar *dir = xmlGetProp(source, (const xmlChar *)"dir");
                xmlChar *socket = xmlGetProp(source, (const xmlChar *)"socket");
                facts |= dir && dir[0] ? 2 : 0;
                facts |= socket && socket[0] ? 4 : 0;
                xmlFree(dir);
                xmlFree(socket);
            }
        }
    }
    if (doc) {
        xmlFreeDoc(doc);
    }
    return facts;
}

static long long monotonic_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* Returns the exit code the script would have given: 0, its own codes (77-87), 1 for anything else it raised. */
static int run_script(script *s, const char *operation, int require_kernel, int require_files)
{
    char uuid[VIR_UUID_STRING_BUFLEN];
    virDomainPtr domain = virDomainLookupByUUIDString(s->connection, s->uuid);
    if (domain == NULL) {
        return libvirt_failure(s, operation);
    }
    if (virDomainGetUUIDString(domain, uuid) != 0 || strcmp(uuid, s->uuid) != 0) {
        virDomainFree(domain);
        return 1;
    }
    int code = 0;
    virDomainPtr current = NULL;
#define CHECK(call)                                  \
    do {                                             \
        int checked_ = (call);                       \
        if (checked_ != 0) {                         \
            code = checked_ < 0 ? libvirt_failure(s, operation) : checked_; \
            goto done;                               \
        }                                            \
    } while (0)
#define SWAP(next)                                   \
    do {                                             \
        if (current != NULL && current != domain) {  \
            virDomainFree(current);                  \
        }                                            \
        current = (next);                            \
    } while (0)
    int start = strcmp(operation, "start") == 0, resume = strcmp(operation, "resume") == 0;
    if (start || resume) {
        virDomainPtr target = domain;
        if (require_kernel || require_files) {
            virDomainPtr next = NULL;
            if (resume && s->expected >= 0) {
                CHECK(same_active(s, target, 81, &next));
                SWAP(next);
                target = current;
            }
            int facts = configuration_facts(target, start, s->uuid);
            if (resume && s->expected >= 0) {
                CHECK(same_active(s, target, 81, &next));
                SWAP(next);
                target = current;
            }
            if (require_files) {
                code = facts & 2 ? 78 : facts & 4 ? 80 : 79;
                goto done;
            }
            if (!(facts & 1)) {
                code = 77;
                goto done;
            }
        }
        if (start) {
            if (virDomainCreate(target) != 0) {
                code = libvirt_failure(s, operation);
            }
            goto done;
        }
        virDomainPtr next = NULL;
        CHECK(same_active(s, target, 81, &next));
        SWAP(next);
        int state, reason;
        if (virDomainGetState(current, &state, &reason, 0) != 0) {
            code = libvirt_failure(s, operation);
            goto done;
        }
        if (state != VIR_DOMAIN_PAUSED && state != VIR_DOMAIN_PMSUSPENDED) {
            code = 81;
            goto done;
        }
        CHECK(same_active(s, current, 81, &next));
        SWAP(next);
        if ((state == VIR_DOMAIN_PAUSED ? virDomainResume(current) : virDomainPMWakeup(current, 0)) != 0) {
            code = libvirt_failure(s, operation);
        }
    } else if (strcmp(operation, "pause") == 0) {
        virDomainPtr next = NULL;
        CHECK(same_active(s, domain, 82, &next));
        SWAP(next);
        int state, reason;
        if (virDomainGetState(current, &state, &reason, 0) != 0) {
            code = libvirt_failure(s, operation);
            goto done;
        }
        if (state != VIR_DOMAIN_RUNNING) {
            code = 82;
            goto done;
        }
        CHECK(same_active(s, current, 82, &next));
        SWAP(next);
        if (virDomainSuspend(current) != 0) {
            code = libvirt_failure(s, operation);
        }
    } else if (strcmp(operation, "stop") == 0 || strcmp(operation, "force-stop") == 0) {
        virDomainPtr next = NULL;
        CHECK(same_active(s, domain, 83, &next));
        SWAP(next);
        if (strcmp(operation, "force-stop") == 0) {
            if (virDomainDestroy(current) != 0) {
                code = libvirt_failure(s, operation);
            }
            goto done;
        }
        int active_id = domain_id(current);
        if (virDomainShutdown(current) != 0) {
            code = libvirt_failure(s, operation);
            goto done;
        }
        long long deadline = monotonic_ms() + 15000;
        for (;;) {
            virDomainPtr found = virDomainLookupByUUIDString(s->connection, s->uuid);
            if (found == NULL) {
                code = libvirt_failure(s, operation);
                goto done;
            }
            SWAP(found);
            if (virDomainGetUUIDString(current, uuid) != 0 || strcmp(uuid, s->uuid) != 0) {
                code = 84;
                goto done;
            }
            int active = virDomainIsActive(current) == 1;
            if (active && domain_id(current) != active_id) {
                code = 84;
                goto done;
            }
            int state, reason;
            if (virDomainGetState(current, &state, &reason, 0) != 0) {
                code = libvirt_failure(s, operation);
                goto done;
            }
            if (state == VIR_DOMAIN_CRASHED) {
                code = 86;
                goto done;
            }
            if (state == VIR_DOMAIN_SHUTOFF && !active && virDomainIsActive(current) != 1) {
                break;
            }
            if (monotonic_ms() >= deadline) {
                code = 87;
                goto done;
            }
            usleep(250000);
        }
    } else {
        code = 1;
    }
done:
    SWAP(NULL);
    virDomainFree(domain);
#undef CHECK
#undef SWAP
    return code;
}

int rvd_vm_action(const char *uri, const char *uuid, const char *operation, int require_kernel, int require_files,
                  int expected_domain_id, char *text, size_t text_size)
{
    virSetErrorFunc(NULL, quiet);
    text[0] = '\0';
    virConnectPtr connection = virConnectOpen(uri);
    if (connection == NULL) {
        return 1; /* opening the connection raised before the script's own handler */
    }
    const char *type = virConnectGetType(connection);
    char *actual = virConnectGetURI(connection);
    int ok = type != NULL && strcmp(type, "QEMU") == 0 && actual != NULL && strcmp(actual, uri) == 0;
    free(actual);
    int code = 1;
    if (ok) {
        script s = {connection, uuid, expected_domain_id, 0, text, text_size};
        code = run_script(&s, operation, require_kernel, require_files);
    }
    virConnectClose(connection);
    return code;
}
