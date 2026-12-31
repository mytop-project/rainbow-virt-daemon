#define _GNU_SOURCE

#include "rvd_hostinfo.h"

#include <libvirt/libvirt.h>
#include <libvirt/virterror.h>
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/xpath.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* libvirt-capabilities and libvirt-capabilities-system, as the Kotlin LibvirtCapabilityProbe.kt reported them: the host
 * capabilities from a read-only connection, and for each hardware-virtualized guest architecture the domain
 * capabilities from a normal connection to the same daemon. No domain is opened or changed. */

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
        } else if (c < 0x20) {
            put(out, "\\u%04x", c);
        } else {
            put(out, "%c", c);
        }
    }
    put(out, "\"");
}

static void quiet(void *data, virErrorPtr error)
{
    (void)data;
    (void)error;
}

static void quiet_xml(void *data, const char *format, ...)
{
    (void)data;
    (void)format;
}

#define MAX_DOMAIN_QUERIES 32
#define MAX_GUESTS 64

typedef struct {
    char arch[64];
    char virttype[8];
    char *xml;     /* an answer, or NULL with `error` */
    char error[301];
} domain_answer;

/* ----- strings by XPath, trimmed and non-empty, as the Kotlin strings() helper ----- */

typedef struct {
    char **items;
    size_t count;
} strings;

static void strings_add(strings *s, const char *text, int distinct)
{
    if (distinct) {
        for (size_t i = 0; i < s->count; i++) {
            if (strcmp(s->items[i], text) == 0) {
                return;
            }
        }
    }
    char **grown = realloc(s->items, (s->count + 1) * sizeof *grown);
    if (grown == NULL) {
        return;
    }
    s->items = grown;
    s->items[s->count] = strdup(text);
    if (s->items[s->count] != NULL) {
        s->count++;
    }
}

static void strings_free(strings *s)
{
    for (size_t i = 0; i < s->count; i++) {
        free(s->items[i]);
    }
    free(s->items);
    s->items = NULL;
    s->count = 0;
}

static void xpath_strings(xmlXPathContextPtr context, xmlNodePtr node, const char *path, strings *out, int distinct)
{
    if (context == NULL) {
        return;
    }
    context->node = node;
    xmlXPathObjectPtr result = xmlXPathEvalExpression((const xmlChar *)path, context);
    if (result != NULL && result->type == XPATH_NODESET && result->nodesetval != NULL) {
        for (int i = 0; i < result->nodesetval->nodeNr; i++) {
            xmlChar *text = xmlNodeGetContent(result->nodesetval->nodeTab[i]);
            if (text != NULL) {
                char *start = (char *)text;
                while (*start != '\0' && (unsigned char)*start <= ' ') {
                    start++;
                }
                size_t n = strlen(start);
                while (n > 0 && (unsigned char)start[n - 1] <= ' ') {
                    n--;
                }
                start[n] = '\0';
                if (n > 0) {
                    strings_add(out, start, distinct);
                }
                xmlFree(text);
            }
        }
    }
    xmlXPathFreeObject(result);
}

static void put_strings(output *out, const strings *s)
{
    put(out, "[");
    for (size_t i = 0; i < s->count; i++) {
        put(out, "%s", i ? "," : "");
        put_string(out, s->items[i]);
    }
    put(out, "]");
}

static int contains(const strings *s, const char *text)
{
    for (size_t i = 0; i < s->count; i++) {
        if (strcmp(s->items[i], text) == 0) {
            return 1;
        }
    }
    return 0;
}

static xmlDocPtr read_xml(const char *text)
{
    return xmlReadMemory(text, (int)strlen(text), "capabilities.xml", NULL,
                         XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING);
}

/* ----- the libvirt queries (the Kotlin LIBVIRT_CAPABILITIES script) ----- */

static void collect_domain_answers(virConnectPtr queries, const char *queries_error, xmlDocPtr caps, domain_answer *answers,
                                   size_t *answer_count, domain_answer *failures, size_t *failure_count)
{
    xmlNodePtr root = xmlDocGetRootElement(caps);
    for (xmlNodePtr guest = root ? root->children : NULL; guest != NULL; guest = guest->next) {
        if (guest->type != XML_ELEMENT_NODE || strcmp((const char *)guest->name, "guest") != 0) {
            continue;
        }
        /* findtext("os_type") == "hvm": the first os_type's own text */
        xmlNodePtr os_type = NULL, arch = NULL;
        for (xmlNodePtr c = guest->children; c != NULL; c = c->next) {
            if (c->type == XML_ELEMENT_NODE && os_type == NULL && strcmp((const char *)c->name, "os_type") == 0) {
                os_type = c;
            }
            if (c->type == XML_ELEMENT_NODE && arch == NULL && strcmp((const char *)c->name, "arch") == 0) {
                arch = c;
            }
        }
        xmlChar *os = os_type && os_type->children && os_type->children->type == XML_TEXT_NODE
                          ? xmlNodeGetContent(os_type->children) : NULL;
        int hvm = os != NULL && strcmp((const char *)os, "hvm") == 0;
        xmlFree(os);
        if (!hvm || arch == NULL) {
            continue;
        }
        xmlChar *name = xmlGetProp(arch, (const xmlChar *)"name");
        xmlChar *emulator = NULL;
        const char *machine = NULL, *first_machine = NULL;
        int has_q35 = 0;
        for (int pass = 0; pass < 2 && first_machine == NULL; pass++) {
            for (xmlNodePtr c = arch->children; c != NULL; c = c->next) {
                if (c->type != XML_ELEMENT_NODE) {
                    continue;
                }
                if (pass == 0 && emulator == NULL && strcmp((const char *)c->name, "emulator") == 0 && c->children &&
                    c->children->type == XML_TEXT_NODE) {
                    emulator = xmlNodeGetContent(c->children);
                }
                xmlNodePtr list = pass == 0 ? c : NULL;
                if (pass == 1 && strcmp((const char *)c->name, "domain") == 0) {
                    for (xmlNodePtr m = c->children; m != NULL; m = m->next) {
                        if (m->type == XML_ELEMENT_NODE && strcmp((const char *)m->name, "machine") == 0 && m->children &&
                            m->children->type == XML_TEXT_NODE && m->children->content && m->children->content[0]) {
                            if (first_machine == NULL) {
                                first_machine = (const char *)m->children->content;
                            }
                            has_q35 |= strcmp((const char *)m->children->content, "q35") == 0;
                        }
                    }
                }
                if (list != NULL && strcmp((const char *)c->name, "machine") == 0 && c->children &&
                    c->children->type == XML_TEXT_NODE && c->children->content && c->children->content[0]) {
                    if (first_machine == NULL) {
                        first_machine = (const char *)c->children->content;
                    }
                    has_q35 |= strcmp((const char *)c->children->content, "q35") == 0;
                }
            }
        }
        if (name == NULL || name[0] == '\0' || emulator == NULL || emulator[0] == '\0' || first_machine == NULL) {
            xmlFree(name);
            xmlFree(emulator);
            continue;
        }
        machine = has_q35 ? "q35" : first_machine;
        for (xmlNodePtr domain = arch->children; domain != NULL; domain = domain->next) {
            if (domain->type != XML_ELEMENT_NODE || strcmp((const char *)domain->name, "domain") != 0) {
                continue;
            }
            xmlChar *virttype = xmlGetProp(domain, (const xmlChar *)"type");
            int usable = virttype != NULL &&
                         (strcmp((const char *)virttype, "kvm") == 0 || strcmp((const char *)virttype, "qemu") == 0);
            if (*answer_count >= MAX_DOMAIN_QUERIES || !usable) {
                xmlFree(virttype);
                continue;
            }
            char *result = NULL;
            char last[301];
            snprintf(last, sizeof last, "%s", queries_error ? queries_error : "");
            /* The alias (q35) is tried first, then libvirt's own default machine for the architecture. */
            for (int attempt = 0; queries != NULL && attempt < 2 && result == NULL; attempt++) {
                result = virConnectGetDomainCapabilities(queries, (const char *)emulator, (const char *)name,
                                                         attempt == 0 ? machine : NULL, (const char *)virttype, 0);
                if (result == NULL) {
                    const char *message = virGetLastErrorMessage();
                    snprintf(last, sizeof last, "%s", message ? message : "");
                }
            }
            domain_answer *slot = result != NULL ? &answers[(*answer_count)++] : (*failure_count < MAX_GUESTS * 2 ? &failures[(*failure_count)++] : NULL);
            if (slot != NULL) {
                snprintf(slot->arch, sizeof slot->arch, "%s", (const char *)name);
                snprintf(slot->virttype, sizeof slot->virttype, "%s", (const char *)virttype);
                slot->xml = result;
                if (result == NULL) {
                    snprintf(slot->error, sizeof slot->error, "%.300s", last[0] ? last : "unknown error");
                }
            } else {
                free(result);
            }
            xmlFree(virttype);
        }
        xmlFree(name);
        xmlFree(emulator);
    }
}

/* ----- the report (Kotlin parseLibvirtCapabilities) ----- */

static int compare_arch(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static void put_guest(output *out, xmlXPathContextPtr context, xmlNodePtr arch, const char *name, const domain_answer *answers,
                      size_t answer_count, const domain_answer *failures, size_t failure_count)
{
    strings emulator = {NULL, 0}, machines = {NULL, 0}, types = {NULL, 0};
    xpath_strings(context, arch, "emulator", &emulator, 0);
    xpath_strings(context, arch, "machine", &machines, 1);
    xpath_strings(context, arch, "domain/machine", &machines, 1);
    xpath_strings(context, arch, "domain/@type", &types, 0);
    const char *default_machine = contains(&machines, "q35") ? "q35" : machines.count ? machines.items[0] : NULL;

    /* Prefer the KVM answer: it is what a native guest would get. One that cannot be read falls through. */
    xmlDocPtr dom = NULL;
    char problem[512] = "";
    for (int pass = 0; pass < 2 && dom == NULL; pass++) {
        for (size_t i = 0; i < answer_count && dom == NULL; i++) {
            int kvm = strcmp(answers[i].virttype, "kvm") == 0;
            if (strcmp(answers[i].arch, name) != 0 || (pass == 0) != kvm) {
                continue;
            }
            xmlDocPtr doc = read_xml(answers[i].xml);
            xmlNodePtr root = doc ? xmlDocGetRootElement(doc) : NULL;
            if (doc == NULL) {
                const xmlError *error = xmlGetLastError();
                char first[256] = "";
                if (error != NULL && error->message != NULL) {
                    snprintf(first, sizeof first, "%.*s", (int)strcspn(error->message, "\n"), error->message);
                }
                snprintf(problem, sizeof problem, "libvirt returned domain capabilities that could not be read: %s", first);
            } else if (root == NULL || strcmp((const char *)root->name, "domainCapabilities") != 0) {
                snprintf(problem, sizeof problem, "libvirt returned something other than domain capabilities");
                xmlFreeDoc(doc);
            } else {
                dom = doc;
            }
        }
    }
    if (dom == NULL && problem[0] == '\0') {
        for (size_t i = 0; i < failure_count; i++) {
            if (strcmp(failures[i].arch, name) == 0) {
                snprintf(problem, sizeof problem, "libvirt refused the %s query: %s", failures[i].virttype, failures[i].error);
                break;
            }
        }
        if (problem[0] == '\0') {
            snprintf(problem, sizeof problem, "libvirt returned no domain capabilities for %s", name);
        }
    }
    xmlXPathContextPtr dom_context = dom ? xmlXPathNewContext(dom) : NULL;
    static const char *const devices[][2] = {
        {"graphics", "/domainCapabilities/devices/graphics[@supported='yes']/enum[@name='type']/value"},
        {"video", "/domainCapabilities/devices/video[@supported='yes']/enum[@name='modelType']/value"},
        {"diskBuses", "/domainCapabilities/devices/disk[@supported='yes']/enum[@name='bus']/value"},
        {"hostdevSubsystems", "/domainCapabilities/devices/hostdev[@supported='yes']/enum[@name='subsysType']/value"},
        {"tpmModels", "/domainCapabilities/devices/tpm[@supported='yes']/enum[@name='model']/value"},
        {"filesystemDrivers", "/domainCapabilities/devices/filesystem[@supported='yes']/enum[@name='driverType']/value"},
    };
    strings loaders = {NULL, 0}, firmware = {NULL, 0};
    xpath_strings(dom_context, dom ? (xmlNodePtr)dom : NULL, "/domainCapabilities/os/loader[@supported='yes']/value",
                  &loaders, 0);
    xpath_strings(dom_context, dom ? (xmlNodePtr)dom : NULL,
                  "/domainCapabilities/os[@supported='yes']/enum[@name='firmware']/value", &firmware, 0);

    put(out, "{\"arch\":");
    put_string(out, name);
    put(out, ",\"emulator\":");
    put_string(out, emulator.count ? emulator.items[0] : "");
    put(out, ",\"machines\":");
    put_strings(out, &machines);
    put(out, ",\"defaultMachine\":");
    if (default_machine != NULL) {
        put_string(out, default_machine);
    } else {
        put(out, "null");
    }
    put(out, ",\"kvm\":%s,\"tcg\":%s,\"firmwareLoaders\":", contains(&types, "kvm") ? "true" : "false",
        contains(&types, "qemu") ? "true" : "false");
    put_strings(out, &loaders);
    put(out, ",\"firmwareAutoselect\":%s", contains(&firmware, "efi") ? "true" : "false");
    for (size_t i = 0; i < sizeof devices / sizeof devices[0]; i++) {
        strings values = {NULL, 0};
        xpath_strings(dom_context, dom ? (xmlNodePtr)dom : NULL, devices[i][1], &values, 0);
        put(out, ",\"%s\":", devices[i][0]);
        put_strings(out, &values);
        strings_free(&values);
    }
    put(out, ",\"domainCapabilitiesKnown\":%s,\"domainCapabilitiesProblem\":", dom ? "true" : "false");
    if (dom == NULL) {
        put_string(out, problem);
    } else {
        put(out, "null");
    }
    put(out, "}");
    strings_free(&loaders);
    strings_free(&firmware);
    strings_free(&emulator);
    strings_free(&machines);
    strings_free(&types);
    if (dom_context) {
        xmlXPathFreeContext(dom_context);
    }
    if (dom) {
        xmlFreeDoc(dom);
    }
}

/* Its working buffers are shared, so one report at a time. */
static pthread_mutex_t report_lock = PTHREAD_MUTEX_INITIALIZER;

static int libvirt_capabilities_reply_locked(int system, char *buf, size_t capacity);

int rvd_libvirt_capabilities_reply(int system, char *buf, size_t capacity)
{
    pthread_mutex_lock(&report_lock);
    int length = libvirt_capabilities_reply_locked(system, buf, capacity);
    pthread_mutex_unlock(&report_lock);
    return length;
}

static int libvirt_capabilities_reply_locked(int system, char *buf, size_t capacity)
{
    output out = {buf, capacity, 0};
    const char *uri = system ? "qemu:///system" : "qemu:///session";
    const char *failure =
        system ? "libvirt could not report capabilities. Check python3-libvirt and the user session daemon. Check that "
                 "python3-libvirt is installed and that libvirt's own authorization lets this user open qemu:///system "
                 "(polkit, or membership of the group that owns /run/libvirt/libvirt-sock). Nothing is run as root for you."
               : "libvirt could not report capabilities. Check python3-libvirt and the user session daemon.";
    virSetErrorFunc(NULL, quiet);
    xmlSetGenericErrorFunc(NULL, quiet_xml);
    virConnectPtr connection = virConnectOpenReadOnly(uri);
    char queries_error[301] = "";
    virConnectPtr queries = virConnectOpen(uri);
    if (queries == NULL) {
        const char *message = virGetLastErrorMessage();
        snprintf(queries_error, sizeof queries_error, "%s", message ? message : "");
    } else {
        const char *type = virConnectGetType(queries);
        char *actual = virConnectGetURI(queries);
        int ok = type != NULL && strcmp(type, "QEMU") == 0 && actual != NULL && strcmp(actual, uri) == 0;
        free(actual);
        if (!ok) {
            virConnectClose(queries);
            queries = NULL;
            snprintf(queries_error, sizeof queries_error, "The local libvirt QEMU session is unavailable");
        }
    }
    char *capabilities = NULL;
    unsigned long version = 0;
    if (connection != NULL) {
        const char *type = virConnectGetType(connection);
        char *actual = virConnectGetURI(connection);
        int ok = type != NULL && strcmp(type, "QEMU") == 0 && actual != NULL && strcmp(actual, uri) == 0;
        free(actual);
        if (ok) {
            capabilities = virConnectGetCapabilities(connection);
        }
        if (capabilities != NULL && virConnectGetLibVersion(connection, &version) != 0) {
            free(capabilities);
            capabilities = NULL;
        }
    }
    xmlDocPtr caps = capabilities ? read_xml(capabilities) : NULL;
    if (caps == NULL) {
        if (capabilities != NULL) {
            put(&out, "{\"type\":\"unavailable\",\"reason\":\"libvirt returned capabilities that could not be read\"}");
        } else {
            put(&out, "{\"type\":\"unavailable\",\"reason\":");
            put_string(&out, failure);
            put(&out, "}");
        }
        free(capabilities);
        if (queries) {
            virConnectClose(queries);
        }
        if (connection) {
            virConnectClose(connection);
        }
        return out.used;
    }
    static domain_answer answers[MAX_DOMAIN_QUERIES], failures[MAX_GUESTS * 2];
    size_t answer_count = 0, failure_count = 0;
    memset(answers, 0, sizeof answers);
    memset(failures, 0, sizeof failures);
    collect_domain_answers(queries, queries ? NULL : queries_error, caps, answers, &answer_count, failures, &failure_count);
    if (queries) {
        virConnectClose(queries);
    }
    virConnectClose(connection);

    xmlXPathContextPtr context = xmlXPathNewContext(caps);
    strings host_arch = {NULL, 0};
    xpath_strings(context, (xmlNodePtr)caps, "/capabilities/host/cpu/arch", &host_arch, 0);
    put(&out, "{\"type\":\"report\",\"report\":{\"connection\":\"%s\",\"hostArch\":", system ? "SYSTEM" : "SESSION");
    put_string(&out, host_arch.count ? host_arch.items[0] : "unknown");
    put(&out, ",\"libvirtVersion\":%lu,\"guests\":[", version);
    strings_free(&host_arch);

    /* The guests by architecture name; a later one of the same name replaces the earlier, as Kotlin's map did. */
    context->node = (xmlNodePtr)caps;
    xmlXPathObjectPtr nodes = xmlXPathEvalExpression((const xmlChar *)"/capabilities/guest[os_type='hvm']/arch", context);
    char *names[MAX_GUESTS];
    xmlNodePtr arches[MAX_GUESTS];
    size_t count = 0;
    for (int i = 0; nodes && nodes->nodesetval && i < nodes->nodesetval->nodeNr; i++) {
        xmlNodePtr arch = nodes->nodesetval->nodeTab[i];
        xmlChar *name = xmlGetProp(arch, (const xmlChar *)"name");
        int blank = 1;
        for (const xmlChar *p = name; p && *p; p++) {
            blank &= *p == ' ' || *p == '\t' || *p == '\n' || *p == '\r';
        }
        strings emulator = {NULL, 0};
        xpath_strings(context, arch, "emulator", &emulator, 0);
        if (name != NULL && !blank && emulator.count > 0) {
            size_t at = count;
            for (size_t j = 0; j < count; j++) {
                if (strcmp(names[j], (const char *)name) == 0) {
                    at = j;
                }
            }
            if (at == count && count < MAX_GUESTS) {
                names[count] = strdup((const char *)name);
                arches[count++] = arch;
            } else if (at < count) {
                arches[at] = arch;
            }
        }
        strings_free(&emulator);
        xmlFree(name);
    }
    /* sorted by architecture, carrying each node with its name */
    for (size_t i = 1; i < count; i++) {
        for (size_t j = i; j > 0 && compare_arch(&names[j - 1], &names[j]) > 0; j--) {
            char *n = names[j - 1];
            names[j - 1] = names[j];
            names[j] = n;
            xmlNodePtr a = arches[j - 1];
            arches[j - 1] = arches[j];
            arches[j] = a;
        }
    }
    for (size_t i = 0; i < count; i++) {
        put(&out, "%s", i ? "," : "");
        put_guest(&out, context, arches[i], names[i], answers, answer_count, failures, failure_count);
        free(names[i]);
    }
    put(&out, "]}}");
    xmlXPathFreeObject(nodes);
    xmlXPathFreeContext(context);
    xmlFreeDoc(caps);
    for (size_t i = 0; i < answer_count; i++) {
        free(answers[i].xml);
    }
    free(capabilities);
    return out.used;
}
