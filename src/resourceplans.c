#define _GNU_SOURCE

#include "rvd_resourceplans.h"
#include "rvd_hostinfo.h"
#include "rvd_lifecycle.h"
#include "rvd_observe.h"

#include <errno.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>

#define PLAN_SECONDS 120
#define PLAN_SLOTS 32
#define MIB (1024LL * 1024)

/* ----- output ----- */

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

static int rejected(char *buf, size_t capacity, const char *reason)
{
    output out = {buf, capacity, 0};
    put(&out, "{\"type\":\"rejected\",\"reason\":\"%s\"}", reason);
    return out.used;
}

static int unavailable(char *buf, size_t capacity, const char *reason)
{
    output out = {buf, capacity, 0};
    put(&out, "{\"type\":\"unavailable\",\"reason\":\"%s\"}", reason);
    return out.used;
}

static void put_runtime(output *out, const rvd_compartment *c)
{
    put(out, "\"runtime\":{\"backend\":\"%s\",\"instanceId\":\"%s\"}", rvd_kind_name(c->kind), c->instance);
}

/* ----- preview slots ----- */

static pthread_mutex_t slots_lock = PTHREAD_MUTEX_INITIALIZER;
static int slots_used;

int rvd_preview_acquire(void)
{
    pthread_mutex_lock(&slots_lock);
    int ok = slots_used < 2;
    if (ok) {
        slots_used++;
    }
    pthread_mutex_unlock(&slots_lock);
    return ok ? 0 : -1;
}

void rvd_preview_release(void)
{
    pthread_mutex_lock(&slots_lock);
    if (slots_used > 0) {
        slots_used--;
    }
    pthread_mutex_unlock(&slots_lock);
}

/* ----- the execution and its cgroup ----- */

typedef struct {
    long long pid;
    char execution[65];
    char cgroup[4097];
} identity;

static int same_identity(const identity *a, const identity *b)
{
    return a->pid == b->pid && strcmp(a->execution, b->execution) == 0 && strcmp(a->cgroup, b->cgroup) == 0;
}

static int hex64(const char *text)
{
    return strlen(text) == 64 && strspn(text, "0123456789abcdef") == 64;
}

/* One Podman inspect under the workload's operation slot, unless the caller already holds it. */
static int inspect(const rvd_compartment *c, int extras, int locked, rvd_observation *obs, rvd_podman_detail *detail)
{
    if (!locked && rvd_operation_begin(c->instance) != 0) {
        return -1;
    }
    rvd_observe_podman_detail(c->instance, extras, obs, detail);
    if (!locked) {
        rvd_operation_end(c->instance);
    }
    return obs->reply == RVD_OBS_COMPLETED ? 0 : -1;
}

static void identity_of(const rvd_observation *obs, const rvd_podman_detail *detail, identity *id)
{
    id->pid = detail->pid;
    snprintf(id->execution, sizeof id->execution, "%s", obs->execution);
    snprintf(id->cgroup, sizeof id->cgroup, "%s", detail->cgroup);
}

/* Reads a non-negative whole number counter; `limit` is the largest allowed value. */
static int counter(const rvd_cgroup *bound, const char *file, int init, long long limit, long long *value)
{
    char *text = NULL;
    if (rvd_cgroup_read(bound, file, init, &text) != 0) {
        free(text);
        return 0;
    }
    char *start = text;
    while (*start == ' ' || *start == '\n' || *start == '\t' || *start == '\r') {
        start++;
    }
    size_t length = strlen(start);
    while (length > 0 && (start[length - 1] == ' ' || start[length - 1] == '\n' || start[length - 1] == '\t' ||
                          start[length - 1] == '\r')) {
        start[--length] = '\0';
    }
    char *end;
    errno = 0;
    long long parsed = strtoll(start, &end, 10);
    int ok = length > 0 && errno == 0 && *end == '\0' && (start[0] == '-' || start[0] == '+' || (start[0] >= '0' && start[0] <= '9')) &&
             parsed >= 0 && parsed <= limit;
    free(text);
    if (ok) {
        *value = parsed;
    }
    return ok;
}

/* ----- compartment-resource-observations for a running box ----- */

int rvd_box_resources_reply(const rvd_compartment *c, char *buf, size_t capacity)
{
    if (rvd_preview_acquire() != 0) {
        return unavailable(buf, capacity, "PROVIDER_BUSY");
    }
    int length;
    rvd_observation obs;
    rvd_podman_detail detail;
    identity initial, now;
    rvd_cgroup *bound = NULL;
    int unsupported = 0;
    if (inspect(c, 1, 0, &obs, &detail) != 0 || !detail.has_identity || detail.pid <= 0 ||
        (strcmp(obs.state, "running") != 0 && strcmp(obs.state, "paused") != 0) || !hex64(obs.execution)) {
        length = unavailable(buf, capacity, "EXECUTION_BINDING_UNVERIFIED");
        goto done;
    }
    identity_of(&obs, &detail, &initial);
    const char *missing = rvd_cgroup_bind_podman(c->instance, initial.pid, initial.cgroup, &bound, &unsupported);
    if (missing != NULL) {
        length = unavailable(buf, capacity, missing);
        goto done;
    }
    output out = {buf, capacity, 0};
    put(&out, "{\"type\":\"bound-readings\",\"compartmentId\":\"%s\",\"executionId\":\"%s\",\"report\":", c->id,
        initial.execution);
    if (out.used < 0) {
        length = -1;
        goto done;
    }
    int changed = 0;
    int end = rvd_cgroup_report(bound, 0, buf, capacity, (size_t)out.used, &changed);
    if (changed) {
        length = unavailable(buf, capacity, "MEMBERSHIP_CHANGED");
        goto done;
    }
    if (end < 0) {
        length = -1;
        goto done;
    }
    /* The same execution and cgroup must still be bound after the whole batch. */
    rvd_observation again;
    rvd_podman_detail again_detail;
    int same = inspect(c, 1, 0, &again, &again_detail) == 0 && again_detail.has_identity && again_detail.pid > 0 &&
               (strcmp(again.state, "running") == 0 || strcmp(again.state, "paused") == 0) && hex64(again.execution);
    if (same) {
        identity_of(&again, &again_detail, &now);
        same = same_identity(&now, &initial);
    }
    if (!same) {
        length = unavailable(buf, capacity, "EXECUTION_BINDING_UNVERIFIED");
        goto done;
    }
    if (!rvd_cgroup_still_current(bound)) {
        length = unavailable(buf, capacity, "MEMBERSHIP_CHANGED");
        goto done;
    }
    out.used = end;
    put(&out, "}");
    length = out.used;
done:
    rvd_cgroup_free(bound);
    rvd_preview_release();
    return length;
}

/* ----- one-use approvals ----- */

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int new_approval(char secret[33], char id[65])
{
    unsigned char random[16];
    if (getrandom(random, sizeof random, 0) != (ssize_t)sizeof random) {
        return -1;
    }
    for (int i = 0; i < 16; i++) {
        snprintf(secret + i * 2, 3, "%02x", random[i]);
    }
    unsigned char digest[32];
    unsigned int length = 0;
    if (EVP_Digest(secret, 32, digest, &length, EVP_sha256(), NULL) != 1 || length != 32) {
        return -1;
    }
    for (int i = 0; i < 32; i++) {
        snprintf(id + i * 2, 3, "%02x", digest[i]);
    }
    return 0;
}

/* What a plan approved, kept until it is used, replaced or expires. */
typedef struct {
    int used;
    char secret[33];
    char approval[65];
    int64_t deadline;
    unsigned long generation;   /* the inventory it was made against */
    char compartment[65];
    rvd_kind kind;
    char instance[65];
    identity id;
    rvd_cgroup *bound;          /* the cgroup binding the plan read; must still hold when it is applied */
    int requested;              /* shares, or MiB */
    long long before[8];        /* CPU: configured shares, weight. Memory: the six limits, current, swap current. */
    long long target[3];        /* memory only */
} plan_record;

typedef struct {
    pthread_mutex_t lock;
    plan_record records[PLAN_SLOTS];
} plan_store;

static plan_store cpu_plans = {.lock = PTHREAD_MUTEX_INITIALIZER};
static plan_store memory_plans = {.lock = PTHREAD_MUTEX_INITIALIZER};

static void drop(plan_record *r)
{
    rvd_cgroup_free(r->bound);
    memset(r, 0, sizeof *r);
}

/* Stores a copy of `record` (taking its binding) and fills in its approval. Returns 0, or -1 when 32 plans wait. */
static int issue(plan_store *store, plan_record *record)
{
    pthread_mutex_lock(&store->lock);
    int64_t now = now_ms();
    int free_slot = -1;
    for (int i = 0; i < PLAN_SLOTS; i++) {
        plan_record *r = &store->records[i];
        if (r->used && (now - r->deadline >= 0 || (r->kind == record->kind && strcmp(r->instance, record->instance) == 0))) {
            drop(r);
        }
        if (!r->used && free_slot < 0) {
            free_slot = i;
        }
    }
    if (free_slot < 0 || new_approval(record->secret, record->approval) != 0) {
        pthread_mutex_unlock(&store->lock);
        return -1;
    }
    record->used = 1;
    record->deadline = now + PLAN_SECONDS * 1000;
    store->records[free_slot] = *record;
    record->bound = NULL; /* the store owns it now */
    pthread_mutex_unlock(&store->lock);
    return 0;
}

/* Takes the plan for `secret` out of the store. Returns 0 with it in *out (the caller frees its binding), or -1. */
static int consume(plan_store *store, const char *secret, plan_record *out)
{
    pthread_mutex_lock(&store->lock);
    int found = -1;
    for (int i = 0; i < PLAN_SLOTS; i++) {
        plan_record *r = &store->records[i];
        if (r->used && strcmp(r->secret, secret) == 0) {
            if (now_ms() - r->deadline < 0) {
                *out = *r;
                memset(r, 0, sizeof *r);
                found = 0;
            } else {
                drop(r);
            }
            break;
        }
    }
    pthread_mutex_unlock(&store->lock);
    return found;
}

static int expired(const plan_record *r)
{
    return now_ms() - r->deadline >= 0;
}

/* ----- CPU shares ----- */

typedef struct {
    identity id;
    long long shares;
    long long weight;
    rvd_cgroup *bound;
} cpu_evidence;

static int effective_shares(long long configured)
{
    return configured == 0 ? 1024 : (int)configured;
}

/* Kotlin RootlessPodman.readCpuEvidence, run while the caller holds the workload's operation slot. */
static int read_cpu(const rvd_compartment *c, cpu_evidence *e)
{
    memset(e, 0, sizeof *e);
    rvd_observation obs;
    rvd_podman_detail detail;
    if (inspect(c, 2, 1, &obs, &detail) != 0 || strcmp(obs.state, "running") != 0 || !detail.has_identity ||
        !detail.has_cpu_shares) {
        return -1;
    }
    identity_of(&obs, &detail, &e->id);
    e->shares = detail.cpu_shares;
    int unsupported;
    if (rvd_cgroup_bind_podman(c->instance, e->id.pid, e->id.cgroup, &e->bound, &unsupported) != NULL ||
        !rvd_cgroup_still_current(e->bound) || !counter(e->bound, "cpu.weight", 0, 10000, &e->weight) || e->weight < 1) {
        goto fail;
    }
    identity again;
    if (inspect(c, 2, 1, &obs, &detail) != 0 || strcmp(obs.state, "running") != 0 || !detail.has_identity ||
        !detail.has_cpu_shares) {
        goto fail;
    }
    identity_of(&obs, &detail, &again);
    if (!same_identity(&again, &e->id) || detail.cpu_shares != e->shares || !rvd_cgroup_still_current(e->bound)) {
        goto fail;
    }
    return 0;
fail:
    rvd_cgroup_free(e->bound);
    e->bound = NULL;
    return -1;
}

static int cpu_valid(const cpu_evidence *e, const rvd_compartment *c)
{
    return e->id.pid > 0 && hex64(e->id.execution) && rvd_podman_cgroup_path_valid(c->instance, e->id.cgroup) &&
           (e->shares == 0 || (e->shares >= 2 && e->shares <= 262144)) && e->weight >= 1 && e->weight <= 10000 &&
           rvd_cgroup_still_current(e->bound);
}

int rvd_box_cpu_plan(const rvd_compartment *c, int shares, char *buf, size_t capacity)
{
    if (rvd_preview_acquire() != 0) {
        return rejected(buf, capacity, "PROVIDER_BUSY");
    }
    if (rvd_operation_begin(c->instance) != 0) {
        rvd_preview_release();
        return rejected(buf, capacity, "PROVIDER_BUSY");
    }
    int length;
    cpu_evidence e = {0};
    if (read_cpu(c, &e) != 0 || !cpu_valid(&e, c)) {
        length = rejected(buf, capacity, "EXECUTION_UNVERIFIED");
        goto done;
    }
    if (effective_shares(e.shares) == shares) {
        length = rejected(buf, capacity, "ALREADY_CONFIGURED");
        goto done;
    }
    plan_record r = {0};
    r.generation = rvd_inventory_generation();
    snprintf(r.compartment, sizeof r.compartment, "%s", c->id);
    r.kind = c->kind;
    snprintf(r.instance, sizeof r.instance, "%s", c->instance);
    r.id = e.id;
    r.bound = e.bound;
    r.requested = shares;
    r.before[0] = e.shares;
    r.before[1] = e.weight;
    e.bound = NULL;
    if (issue(&cpu_plans, &r) != 0) {
        rvd_cgroup_free(r.bound);
        length = rejected(buf, capacity, "PROVIDER_BUSY");
        goto done;
    }
    output out = {buf, capacity, 0};
    put(&out, "{\"type\":\"plan\",\"approvalToken\":\"%s\",\"approvalId\":\"%s\",\"compartmentId\":\"%s\",", r.secret,
        r.approval, c->id);
    put_runtime(&out, c);
    put(&out, ",\"executionId\":\"%s\",\"before\":{\"configuredShares\":%lld,\"cgroupWeight\":%lld},\"requestedShares\":%d,"
              "\"persistence\":\"PERSISTS_ACROSS_RESTART\",\"expiresInSeconds\":%d}",
        r.id.execution, r.before[0], r.before[1], shares, PLAN_SECONDS);
    length = out.used;
done:
    rvd_cgroup_free(e.bound);
    rvd_operation_end(c->instance);
    rvd_preview_release();
    return length;
}

static int cpu_unknown(char *buf, size_t capacity, const plan_record *r, const rvd_compartment *c, const char *reason)
{
    output out = {buf, capacity, 0};
    put(&out, "{\"type\":\"unknown\",\"approvalId\":\"%s\",\"reason\":\"%s\",\"compartmentId\":\"%s\",", r->approval, reason,
        c->id);
    put_runtime(&out, c);
    put(&out, ",\"executionIdAtApproval\":\"%s\",\"requestedShares\":%d,\"persistence\":\"PERSISTS_ACROSS_RESTART\"}",
        r->id.execution, r->requested);
    return out.used;
}

static int compare(long long a, long long b)
{
    return (a > b) - (a < b);
}

int rvd_box_cpu_apply(const rvd_compartment *c, int shares, const char *token, char *buf, size_t capacity)
{
    if (rvd_preview_acquire() != 0) {
        return rejected(buf, capacity, "PROVIDER_BUSY");
    }
    plan_record r;
    if (consume(&cpu_plans, token, &r) != 0) {
        rvd_preview_release();
        return rejected(buf, capacity, "PLAN_EXPIRED_OR_USED");
    }
    int length;
    int locked = 0;
    cpu_evidence now = {0}, after = {0};
    if (strcmp(c->id, r.compartment) != 0 || shares != r.requested || c->kind != r.kind || strcmp(c->instance, r.instance) != 0) {
        length = rejected(buf, capacity, "APPROVAL_MISMATCH");
        goto done;
    }
    if (r.generation != rvd_inventory_generation()) {
        length = rejected(buf, capacity, "ENROLLMENT_CHANGED");
        goto done;
    }
    if (rvd_operation_begin(c->instance) != 0) {
        length = rejected(buf, capacity, "PROVIDER_BUSY");
        goto done;
    }
    locked = 1;
    if (read_cpu(c, &now) != 0 || !cpu_valid(&now, c) || !same_identity(&now.id, &r.id) || !rvd_cgroup_still_current(r.bound)) {
        length = rejected(buf, capacity, "EXECUTION_UNVERIFIED");
        goto done;
    }
    if (now.shares != r.before[0] || now.weight != r.before[1]) {
        length = rejected(buf, capacity, "BASELINE_CHANGED");
        goto done;
    }
    if (expired(&r)) {
        length = rejected(buf, capacity, "PLAN_EXPIRED_OR_USED");
        goto done;
    }
    if (!rvd_cgroup_still_current(now.bound)) {
        length = rejected(buf, capacity, "EXECUTION_UNVERIFIED");
        goto done;
    }
    /* A persistent change to the container's configuration: once issued, every failure is unknown, never retried. */
    char option[48];
    snprintf(option, sizeof option, "--cpu-shares=%d", r.requested);
    if (!rvd_podman_update(c->instance, option, NULL)) {
        length = cpu_unknown(buf, capacity, &r, c, "PROVIDER_UPDATE_UNCONFIRMED");
        goto done;
    }
    if (read_cpu(c, &after) != 0 || !cpu_valid(&after, c) || !same_identity(&after.id, &now.id) ||
        !rvd_cgroup_still_current(now.bound) || after.shares != r.requested ||
        compare(after.weight, r.before[1]) != compare(r.requested, effective_shares(r.before[0])) ||
        !rvd_cgroup_still_current(after.bound)) {
        length = cpu_unknown(buf, capacity, &r, c, "READBACK_UNCONFIRMED");
        goto done;
    }
    output out = {buf, capacity, 0};
    put(&out, "{\"type\":\"applied\",\"approvalId\":\"%s\",\"compartmentId\":\"%s\",", r.approval, c->id);
    put_runtime(&out, c);
    put(&out, ",\"executionId\":\"%s\",\"before\":{\"configuredShares\":%lld,\"cgroupWeight\":%lld},"
              "\"after\":{\"configuredShares\":%lld,\"cgroupWeight\":%lld},\"persistence\":\"PERSISTS_ACROSS_RESTART\"}",
        now.id.execution, r.before[0], r.before[1], after.shares, after.weight);
    length = out.used;
done:
    rvd_cgroup_free(now.bound);
    rvd_cgroup_free(after.bound);
    rvd_cgroup_free(r.bound);
    if (locked) {
        rvd_operation_end(c->instance);
    }
    rvd_preview_release();
    return length;
}

/* ----- memory limits ----- */

enum { CFG_MEMORY, CFG_COMBINED, SCOPE_MAX, SCOPE_SWAP, INIT_MAX, INIT_SWAP, CURRENT, SWAP_CURRENT };

typedef struct {
    identity id;
    long long v[8];
    rvd_cgroup *bound;
} memory_evidence;

static int finite_configuration(const long long *v)
{
    return v[CFG_MEMORY] > 0 && v[CFG_COMBINED] > v[CFG_MEMORY] && v[SCOPE_MAX] == v[CFG_MEMORY] &&
           v[SCOPE_SWAP] == v[CFG_COMBINED] - v[CFG_MEMORY] && v[INIT_MAX] == v[SCOPE_MAX] && v[INIT_SWAP] == v[SCOPE_SWAP] &&
           v[CURRENT] >= 0 && v[SWAP_CURRENT] >= 0 && v[SWAP_CURRENT] <= v[SCOPE_SWAP];
}

/* Kotlin memoryIncreaseTarget. Returns 0 with the target, or -1. */
static int increase_target(const long long *v, int mib, long long target[3])
{
    if (mib < 64 || mib > 65536 || !finite_configuration(v)) {
        return -1;
    }
    long long requested = (long long)mib * MIB;
    if (requested <= v[CFG_MEMORY] || requested <= v[CURRENT] || v[SCOPE_SWAP] > INT64_MAX - requested) {
        return -1;
    }
    target[0] = requested;
    target[1] = requested + v[SCOPE_SWAP];
    target[2] = v[SCOPE_SWAP];
    return 0;
}

/* Kotlin RootlessPodman.readMemoryEvidence, run while the caller holds the workload's operation slot. */
static int read_memory(const rvd_compartment *c, memory_evidence *e)
{
    memset(e, 0, sizeof *e);
    rvd_observation obs;
    rvd_podman_detail detail;
    if (inspect(c, 3, 1, &obs, &detail) != 0 || strcmp(obs.state, "running") != 0 || !detail.has_identity ||
        !detail.has_memory || !detail.has_combined) {
        return -1;
    }
    identity_of(&obs, &detail, &e->id);
    e->v[CFG_MEMORY] = detail.memory;
    e->v[CFG_COMBINED] = detail.combined;
    int unsupported;
    if (rvd_cgroup_bind_podman(c->instance, e->id.pid, e->id.cgroup, &e->bound, &unsupported) != NULL ||
        !rvd_cgroup_still_current(e->bound) || !counter(e->bound, "memory.max", 0, INT64_MAX, &e->v[SCOPE_MAX]) ||
        !counter(e->bound, "memory.swap.max", 0, INT64_MAX, &e->v[SCOPE_SWAP]) ||
        !counter(e->bound, "memory.max", 1, INT64_MAX, &e->v[INIT_MAX]) ||
        !counter(e->bound, "memory.swap.max", 1, INT64_MAX, &e->v[INIT_SWAP]) ||
        !counter(e->bound, "memory.current", 0, INT64_MAX, &e->v[CURRENT]) ||
        !counter(e->bound, "memory.swap.current", 0, INT64_MAX, &e->v[SWAP_CURRENT])) {
        goto fail;
    }
    identity again;
    if (inspect(c, 3, 1, &obs, &detail) != 0 || strcmp(obs.state, "running") != 0 || !detail.has_identity ||
        !detail.has_memory || !detail.has_combined) {
        goto fail;
    }
    identity_of(&obs, &detail, &again);
    if (!same_identity(&again, &e->id) || detail.memory != e->v[CFG_MEMORY] || detail.combined != e->v[CFG_COMBINED] ||
        !rvd_cgroup_still_current(e->bound) || !finite_configuration(e->v)) {
        goto fail;
    }
    return 0;
fail:
    rvd_cgroup_free(e->bound);
    e->bound = NULL;
    return -1;
}

static int memory_valid(const memory_evidence *e, const rvd_compartment *c)
{
    return e->id.pid > 0 && hex64(e->id.execution) && rvd_podman_cgroup_path_valid(c->instance, e->id.cgroup) &&
           finite_configuration(e->v) && rvd_cgroup_still_current(e->bound);
}

static void put_reading(output *out, const long long *v)
{
    put(out,
        "{\"configuration\":{\"configuredMemoryBytes\":%lld,\"configuredTotalMemoryAndSwapBytes\":%lld,"
        "\"scopeMemoryMaxBytes\":%lld,\"scopeSwapMaxBytes\":%lld,\"initMemoryMaxBytes\":%lld,\"initSwapMaxBytes\":%lld},"
        "\"memoryCurrentBytes\":%lld,\"swapCurrentBytes\":%lld}",
        v[CFG_MEMORY], v[CFG_COMBINED], v[SCOPE_MAX], v[SCOPE_SWAP], v[INIT_MAX], v[INIT_SWAP], v[CURRENT], v[SWAP_CURRENT]);
}

static void put_target(output *out, const long long *t)
{
    put(out, "{\"memoryBytes\":%lld,\"totalMemoryAndSwapBytes\":%lld,\"preservedSwapOnlyBytes\":%lld}", t[0], t[1], t[2]);
}

int rvd_box_memory_plan(const rvd_compartment *c, int mib, char *buf, size_t capacity)
{
    if (rvd_preview_acquire() != 0) {
        return rejected(buf, capacity, "PROVIDER_BUSY");
    }
    if (rvd_operation_begin(c->instance) != 0) {
        rvd_preview_release();
        return rejected(buf, capacity, "PROVIDER_BUSY");
    }
    int length;
    memory_evidence e = {0};
    long long requested = (long long)mib * MIB;
    plan_record r = {0};
    if (read_memory(c, &e) != 0 || !memory_valid(&e, c)) {
        length = rejected(buf, capacity, "EXECUTION_OR_FINITE_LIMITS_UNVERIFIED");
        goto done;
    }
    if (requested == e.v[CFG_MEMORY]) {
        length = rejected(buf, capacity, "ALREADY_CONFIGURED");
        goto done;
    }
    if (requested <= e.v[CURRENT]) {
        length = rejected(buf, capacity, "BELOW_CURRENT_USAGE");
        goto done;
    }
    if (requested < e.v[CFG_MEMORY]) {
        length = rejected(buf, capacity, "REDUCTION_NOT_SUPPORTED");
        goto done;
    }
    if (increase_target(e.v, mib, r.target) != 0) {
        length = rejected(buf, capacity, "EXECUTION_OR_FINITE_LIMITS_UNVERIFIED");
        goto done;
    }
    r.generation = rvd_inventory_generation();
    snprintf(r.compartment, sizeof r.compartment, "%s", c->id);
    r.kind = c->kind;
    snprintf(r.instance, sizeof r.instance, "%s", c->instance);
    r.id = e.id;
    r.bound = e.bound;
    r.requested = mib;
    memcpy(r.before, e.v, sizeof r.before);
    e.bound = NULL;
    if (issue(&memory_plans, &r) != 0) {
        rvd_cgroup_free(r.bound);
        length = rejected(buf, capacity, "PROVIDER_BUSY");
        goto done;
    }
    output out = {buf, capacity, 0};
    put(&out, "{\"type\":\"plan\",\"approvalToken\":\"%s\",\"approvalId\":\"%s\",\"compartmentId\":\"%s\",", r.secret,
        r.approval, c->id);
    put_runtime(&out, c);
    put(&out, ",\"executionId\":\"%s\",\"before\":", r.id.execution);
    put_reading(&out, r.before);
    put(&out, ",\"requestedMiB\":%d,\"target\":", mib);
    put_target(&out, r.target);
    put(&out, ",\"persistence\":\"PERSISTS_ACROSS_RESTART\",\"expiresInSeconds\":%d}", PLAN_SECONDS);
    length = out.used;
done:
    rvd_cgroup_free(e.bound);
    rvd_operation_end(c->instance);
    rvd_preview_release();
    return length;
}

static int memory_unknown(char *buf, size_t capacity, const plan_record *r, const rvd_compartment *c, const char *reason)
{
    output out = {buf, capacity, 0};
    put(&out, "{\"type\":\"unknown\",\"approvalId\":\"%s\",\"reason\":\"%s\",\"compartmentId\":\"%s\",", r->approval, reason,
        c->id);
    put_runtime(&out, c);
    put(&out, ",\"executionIdAtApproval\":\"%s\",\"target\":", r->id.execution);
    put_target(&out, r->target);
    put(&out, ",\"persistence\":\"PERSISTS_ACROSS_RESTART\"}");
    return out.used;
}

int rvd_box_memory_apply(const rvd_compartment *c, int mib, const char *token, char *buf, size_t capacity)
{
    if (rvd_preview_acquire() != 0) {
        return rejected(buf, capacity, "PROVIDER_BUSY");
    }
    plan_record r;
    if (consume(&memory_plans, token, &r) != 0) {
        rvd_preview_release();
        return rejected(buf, capacity, "PLAN_EXPIRED_OR_USED");
    }
    int length;
    int locked = 0;
    memory_evidence now = {0}, after = {0};
    long long target[3];
    if (strcmp(c->id, r.compartment) != 0 || mib != r.requested || c->kind != r.kind || strcmp(c->instance, r.instance) != 0) {
        length = rejected(buf, capacity, "APPROVAL_MISMATCH");
        goto done;
    }
    if (r.generation != rvd_inventory_generation()) {
        length = rejected(buf, capacity, "ENROLLMENT_CHANGED");
        goto done;
    }
    if (rvd_operation_begin(c->instance) != 0) {
        length = rejected(buf, capacity, "PROVIDER_BUSY");
        goto done;
    }
    locked = 1;
    if (read_memory(c, &now) != 0 || !memory_valid(&now, c) || !same_identity(&now.id, &r.id) ||
        !rvd_cgroup_still_current(r.bound)) {
        length = rejected(buf, capacity, "EXECUTION_OR_FINITE_LIMITS_UNVERIFIED");
        goto done;
    }
    /* Usage moves; only the configuration and the execution are exact preconditions. */
    if (memcmp(now.v, r.before, sizeof(long long) * 6) != 0) {
        length = rejected(buf, capacity, "BASELINE_CHANGED");
        goto done;
    }
    if (r.target[0] <= now.v[CURRENT]) {
        length = rejected(buf, capacity, "BELOW_CURRENT_USAGE");
        goto done;
    }
    if (increase_target(now.v, mib, target) != 0 || memcmp(target, r.target, sizeof target) != 0) {
        length = rejected(buf, capacity, "BASELINE_CHANGED");
        goto done;
    }
    if (expired(&r)) {
        length = rejected(buf, capacity, "PLAN_EXPIRED_OR_USED");
        goto done;
    }
    if (!rvd_cgroup_still_current(now.bound)) {
        length = rejected(buf, capacity, "EXECUTION_OR_FINITE_LIMITS_UNVERIFIED");
        goto done;
    }
    char memory_option[48], swap_option[48];
    snprintf(memory_option, sizeof memory_option, "--memory=%lldb", r.target[0]);
    snprintf(swap_option, sizeof swap_option, "--memory-swap=%lldb", r.target[1]);
    if (r.target[0] % MIB != 0 || r.target[2] <= 0 || r.target[1] - r.target[0] != r.target[2] ||
        !rvd_podman_update(c->instance, memory_option, swap_option)) {
        length = memory_unknown(buf, capacity, &r, c, "PROVIDER_UPDATE_UNCONFIRMED");
        goto done;
    }
    if (read_memory(c, &after) != 0 || !memory_valid(&after, c) || !same_identity(&after.id, &now.id) ||
        !rvd_cgroup_still_current(now.bound) || after.v[CFG_MEMORY] != r.target[0] || after.v[CFG_COMBINED] != r.target[1] ||
        after.v[SCOPE_SWAP] != r.target[2] || after.v[CURRENT] > r.target[0] || !rvd_cgroup_still_current(after.bound)) {
        length = memory_unknown(buf, capacity, &r, c, "READBACK_UNCONFIRMED");
        goto done;
    }
    output out = {buf, capacity, 0};
    put(&out, "{\"type\":\"applied\",\"approvalId\":\"%s\",\"compartmentId\":\"%s\",", r.approval, c->id);
    put_runtime(&out, c);
    put(&out, ",\"executionId\":\"%s\",\"before\":", now.id.execution);
    put_reading(&out, now.v);
    put(&out, ",\"after\":");
    put_reading(&out, after.v);
    put(&out, ",\"persistence\":\"PERSISTS_ACROSS_RESTART\"}");
    length = out.used;
done:
    rvd_cgroup_free(now.bound);
    rvd_cgroup_free(after.bound);
    rvd_cgroup_free(r.bound);
    if (locked) {
        rvd_operation_end(c->instance);
    }
    rvd_preview_release();
    return length;
}
