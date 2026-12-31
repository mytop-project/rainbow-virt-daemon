#ifndef RVD_RESOURCEPLANS_H
#define RVD_RESOURCEPLANS_H

#include "rvd_inventory.h"

#include <stddef.h>

/* Reading and changing the resources of one running rootless Podman container, as the Kotlin daemon did
 * (CompartmentResourceObservation.kt, PersistentCpuPolicy.kt, PersistentMemoryPolicy.kt): cgroup readings bound to the
 * current execution, and persistent CPU-share and memory-limit changes behind a one-use approval that expires in two
 * minutes. A daemon restart revokes every plan. Each writes its JSON reply into buf and returns its length, or -1. */

/* At most two previews or plans at a time across the daemon (Kotlin MAX_VM_PREVIEWS). Returns 0, or -1 when both are
 * taken. */
int rvd_preview_acquire(void);
void rvd_preview_release(void);

int rvd_box_resources_reply(const rvd_compartment *c, char *buf, size_t capacity);

int rvd_box_cpu_plan(const rvd_compartment *c, int shares, char *buf, size_t capacity);
int rvd_box_cpu_apply(const rvd_compartment *c, int shares, const char *token, char *buf, size_t capacity);

int rvd_box_memory_plan(const rvd_compartment *c, int mib, char *buf, size_t capacity);
int rvd_box_memory_apply(const rvd_compartment *c, int mib, const char *token, char *buf, size_t capacity);

#endif
