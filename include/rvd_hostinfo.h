#ifndef RVD_HOSTINFO_H
#define RVD_HOSTINFO_H

#include <stddef.h>

/* The host reports the Kotlin daemon gave: `info` (the kernel facts for this boot) and `host-capabilities` (what the
 * host offers virtual machines and containers, each with the evidence behind it). Each writes the whole reply and
 * returns its length, or -1 when it does not fit. */

int rvd_info_reply(int protocol, char *buf, size_t capacity);
int rvd_host_capabilities_reply(char *buf, size_t capacity);

/* `libvirt-capabilities` (the user's qemu:///session) or, with `system`, `libvirt-capabilities-system`. */
int rvd_libvirt_capabilities_reply(int system, char *buf, size_t capacity);

/* `providers`: one record per provider (Distrobox, libvirt session and system, Podman system and user). */
int rvd_providers_reply(char *buf, size_t capacity);

/* `resource-observations`: this daemon's own cgroup aggregate, read only. */
int rvd_resource_observations_reply(char *buf, size_t capacity);

/* The cgroup.controllers candidates for a unified membership (/proc/PID/cgroup text) under the given mountinfo, most
 * specific mount first. Fills `paths` (the caller frees each) and returns how many. */
size_t rvd_cgroup2_candidates(const char *membership, const char *mountinfo, char **paths, size_t max);

#endif
