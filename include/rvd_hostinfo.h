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

/* The engine Distrobox will use and what decided it, in Distrobox's own order (Kotlin distroboxEngine). */
typedef struct {
    char manager[256];  /* "" for none */
    char source[512];
    int rootless;
} rvd_distrobox_engine;
void rvd_find_distrobox_engine(rvd_distrobox_engine *engine);

/* `resource-observations`: this daemon's own cgroup aggregate, read only. */
int rvd_resource_observations_reply(char *buf, size_t capacity);

/* A cgroup v2 directory chosen only by the kernel's membership and mountinfo, kept until rvd_cgroup_free. */
typedef struct rvd_cgroup rvd_cgroup;

/* The daemon's own cgroup, or the dedicated scope of a running Podman container (its init PID and the cgroup path Podman
 * reported). Each returns NULL with the binding in *out, or the reason there is none (*unsupported for cgroup v1). */
const char *rvd_cgroup_bind_self(rvd_cgroup **out, int *unsupported);
const char *rvd_cgroup_bind_podman(const char *container_id, long long pid, const char *cgroup_path, rvd_cgroup **out,
                                   int *unsupported);
int rvd_cgroup_still_current(const rvd_cgroup *cgroup);
/* Reads one counter file of the scope (or, with `init`, of the init process's own subgroup). Returns 0, -ENOENT when the
 * kernel does not expose it, -2 when the init subgroup is not visible, or -1. */
int rvd_cgroup_read(const rvd_cgroup *cgroup, const char *file, int init, char **text);
void rvd_cgroup_free(rvd_cgroup *cgroup);
/* Writes a ResourceObservationReport for the scope at buf+at (the daemon's aggregate, or an enrolled container's).
 * Returns the end of what was written, or -1. */
int rvd_cgroup_report(const rvd_cgroup *cgroup, int daemon, char *buf, size_t capacity, size_t at, int *membership_changed);
/* Kotlin validPodmanCgroupPath. */
int rvd_podman_cgroup_path_valid(const char *container_id, const char *path);

/* The cgroup.controllers candidates for a unified membership (/proc/PID/cgroup text) under the given mountinfo, most
 * specific mount first. Fills `paths` (the caller frees each) and returns how many. */
size_t rvd_cgroup2_candidates(const char *membership, const char *mountinfo, char **paths, size_t max);

#endif
