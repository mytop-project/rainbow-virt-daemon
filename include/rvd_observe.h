#ifndef RVD_OBSERVE_H
#define RVD_OBSERVE_H

#include <stddef.h>

/* What the daemon observes of one enrolled workload, as the Kotlin providers did (RootlessPodman.decodeObservation,
 * IntegratedContainer.inspectRuntime, LibvirtQemuSession.inspectExecution): the provider's reply, and when it gave one,
 * the state, the guarantees in force or planned, the access the workload keeps, and the identity of the running
 * execution. */

/* The access a workload keeps, in the order the wire lists the names (CompartmentResidualAuthority). */
enum {
    RVD_SHARED_HOST_KERNEL,
    RVD_HOST_FILESYSTEM_PASSTHROUGH,
    RVD_EXTERNAL_FILESYSTEM_SERVICE,
    RVD_SHARED_HOME_DIRECTORY,
    RVD_SHARED_USER_RUNTIME_DIR,
    RVD_SHARED_DISPLAY_SOCKET,
    RVD_SHARED_AUDIO_SOCKET,
    RVD_HOST_DEVICE_NODES,
    RVD_HOST_GPU_DRI,
    RVD_HOST_GPU_NVIDIA,
    RVD_CONTAINER_ENGINE_SOCKET,
    RVD_HOST_NAMESPACES,
    RVD_PRIVILEGED_CONTAINER,
    RVD_RELAXED_CONFINEMENT,
    RVD_HOST_INTEGRATION_UNVERIFIED,
    RVD_RESIDUALS
};

const char *rvd_residual_name(int residual);
const char *rvd_residual_text(int residual);

/* A set that keeps the order its members were added in, as Kotlin's sets did on the wire. */
typedef struct {
    int items[RVD_RESIDUALS];
    int count;
} rvd_residuals;

void rvd_residuals_add(rvd_residuals *set, int residual);
int rvd_residuals_has(const rvd_residuals *set, int residual);

typedef enum { RVD_OBS_COMPLETED, RVD_OBS_FAILED, RVD_OBS_UNAVAILABLE } rvd_obs_reply;

typedef struct {
    rvd_obs_reply reply;
    char reason[512];                /* for a failed or unavailable reply */
    int code;                        /* the provider's exit code for a failed reply, or -1 */
    int observed;                    /* a completed reply carries an observation */
    char state[33];
    int separate_kernel;             /* SEPARATE_KERNEL in force */
    int planned_separate_kernel;     /* SEPARATE_KERNEL for the next start */
    rvd_residuals residual;          /* in force */
    rvd_residuals planned_residual;  /* for the next start */
    int domain_id;                   /* > 0 for an active domain */
    char execution[65];              /* empty when there is no verified execution */
} rvd_observation;

/* Rootless Podman: `podman container inspect` with the Kotlin format, and the execution ID derived from the process. */
void rvd_observe_podman(const char *container_id, rvd_observation *out);

/* What a resource inspect adds (Kotlin RootlessPodman.decodeObservation). */
typedef struct {
    long long pid;
    int has_identity;        /* a running execution and a cgroup path that names this container */
    char cgroup[4097];
    int has_cpu_shares;
    long long cpu_shares;    /* 0, or 2 to 262144 */
    int has_memory;
    long long memory;        /* bytes, 0 for none */
    int has_combined;
    long long combined;      /* memory and swap together, -1 for unlimited */
} rvd_podman_detail;

/* A Podman inspect that also asks for the cgroup path (extras 1), the CPU shares (2) and the memory limits (3). */
void rvd_observe_podman_detail(const char *container_id, int extras, rvd_observation *out, rvd_podman_detail *detail);

/* The Kotlin runningPodmanExecutionId: a digest of the container, the boot and its process with its start time, or "". */
void rvd_podman_execution_id(const char *container_id, long long pid, long long started_at, char out[65]);

/* An integrated container: the Podman observation plus what its configuration shares with the host. */
void rvd_observe_integrated(const char *container_id, rvd_observation *out);

/* A libvirt domain on `uri` (qemu:///session or qemu:///system). A non-empty `expected` execution must still be the
 * current one, or the reply is unavailable with the execution-changed reason. */
void rvd_observe_vm(const char *uri, const char *uuid, const char *expected, rvd_observation *out);

/* The execution ID of the active domain and its domain ID, or "" and 0. */
void rvd_vm_execution(const char *uri, const char *uuid, char execution[65], int *domain_id);

/* Ends the current activation's execution ID, after the daemon stopped the domain. */
void rvd_vm_forget_execution(const char *uri, const char *uuid);

/* Writes the compartment-vm-config reply for the persistent definition. Returns its length or -1. */
int rvd_vm_config(const char *uri, const char *compartment_id, const char *uuid, char *buf, size_t capacity);

/* The same report from a definition already read (NULL when libvirt could not read one). */
int rvd_vm_config_from_xml(const char *xml, const char *compartment_id, const char *uuid, char *buf, size_t capacity);

/* What an integrated container's `podman inspect` JSON shares with the host. Returns 0, or -1 when it is not one
 * container object. */
int rvd_integrated_residuals(const char *text, const char *home, const char *runtime_dir, rvd_residuals *found);

/* Box facts for `compartment-enter` and Distrobox: the Kotlin inspectBox. Returns 0 or -1. */
typedef struct {
    char state[33];
    char name[256];
    int distrobox;
} rvd_box_facts;

int rvd_inspect_box(const char *container_id, rvd_box_facts *out);

/* The first Distrobox the Kotlin daemon would have used, or NULL. */
const char *rvd_find_distrobox(char *buf, size_t size);

#define RVD_EXECUTION_CHANGED \
    "The selected execution has changed or cannot be verified. Refresh the compartment state."

#endif
