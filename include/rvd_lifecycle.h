#ifndef RVD_LIFECYCLE_H
#define RVD_LIFECYCLE_H

#include <stddef.h>

/* Acting on one enrolled workload: start, stop, pause and resume through rootless Podman, and the same plus force-stop
 * through libvirt. */

typedef enum { RVD_LIFECYCLE_COMPLETED, RVD_LIFECYCLE_FAILED, RVD_LIFECYCLE_UNAVAILABLE } rvd_lifecycle_kind;

typedef struct {
    rvd_lifecycle_kind kind;
    char reason[600];
    int code;              /* the provider's exit code for a failure, or -1 */
} rvd_lifecycle_reply;

/* One provider operation at a time per workload, as each Kotlin backend allowed. Returns 0, or -1 when another
 * operation on `instance` is running. */
int rvd_operation_begin(const char *instance);
void rvd_operation_end(const char *instance);

/* `operation` is start, stop, pause or resume. */
void rvd_podman_action(const char *container_id, const char *operation, rvd_lifecycle_reply *reply);

/* `podman container update FIRST [SECOND] -- ID`. Returns 1 only when Podman answered with exactly the container ID. */
int rvd_podman_update(const char *container_id, const char *first, const char *second);

/* `operation` is start, resume, pause, stop or force-stop on the domain `uuid` at `uri`. `expected_domain_id` binds it to
 * one activation (-1 for none). Returns the Kotlin LIFECYCLE script's exit code: 0, 77 to 87, or 1; for 85, libvirt's
 * own message is in `text`. */
int rvd_vm_action(const char *uri, const char *uuid, const char *operation, int require_kernel, int require_files,
                  int expected_domain_id, char *text, size_t text_size);

#endif
