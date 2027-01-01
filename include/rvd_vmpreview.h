#ifndef RVD_VMPREVIEW_H
#define RVD_VMPREVIEW_H

#include <stddef.h>

/* Previews of one active VM, bound to its activation (the libvirt domain ID): a screenshot of screen zero and up to
 * three seconds of its serial console, opened in libvirt's safe mode. */

#define RVD_PREVIEW_OK 0
#define RVD_PREVIEW_FAILED (-1)
#define RVD_PREVIEW_EXECUTION_CHANGED (-2)
#define RVD_PREVIEW_TOO_LARGE (-3)

typedef struct {
    char mime[32];          /* image/png or image/x-portable-pixmap */
    unsigned char *data;    /* to free */
    size_t length;
} rvd_vm_image;

/* Each returns RVD_PREVIEW_OK, or a code with the Kotlin reason in `reason` (none for an execution change). */
int rvd_vm_screenshot(const char *uri, const char *uuid, int domain_id, rvd_vm_image *out, char *reason, size_t size);
/* `output` holds at least 1024 bytes. */
int rvd_vm_console(const char *uri, const char *uuid, int domain_id, char *output, size_t *length, char *reason, size_t size);

/* Standard base64 of `data`, to free. */
char *rvd_base64(const unsigned char *data, size_t length);

#endif
