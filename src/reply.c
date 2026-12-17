#include "rvd_reply.h"

#include <stdio.h>
#include <string.h>

int rvd_reply(const rvd_request *request, char *buf, size_t capacity)
{
    int written;
    if (strcmp(request->command, "daemon-capabilities") == 0) {
        written = snprintf(buf, capacity,
                           "{\"protocol\":%d,\"compartmentKinds\":[\"ROOTLESS_PODMAN\",\"LIBVIRT_QEMU_SESSION\",\"INTEGRATED_CONTAINER\"]}",
                           RVD_MAX_PROTOCOL);
    } else {
        written = snprintf(buf, capacity, "{\"error\":\"This command is not available in the native runtime yet.\"}");
    }
    if (written < 0 || (size_t)written >= capacity) {
        return -1;
    }
    return written;
}
