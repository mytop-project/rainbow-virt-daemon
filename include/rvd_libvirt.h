#ifndef RVD_LIBVIRT_H
#define RVD_LIBVIRT_H

#include <libvirt/libvirt.h>
#include <stddef.h>

/* libvirt connections (tracker #1037, job J2). One connection per URI, held open through libvirt's C API, with
 * keep-alive, reconnect with back-off, and domain events published to the event journal (rvd_events.h). libvirt's event
 * loop runs on one thread of its own; everything else reads the connection table under a lock. */

#define RVD_LIBVIRT_MAX 4

/* 1 when the daemon may open `uri`: the user session, the system connection, or libvirt's in-process test driver. Remote
 * URIs come with job J14. */
int rvd_libvirt_uri_allowed(const char *uri);

/* Starts the event loop thread and begins opening `uris` (each must be allowed). Connections that fail are retried in
 * the background. Returns 0, or -1 when a URI is not allowed or the thread cannot start. Call once. */
int rvd_libvirt_start(const char *const *uris, size_t count);

/* Stops the thread and closes every connection. */
void rvd_libvirt_stop(void);

/* Renders {"connections":[...]} with each URI's state, libvirt and hypervisor versions and, when it is not connected,
 * the reason in plain words. Returns the length or -1 when it does not fit. Before start: {"connections":[]}. */
int rvd_libvirt_describe(char *buf, size_t capacity);

/* A new reference to the open connection for `uri`, or NULL when it is not connected. Release it with virConnectClose. */
virConnectPtr rvd_libvirt_connection(const char *uri);

#endif
