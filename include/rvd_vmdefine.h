#ifndef RVD_VMDEFINE_H
#define RVD_VMDEFINE_H

#include <stddef.h>

/* `vm-define SPEC.json` (the Kotlin VmProvisioner, LibvirtDomainXml.kt, GuestHome.kt and SystemVirtiofs.kt): checks a
 * VmSpec against fresh host and libvirt capability reports, creates its new disk images and its cloud-init seed, and
 * defines a stopped domain on the spec's connection through the libvirt C API. Nothing is started or enrolled.
 *
 * Writes the VmDefineReply JSON ({"type":"defined"|"refused"|"failed",...}) for the spec text into a buffer it allocates
 * (*reply, to free) and returns its length, or -1 when memory ran out. */
int rvd_vm_define(const char *spec_text, char **reply);

/* The domain XML a spec renders to, for tests: returns the XML (to free), or NULL with the reason the spec was refused.
 * `home`, when not NULL, stands for the service user's home folder; `sharing_path` for the verified virtiofsd of a system
 * domain with shares, and `uid`/`gid` for the service identity. */
char *rvd_vm_render_spec(const char *spec_text, const char *home, const char *sharing_path, long uid, long gid,
                         int read_only_allowed, char *reason, size_t size);

#endif
