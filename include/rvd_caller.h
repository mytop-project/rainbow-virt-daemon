#ifndef RVD_CALLER_H
#define RVD_CALLER_H

#include <stddef.h>

/* Who is on the other end of a connection, as the system reports it (docs/design/system-service.md section 3). Nothing
 * the caller writes in its request is ever used to decide this. */
typedef enum {
    RVD_CLASS_UNKNOWN = 0, /* any program that is not on the trust list: read only */
    RVD_CLASS_SHELL = 1    /* the Environment Manager and other trusted shell programs (class T0) */
} rvd_class;

typedef struct {
    unsigned uid;
    unsigned gid;
    int pid;
    char exe[256];    /* target of /proc/PID/exe; empty when it cannot be read or the file was replaced */
    char cgroup[256]; /* the unified cgroup path of the process; empty when it cannot be read */
} rvd_caller;

/* One entry of the trust list: a program counts as `class` only when its executable is exactly `exe` AND its cgroup path
 * matches the named scope or a descendant at a slash boundary. A trailing slash requires a descendant. */
typedef struct {
    const char *exe;
    const char *cgroup_prefix;
    rvd_class klass;
} rvd_trust_rule;

/* Reads the credentials of the peer of the connected Unix socket `fd`. When the kernel offers a pidfd for the peer it
 * is used to confirm the process is still the one that connected. Returns 0, or -1 when the peer cannot be identified. */
int rvd_caller_read(int fd, rvd_caller *out);

/* Pure function: the class of `caller` under `rules`. No rule matching means RVD_CLASS_UNKNOWN. */
rvd_class rvd_classify(const rvd_caller *caller, const rvd_trust_rule *rules, size_t count);

/* Parses the identity files into `out->exe` and `out->cgroup` (kept separate so tests can feed them text). `cgroup_file`
 * is the text of /proc/PID/cgroup. */
void rvd_caller_set_cgroup_from_text(rvd_caller *out, const char *cgroup_file);

#endif
