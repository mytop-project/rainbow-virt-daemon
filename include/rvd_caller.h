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
    int nondumpable;  /* 1 when the process set itself not dumpable (its /proc files belong to root), so another program
                       * of the same user cannot attach to it or read its memory */
} rvd_caller;

/* One entry of the trust list: a program counts as `class` only when its executable is exactly `exe` AND its cgroup path
 * matches the named scope or a descendant at a slash boundary AND it is not dumpable. A trailing slash requires a
 * descendant. %U in the scope stands for the caller's own user ID. `allow_dumpable` exists for tests only; no packaged
 * rule sets it. */
typedef struct {
    const char *exe;
    const char *cgroup_prefix;
    rvd_class klass;
    int allow_dumpable;
} rvd_trust_rule;

/* Storage for a trust list read from a file. */
#define RVD_TRUST_MAX 16
typedef struct {
    char exe[256];
    char cgroup_prefix[256];
} rvd_trust_text;

typedef struct {
    rvd_trust_text text[RVD_TRUST_MAX];
    rvd_trust_rule rules[RVD_TRUST_MAX];
    size_t count;
} rvd_trust_list;

/* Parses trust list text: one rule per line, `shell EXE CGROUP_PREFIX`, both absolute paths without spaces; blank lines
 * and lines starting with # are ignored. Returns the number of rules, or -1 when any line is malformed or there are too
 * many (then `out` holds no rules: a list that does not read cleanly trusts nobody). */
int rvd_trust_parse(const char *text, rvd_trust_list *out);

/* Reads the trust list at `path`. A missing file is an empty list (returns 0). The file must be a regular file owned by
 * root and writable by nobody else; otherwise, or when it does not parse, the list is empty and -1 is returned. */
int rvd_trust_load(const char *path, rvd_trust_list *out);

/* Reads the credentials of the peer of the connected Unix socket `fd`. When the kernel offers a pidfd for the peer it
 * is used to confirm the process is still the one that connected. The program, scope and dumpable state come from the
 * identity helper (J4f) when its socket is there and root made it, otherwise from what this process can read itself.
 * Returns 0, or -1 when the peer cannot be identified. */
int rvd_caller_read(int fd, rvd_caller *out);

/* The same, always reading /proc itself: what the identity helper does for the daemon. */
int rvd_caller_read_direct(int fd, rvd_caller *out);

/* The identity helper's socket (a system socket unit creates it). rvd_caller_set_helper replaces it, for tests; NULL
 * or "" turns the helper off. */
#define RVD_IDENTITY_SOCKET "/run/rainbow-virtd-identity.sock"
void rvd_caller_set_helper(const char *path);

/* The helper's answer: "ok D\nEXE\nCGROUP\n" (D is 1 when the peer is not dumpable) or "no REASON\n". */
#define RVD_IDENTITY_REPLY_MAX 600
int rvd_identity_parse(const char *reply, rvd_caller *out);

/* Pure function: the class of `caller` under `rules`. No rule matching means RVD_CLASS_UNKNOWN. */
rvd_class rvd_classify(const rvd_caller *caller, const rvd_trust_rule *rules, size_t count);

/* Parses the identity files into `out->exe` and `out->cgroup` (kept separate so tests can feed them text). `cgroup_file`
 * is the text of /proc/PID/cgroup. */
void rvd_caller_set_cgroup_from_text(rvd_caller *out, const char *cgroup_file);

#endif
