#ifndef RVD_AUDIT_H
#define RVD_AUDIT_H

#include "rvd_caller.h"
#include "rvd_policy.h"

#include <stddef.h>
#include <stdint.h>

/* The audit log (tracker #1037, job J3): one JSON line per policy decision, each carrying the SHA-256 of the line before
 * it, so a removed, reordered or edited record breaks the chain and `audit-verify` says where. The file is owner-only;
 * no environment and no untrusted program can read it through the daemon. When the file passes RVD_AUDIT_ROTATE bytes it
 * becomes FILE.1 (one kept) and the new file's first record continues the chain from the old file's last hash. */

#define RVD_AUDIT_ROTATE (16 * 1024 * 1024)
#define RVD_AUDIT_LINE 4096

/* Opens (creating, mode 0600) the log at `path` and reads its last record so numbering and the chain continue. A file
 * whose last line does not parse is moved aside to PATH.broken and a new chain starts, with a first record saying so.
 * Returns 0, or -1 when the log cannot be opened (the daemon then keeps serving and reports the log as unavailable). */
int rvd_audit_open(const char *path);

/* The default path: $XDG_STATE_HOME/rainbow-virtd/audit.log, else ~/.local/state/rainbow-virtd/audit.log, with the
 * folder created owner-only. Returns 0 and fills `out`, or -1. */
int rvd_audit_default_path(char *out, size_t capacity);

/* Appends one decision. Returns 0, or -1 when the record could not be written. */
int rvd_audit_decision(rvd_decision decision, const rvd_caller *caller, rvd_class klass, const char *command);

/* 1 when the log is open and its last write succeeded. */
int rvd_audit_available(void);

/* Renders {"records":[...],"next":N} with up to `limit` records numbered above `since` (each record as written). Returns
 * the length or -1 when it does not fit or the log is unavailable. */
int rvd_audit_read(uint64_t since, size_t limit, char *buf, size_t capacity);

/* Checks the whole current file. Renders {"ok":true,"records":N} or {"ok":false,"records":N,"brokenAt":SEQ,"reason":"..."}.
 * Returns the length or -1. */
int rvd_audit_verify(char *buf, size_t capacity);

/* Tests only: rotate after `bytes` instead of RVD_AUDIT_ROTATE (0 restores the default). */
void rvd_audit_set_rotate_bytes(long long bytes);

/* Closes the log (tests, shutdown). */
void rvd_audit_close(void);

#endif
