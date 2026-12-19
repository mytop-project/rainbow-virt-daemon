#ifndef RVD_POLICY_H
#define RVD_POLICY_H

#include "rvd_caller.h"

typedef enum { RVD_DENY = 0, RVD_ALLOW = 1 } rvd_decision;

/* Decides whether a caller of `klass` may run `command` (the first word of the request line). Default deny, first match
 * wins. Unknown programs get read-only commands; shell programs get everything. A System Plugin class is added when the
 * broker exists. */
rvd_decision rvd_decide(rvd_class klass, const char *command);

/* Writes one audit line for a decision into `buf` (no newline): decision, uid, pid, class, command. Returns its length or -1. */
int rvd_audit_line(rvd_decision decision, const rvd_caller *caller, rvd_class klass, const char *command, char *buf,
                   size_t capacity);

#endif
