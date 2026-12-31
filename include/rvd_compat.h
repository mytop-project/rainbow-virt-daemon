#ifndef RVD_COMPAT_H
#define RVD_COMPAT_H

#include <stddef.h>

/* The requests the Kotlin rainbow-virtd answered, answered the same way (conformance/README.md, tracker #1037 J4b).
 * The native daemon's own operations are looked up first; these apply wherever none matches. */

#define RVD_COMPAT_NOT_KOTLIN (-2) /* no Kotlin operation either: a line client gets the legacy refusal */
#define RVD_COMPAT_NOT_PORTED (-3) /* a Kotlin operation this daemon does not answer yet */

/* Writes the Kotlin reply to `command` (the request without its declaration) for a client of `protocol` (1 or 2;
 * framed clients count as 2). Returns its length, RVD_COMPAT_NOT_KOTLIN, RVD_COMPAT_NOT_PORTED, or -1 when it does not
 * fit in `capacity`. */
int rvd_compat_reply(const char *command, int protocol, char *buf, size_t capacity);

/* 1 when rvd_compat_reply has an answer of its own to `command`: a ported Kotlin request or one of its refusals. It
 * runs nothing. */
int rvd_compat_answers(const char *command);

/* 1 when `command` is a Kotlin request that only reads, which programs that are not on the trust list may send, as they
 * could to the Kotlin daemon. Requests that change a workload, and names Kotlin did not know, return 0. */
int rvd_compat_read_only(const char *command);

/* Adds an OPERATION_FAILED event to the desktop journal, as the Kotlin daemon did when a lifecycle verb failed. */
void rvd_compat_record_failure(const char *id, const char *name, const char *message);

/* The Kotlin replies to a line it could not use: an unknown command, and a malformed `@proto=` declaration. */
#define RVD_COMPAT_LEGACY "{\"type\":\"invalid\",\"reason\":\"Expected start, inspect, or stop\"}"
#define RVD_COMPAT_MALFORMED "{\"type\":\"invalid\",\"reason\":\"Malformed client declaration\"}"

#endif
