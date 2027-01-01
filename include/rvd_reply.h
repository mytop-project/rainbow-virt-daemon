#ifndef RVD_REPLY_H
#define RVD_REPLY_H

#include <stddef.h>

#include "rvd_request.h"
#include "rvd_caller.h"

#define RVD_INVALID "The request could not be read."
#define RVD_DENIED "This caller is not allowed to do that."
#define RVD_UNSUPPORTED "This command is not available in the native runtime yet."

/* Writes the one-line JSON reply for `request` into `buf` (NUL terminated, no newline). Returns its length, or -1 when it
 * does not fit. An operation this runtime does not implement yet gets the protocol's error object. */
int rvd_reply(const rvd_request *request, rvd_class klass, char *buf, size_t capacity);

/* The class of the caller whose request the current thread is answering (set by rvd_reply). */
rvd_class rvd_reply_caller(void);

/* 1 when `command` is one of this runtime's own operations, answered on the event loop. Anything else is a Kotlin
 * request, answered by a worker thread because it may ask a provider. */
int rvd_reply_native(const char *command);

/* 1 when `command` names an operation this runtime implements. */
int rvd_operation_known(const char *command);

#endif
