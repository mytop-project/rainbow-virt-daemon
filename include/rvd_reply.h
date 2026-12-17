#ifndef RVD_REPLY_H
#define RVD_REPLY_H

#include <stddef.h>

#include "rvd_request.h"

/* Writes the one-line JSON reply for `request` into `buf` (NUL terminated, no newline). Returns its length, or -1 when it
 * does not fit. An operation this runtime does not implement yet gets the protocol's error object. */
int rvd_reply(const rvd_request *request, char *buf, size_t capacity);

#endif
