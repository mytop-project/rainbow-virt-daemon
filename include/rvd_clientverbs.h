#ifndef RVD_CLIENTVERBS_H
#define RVD_CLIENTVERBS_H

#include <stddef.h>

/* The verbs the Kotlin command-line client ran in its own process (enroll, discover, container-delete and so on), as
 * daemon operations (tracker #1037, J4c step 4). A request is the verb, then a space and the command-line arguments after
 * it as a JSON array of strings: `enroll ["box","My box","ROOTLESS_PODMAN","<id>"]`. A verb with no arguments may be
 * sent alone. The reply is the JSON the Kotlin client printed, or {"type":"failed","reason":...} with its message. */

/* 1 when `command` names one of these verbs. */
int rvd_client_verb(const char *command);

/* Answers the verb into buf. Returns the reply length, or -1 when it does not fit. */
int rvd_client_verb_reply(const char *command, char *buf, size_t capacity);

#endif
