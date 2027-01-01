#ifndef RVD_ENVIRONMENTS_H
#define RVD_ENVIRONMENTS_H

#include <stddef.h>

/* The provider-neutral environment object (tracker #1037, J5). Replies are JSON; failures are {"type":"failed",...}. */

/* `environments`: every enrolled environment. */
int rvd_environments_reply(char *buf, size_t capacity);

/* `environment ID`: one. */
int rvd_environment_reply(const char *id, char *buf, size_t capacity);

/* `environment-set ID FIELD VALUE`: one person-set field (label, kind, tags, notes, description, autostart, backup). */
int rvd_environment_set_reply(const char *id, const char *field, const char *value, char *buf, size_t capacity);

/* `capabilities ID`: every action and setting for the calling program, available, unavailable with a reason, or not
 * applicable. A caller the trust rule does not list gets every change as unavailable. */
int rvd_environment_capabilities_reply(const char *id, char *buf, size_t capacity);

/* #1008 5.1 state from the provider's state word ("unknown" for anything else). */
const char *rvd_environment_state(const char *provider_state);

/* The isolation class from evidence. */
const char *rvd_environment_isolation(int observed, int separate_kernel, int integrated, int privileged);

#endif
