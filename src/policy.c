#include "rvd_policy.h"
#include "rvd_compat.h"

#include <stdio.h>
#include <string.h>

/* Read-only commands any program of the user may run. */
static const char *const READ_ONLY[] = {"daemon-capabilities", "host-capabilities", "info", "compartments",
                                        "compartment-statuses", "environments", "environment",
                                        "capabilities"};

static int first_word_is(const char *command, const char *word)
{
    size_t length = strlen(word);
    return strncmp(command, word, length) == 0 && (command[length] == '\0' || command[length] == ' ');
}

rvd_decision rvd_decide(rvd_class klass, const char *command)
{
    if (klass == RVD_CLASS_SHELL) {
        return RVD_ALLOW;
    }
    if (klass == RVD_CLASS_UNKNOWN) {
        if (strcmp(command, "hello") == 0 || strcmp(command, "provider-capabilities") == 0 ||
            strcmp(command, "libvirt-connections") == 0 || first_word_is(command, "subscribe")) {
            return RVD_ALLOW;
        }
        for (size_t i = 0; i < sizeof READ_ONLY / sizeof READ_ONLY[0]; i++) {
            if (first_word_is(command, READ_ONLY[i])) {
                return RVD_ALLOW;
            }
        }
        /* The Kotlin daemon's reads stay open to every program of the user, as they were (tracker #1037, J4b). */
        if (rvd_compat_read_only(command)) {
            return RVD_ALLOW;
        }
    }
    return RVD_DENY;
}

int rvd_audit_line(rvd_decision decision, const rvd_caller *caller, rvd_class klass, const char *command, char *buf,
                   size_t capacity)
{
    char word[48];
    size_t n = 0;
    while (command[n] != '\0' && command[n] != ' ' && n + 1 < sizeof word) {
        word[n] = command[n];
        n++;
    }
    word[n] = '\0';
    int written = snprintf(buf, capacity, "%s uid=%u pid=%d class=%s command=%s", decision == RVD_ALLOW ? "allow" : "deny",
                           caller->uid, caller->pid, klass == RVD_CLASS_SHELL ? "shell" : "unknown", word);
    return (written < 0 || (size_t)written >= capacity) ? -1 : written;
}
