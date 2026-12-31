#include "rvd_caller.h"
#include "rvd_server.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DEFAULT_TRUST "/usr/share/rainbow-virt-daemon/trust.conf"

static int usage(void)
{
    fprintf(stderr, "Usage: rainbow-virt-daemon (--listen SOCKET_PATH | --socket-activated) [--idle-exit SECONDS] "
                    "[--trust FILE]\n");
    return 2;
}

int main(int argc, char **argv)
{
    rvd_serve_options options = {NULL, -1, 0, 0, NULL, 0};
    const char *trust = DEFAULT_TRUST;
    int activated = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) {
            options.path = argv[++i];
        } else if (strcmp(argv[i], "--socket-activated") == 0) {
            activated = 1;
        } else if (strcmp(argv[i], "--idle-exit") == 0 && i + 1 < argc) {
            char *end;
            long seconds = strtol(argv[++i], &end, 10);
            if (*end != '\0' || seconds < 1 || seconds > 86400) {
                return usage();
            }
            options.idle_exit_seconds = (int)seconds;
        } else if (strcmp(argv[i], "--trust") == 0 && i + 1 < argc) {
            trust = argv[++i];
        } else {
            return usage();
        }
    }
    if ((options.path != NULL) == activated) {
        return usage();
    }
    if (activated) {
        options.listen_fd = rvd_activation_fd();
        if (options.listen_fd < 0) {
            fprintf(stderr, "rainbow-virt-daemon: no socket was passed by the service manager\n");
            return 1;
        }
    }
    static rvd_trust_list list;
    if (rvd_trust_load(trust, &list) < 0) {
        /* Fail closed: a trust list that is not root-owned, is writable by others or does not parse trusts nobody. */
        fprintf(stderr, "rainbow-virt-daemon: ignoring the trust list %s (unsafe or malformed); every caller is read only\n",
                trust);
    }
    options.rules = list.rules;
    options.rule_count = list.count;
    if (rvd_serve_with(&options) != 0) {
        fprintf(stderr, "rainbow-virt-daemon: cannot listen%s%s\n", options.path ? " on " : "",
                options.path ? options.path : "");
        return 1;
    }
    return 0;
}
