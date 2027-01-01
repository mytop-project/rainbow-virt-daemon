#include "rvd_audit.h"
#include "rvd_caller.h"
#include "rvd_events.h"
#include "rvd_libvirt.h"
#include "rvd_server.h"
#include "rvd_inventory.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DEFAULT_TRUST "/usr/share/rainbow-virt-daemon/trust.conf"

static int usage(void)
{
    fprintf(stderr, "Usage: rainbow-virt-daemon (--listen SOCKET_PATH | --socket-activated) [--idle-exit SECONDS] "
                    "[--trust FILE] [--identity-socket PATH | --no-identity-helper] [--explain-trust] [--audit FILE] [--libvirt URI]... "
                    "[--no-libvirt]\n");
    return 2;
}

int main(int argc, char **argv)
{
    rvd_serve_options options = {NULL, -1, 0, 0, NULL, 0, -1, 0};
    const char *trust = DEFAULT_TRUST;
    int activated = 0;
    const char *uris[RVD_LIBVIRT_MAX];
    size_t uri_count = 0;
    int no_libvirt = 0;
    const char *audit_path = NULL;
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
        } else if (strcmp(argv[i], "--libvirt") == 0 && i + 1 < argc && uri_count < RVD_LIBVIRT_MAX) {
            uris[uri_count] = argv[++i];
            if (!rvd_libvirt_uri_allowed(uris[uri_count])) {
                fprintf(stderr, "rainbow-virt-daemon: %s is not a libvirt connection this daemon opens\n", uris[uri_count]);
                return 2;
            }
            uri_count++;
        } else if (strcmp(argv[i], "--audit") == 0 && i + 1 < argc) {
            audit_path = argv[++i];
        } else if (strcmp(argv[i], "--identity-socket") == 0 && i + 1 < argc) {
            rvd_caller_set_helper(argv[++i]);
        } else if (strcmp(argv[i], "--no-identity-helper") == 0) {
            rvd_caller_set_helper(NULL);
        } else if (strcmp(argv[i], "--explain-trust") == 0) {
            options.explain_trust = 1;
        } else if (strcmp(argv[i], "--no-libvirt") == 0) {
            no_libvirt = 1;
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
    /* The inventory is read before the socket opens, as the Kotlin daemon did; one that cannot be used stops the start. */
    char reason[4352];
    if (rvd_inventory_load((unsigned)geteuid(), reason, sizeof reason) != 0) {
        fprintf(stderr, "rainbow-virt-daemon: %s\n", reason);
        return 1;
    }
    static rvd_trust_list list;
    if (rvd_trust_load(trust, &list) < 0) {
        /* Fail closed: a trust list that is not root-owned, is writable by others or does not parse trusts nobody. */
        fprintf(stderr, "rainbow-virt-daemon: ignoring the trust list %s (unsafe or malformed); every caller is read only\n",
                trust);
    }
    options.rules = list.rules;
    options.rule_count = list.count;
    if (no_libvirt && uri_count > 0) {
        return usage();
    }
    char default_audit[512];
    if (audit_path == NULL && rvd_audit_default_path(default_audit, sizeof default_audit) == 0) {
        audit_path = default_audit;
    }
    if (audit_path == NULL || rvd_audit_open(audit_path) != 0) {
        fprintf(stderr, "rainbow-virt-daemon: the audit log %s cannot be opened; decisions go to standard error only\n",
                audit_path ? audit_path : "(no state folder)");
    }
    options.event_fd = rvd_events_init();
    if (!no_libvirt) {
        if (uri_count == 0) {
            uris[uri_count++] = "qemu:///session"; /* the person's own VMs; the system connection is opt-in */
        }
        if (rvd_libvirt_start(uris, uri_count) != 0) {
            fprintf(stderr, "rainbow-virt-daemon: cannot start the libvirt event loop\n");
            return 1;
        }
    }
    int served = rvd_serve_with(&options);
    rvd_libvirt_stop();
    rvd_audit_close();
    if (served != 0) {
        fprintf(stderr, "rainbow-virt-daemon: cannot listen%s%s\n", options.path ? " on " : "",
                options.path ? options.path : "");
        return 1;
    }
    return 0;
}
