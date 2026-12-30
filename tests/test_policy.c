#include "rvd_caller.h"
#include "rvd_policy.h"

#include <stdio.h>
#include <string.h>

static int failures;

static void check(int ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "failed: %s\n", what);
        failures++;
    }
}

static rvd_caller caller(const char *exe, const char *cgroup)
{
    rvd_caller c;
    memset(&c, 0, sizeof c);
    c.uid = 1000;
    c.pid = 4242;
    snprintf(c.exe, sizeof c.exe, "%s", exe);
    snprintf(c.cgroup, sizeof c.cgroup, "%s", cgroup);
    return c;
}

int main(void)
{
    const rvd_trust_rule rules[] = {
        {"/usr/libexec/lavender/environment-manager", "/user.slice/lavender-shell.scope", RVD_CLASS_SHELL},
        {"/usr/libexec/lavender/empty-scope", "", RVD_CLASS_SHELL},
    };
    const size_t count = sizeof rules / sizeof rules[0];

    /* both the packaged executable and the compositor's scope are needed */
    rvd_caller good = caller("/usr/libexec/lavender/environment-manager", "/user.slice/lavender-shell.scope/em");
    check(rvd_classify(&good, rules, count) == RVD_CLASS_SHELL, "packaged program in its scope is trusted");
    rvd_caller exact = caller(good.exe, rules[0].cgroup_prefix);
    check(rvd_classify(&exact, rules, count) == RVD_CLASS_SHELL, "the scope itself is trusted");
    rvd_caller sibling = caller(good.exe, "/user.slice/lavender-shell.scope-other/em");
    check(rvd_classify(&sibling, rules, count) == RVD_CLASS_UNKNOWN, "a sibling sharing the scope name prefix is untrusted");
    const rvd_trust_rule subtree = {good.exe, "/user.slice/lavender-shell.scope/", RVD_CLASS_SHELL};
    check(rvd_classify(&good, &subtree, 1) == RVD_CLASS_SHELL, "a trailing slash matches children");
    check(rvd_classify(&exact, &subtree, 1) == RVD_CLASS_UNKNOWN, "a trailing slash excludes the parent");
    rvd_caller wrong_scope = caller("/usr/libexec/lavender/environment-manager", "/user.slice/app-other.scope");
    check(rvd_classify(&wrong_scope, rules, count) == RVD_CLASS_UNKNOWN, "right program in another scope is not trusted");
    rvd_caller wrong_exe = caller("/home/u/evil", "/user.slice/lavender-shell.scope/em");
    check(rvd_classify(&wrong_exe, rules, count) == RVD_CLASS_UNKNOWN, "another program in the scope is not trusted");
    rvd_caller no_exe = caller("", "/user.slice/lavender-shell.scope/em");
    check(rvd_classify(&no_exe, rules, count) == RVD_CLASS_UNKNOWN, "unreadable executable is not trusted");
    rvd_caller empty_rule = caller("/usr/libexec/lavender/empty-scope", "/anything");
    check(rvd_classify(&empty_rule, rules, count) == RVD_CLASS_UNKNOWN, "a rule without a scope never matches");

    /* cgroup parsing */
    rvd_caller parsed;
    memset(&parsed, 0, sizeof parsed);
    rvd_caller_set_cgroup_from_text(&parsed, "12:cpu:/x\n0::/user.slice/a.scope\n");
    check(strcmp(parsed.cgroup, "/user.slice/a.scope") == 0, "unified cgroup line is read");
    rvd_caller_set_cgroup_from_text(&parsed, "12:cpu:/x\n");
    check(parsed.cgroup[0] == '\0', "no unified line leaves the cgroup empty");

    /* policy: default deny, unknown programs read only, shell everything */
    check(rvd_decide(RVD_CLASS_UNKNOWN, "daemon-capabilities") == RVD_ALLOW, "unknown may read capabilities");
    check(rvd_decide(RVD_CLASS_UNKNOWN, "compartments") == RVD_ALLOW, "unknown may list");
    check(rvd_decide(RVD_CLASS_UNKNOWN, "compartment-start abc") == RVD_DENY, "unknown may not start");
    check(rvd_decide(RVD_CLASS_UNKNOWN, "compartments-evil") == RVD_DENY, "a longer name is not a read command");
    check(rvd_decide(RVD_CLASS_UNKNOWN, "") == RVD_DENY, "empty command is denied");
    check(rvd_decide(RVD_CLASS_SHELL, "compartment-start abc") == RVD_ALLOW, "shell may start");

    char line[128];
    int n = rvd_audit_line(RVD_DENY, &good, RVD_CLASS_UNKNOWN, "compartment-start abc", line, sizeof line);
    check(n > 0 && strcmp(line, "deny uid=1000 pid=4242 class=unknown command=compartment-start") == 0, "audit line");
    return failures == 0 ? 0 : 1;
}
