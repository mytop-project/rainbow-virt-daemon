#include "rvd_policy.h"
#include "rvd_reply.h"
#include <stdio.h>

/* Exercise a trusted identity without installing any trust rule in the daemon. */
int main(void)
{
    const rvd_caller caller = {.exe = "/fixture", .cgroup = "/test/shell", .nondumpable = 1};
    const rvd_trust_rule rule = {"/fixture", "/test/", RVD_CLASS_SHELL, 0};
    rvd_class klass = rvd_classify(&caller, &rule, 1);
    const char *commands[] = {"hello", "provider-capabilities", "compartment-start abc"};
    char buf[16384];
    for (size_t i = 0; i < sizeof commands / sizeof commands[0]; ++i) {
        rvd_request request = {2, commands[i]};
        if (klass != RVD_CLASS_SHELL || rvd_decide(klass, commands[i]) != RVD_ALLOW ||
            rvd_reply(&request, klass, buf, 8) != -1 || rvd_reply(&request, klass, buf, sizeof buf) < 0) {
            return 1;
        }
        puts(buf);
    }
    return 0;
}
