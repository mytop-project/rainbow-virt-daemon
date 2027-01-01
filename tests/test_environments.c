#include "rvd_environments.h"

#include <stdio.h>
#include <string.h>

static int failures;

static void expect(const char *got, const char *wanted, const char *what)
{
    if (strcmp(got, wanted) != 0) {
        fprintf(stderr, "%s: got %s, wanted %s\n", what, got, wanted);
        failures++;
    }
}

int main(void)
{
    expect(rvd_environment_state("running"), "running", "libvirt running");
    expect(rvd_environment_state("shutoff"), "stopped", "libvirt shutoff");
    expect(rvd_environment_state("exited"), "stopped", "podman exited");
    expect(rvd_environment_state("shutting-down"), "stopping", "libvirt shutting down");
    expect(rvd_environment_state("suspended"), "suspended", "pmsuspended");
    expect(rvd_environment_state("crashed"), "crashed", "crashed");
    expect(rvd_environment_state("weird"), "unknown", "unrecognised");
    expect(rvd_environment_state(NULL), "unknown", "none");
    expect(rvd_environment_isolation(0, 1, 0, 0), "Unknown", "not observed");
    expect(rvd_environment_isolation(1, 1, 0, 0), "Separate computer", "VM");
    expect(rvd_environment_isolation(1, 0, 0, 0), "Contained", "container");
    expect(rvd_environment_isolation(1, 0, 1, 0), "Integrated", "integrated");
    expect(rvd_environment_isolation(1, 0, 0, 1), "Administrator-level", "privileged");
    return failures == 0 ? 0 : 1;
}
