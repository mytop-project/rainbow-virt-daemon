#include "rvd_request.h"

#include <stdio.h>
#include <string.h>

static int failures;

static void expect_ok(const char *line, int protocol, const char *command)
{
    rvd_request request;
    if (rvd_parse_request(line, &request) != 0 || request.protocol != protocol || strcmp(request.command, command) != 0) {
        fprintf(stderr, "wrong parse of \"%s\"\n", line);
        failures++;
    }
}

static void expect_refused(const char *line)
{
    rvd_request request;
    if (rvd_parse_request(line, &request) == 0) {
        fprintf(stderr, "accepted \"%s\"\n", line);
        failures++;
    }
}

int main(void)
{
    expect_ok("daemon-capabilities", 1, "daemon-capabilities");
    expect_ok("@proto=1 compartments", 1, "compartments");
    expect_ok("@proto=2 compartments", 2, "compartments");
    expect_ok("@proto=2 compartment-start web", 2, "compartment-start web");
    /* An undeclared line is always protocol 1; policy and the reply deal with an empty command. */
    expect_ok("", 1, "");
    expect_ok("   ", 1, "   ");
    expect_refused("@proto=");
    expect_refused("@proto=2");
    expect_refused("@proto=2 ");
    expect_refused("@proto=2    ");
    expect_refused("@proto=0 compartments");
    expect_refused("@proto=3 compartments");
    expect_refused("@proto=x compartments");
    expect_refused("@proto= compartments");
    expect_refused("@proto=99999999999999999999 compartments");
    return failures == 0 ? 0 : 1;
}
