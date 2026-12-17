#include "rvd_request.h"

#include <ctype.h>
#include <string.h>

static int blank(const char *text)
{
    for (; *text != '\0'; text++) {
        if (!isspace((unsigned char)*text)) {
            return 0;
        }
    }
    return 1;
}

int rvd_parse_request(const char *line, rvd_request *out)
{
    static const char prefix[] = "@proto=";
    if (line == NULL || out == NULL) {
        return -1;
    }
    if (strncmp(line, prefix, sizeof prefix - 1) != 0) {
        if (blank(line)) {
            return -1;
        }
        out->protocol = 1;
        out->command = line;
        return 0;
    }
    const char *digits = line + sizeof prefix - 1;
    const char *space = strchr(digits, ' ');
    if (space == NULL || space == digits) {
        return -1;
    }
    int number = 0;
    for (const char *p = digits; p < space; p++) {
        if (!isdigit((unsigned char)*p)) {
            return -1;
        }
        number = number * 10 + (*p - '0');
        if (number > RVD_MAX_PROTOCOL) {
            return -1;
        }
    }
    if (number < 1 || blank(space + 1)) {
        return -1;
    }
    out->protocol = number;
    out->command = space + 1;
    return 0;
}
