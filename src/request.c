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
        /* An undeclared line is always a protocol 1 command, even an empty one, which policy and the reply refuse. */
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

/* Strict UTF-8: no overlong forms, no surrogates, nothing above U+10FFFF. */
static int valid_utf8(const unsigned char *text, unsigned long length)
{
    unsigned long i = 0;
    while (i < length) {
        unsigned char c = text[i];
        unsigned long need;
        unsigned long value;
        if (c < 0x80) {
            i++;
            continue;
        } else if (c >= 0xC2 && c <= 0xDF) {
            need = 1;
            value = c & 0x1F;
        } else if (c >= 0xE0 && c <= 0xEF) {
            need = 2;
            value = c & 0x0F;
        } else if (c >= 0xF0 && c <= 0xF4) {
            need = 3;
            value = c & 0x07;
        } else {
            return 0;
        }
        if (length - i <= need) {
            return 0;
        }
        for (unsigned long k = 1; k <= need; k++) {
            unsigned char next = text[i + k];
            if ((next & 0xC0) != 0x80) {
                return 0;
            }
            value = (value << 6) | (next & 0x3F);
        }
        if ((need == 2 && (value < 0x800 || (value >= 0xD800 && value <= 0xDFFF))) ||
            (need == 3 && (value < 0x10000 || value > 0x10FFFF))) {
            return 0;
        }
        i += need + 1;
    }
    return 1;
}

int rvd_parse_framed(const char *body, unsigned long length, rvd_request *out)
{
    if (body == NULL || out == NULL || length == 0 || length > RVD_FRAME_MAX_REQUEST) {
        return -1;
    }
    for (unsigned long i = 0; i < length; i++) {
        if ((unsigned char)body[i] < 0x20 || body[i] == 0x7F) {
            return -1; /* no NUL, newline or other control character: a command is one line of text */
        }
    }
    if (!valid_utf8((const unsigned char *)body, length) || blank(body)) {
        return -1;
    }
    out->protocol = RVD_FRAMED_PROTOCOL;
    out->command = body;
    return 0;
}
