#ifndef RVD_REQUEST_H
#define RVD_REQUEST_H

/* The newest wire protocol this runtime speaks, and the longest request line the socket accepts (api/protocol.md). */
#define RVD_MAX_PROTOCOL 2
#define RVD_MAX_REQUEST 224

/* Protocol 3 is the framed mode on the same socket (api/protocol.md, "Framed mode"): a connection that starts with the
 * four bytes RVD_FRAMED_PREAMBLE sends length-prefixed requests and gets length-prefixed replies, many per connection. */
#define RVD_FRAMED_PROTOCOL 3
#define RVD_FRAMED_PREAMBLE "\0RV3"
#define RVD_FRAMED_PREAMBLE_SIZE 4
#define RVD_FRAME_MAX_REQUEST (256 * 1024)
#define RVD_FRAME_MAX_REPLY (4 * 1024 * 1024)

typedef struct {
    int protocol;         /* 1 when the client declared nothing, otherwise the declared number */
    const char *command;  /* points into the line that was parsed */
} rvd_request;

/* Parses one request line (no trailing newline). Returns 0 and fills `out`, or -1 for a malformed declaration: an
 * unsupported protocol number, or a declaration with no command after it. A line without a declaration is protocol 1,
 * whatever it holds. */
int rvd_parse_request(const char *line, rvd_request *out);

/* Checks the body of one framed request: not empty, no NUL byte, valid UTF-8, not only white space, and at most
 * RVD_FRAME_MAX_REQUEST bytes. Returns 0 and fills `out` (protocol 3, command = body), or -1. `body` must be NUL
 * terminated at `length`. */
int rvd_parse_framed(const char *body, unsigned long length, rvd_request *out);

#endif
