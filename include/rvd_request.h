#ifndef RVD_REQUEST_H
#define RVD_REQUEST_H

/* The newest wire protocol this runtime speaks, and the longest request line the socket accepts (api/protocol.md). */
#define RVD_MAX_PROTOCOL 2
#define RVD_MAX_REQUEST 224

typedef struct {
    int protocol;         /* 1 when the client declared nothing, otherwise the declared number */
    const char *command;  /* points into the line that was parsed */
} rvd_request;

/* Parses one request line (no trailing newline). Returns 0 and fills `out`, or -1 for a malformed declaration, an
 * unsupported protocol number or an empty command. */
int rvd_parse_request(const char *line, rvd_request *out);

#endif
