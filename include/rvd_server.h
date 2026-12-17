#ifndef RVD_SERVER_H
#define RVD_SERVER_H

/* Listens on the Unix socket at `path` (mode 0600) and answers one request per connection, only for the same user.
 * Stops after `max_requests` requests when that is positive; with 0 it serves until the process ends. Returns 0 after a
 * clean stop, -1 when the socket cannot be set up. */
int rvd_serve(const char *path, int max_requests);

#endif
