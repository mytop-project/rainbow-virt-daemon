#include "rvd_server.h"

#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc != 3 || strcmp(argv[1], "--listen") != 0) {
        fprintf(stderr, "Usage: rainbow-virt-daemon --listen SOCKET_PATH\n");
        return 2;
    }
    if (rvd_serve(argv[2], 0) != 0) {
        fprintf(stderr, "rainbow-virt-daemon: cannot listen on %s\n", argv[2]);
        return 1;
    }
    return 0;
}
