#include "rvd.h"

#include <stdio.h>
#include <string.h>

int main(void)
{
    if (strcmp(rvd_interface_version(), "0") != 0) {
        fprintf(stderr, "unexpected interface version\n");
        return 1;
    }
    return 0;
}
