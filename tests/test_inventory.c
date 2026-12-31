#define _GNU_SOURCE

#include "rvd_inventory.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

#define BOX "ac066fac0eebcf1805714bd942aeb522d710e66175644839b4008aa2128d6faa"
#define VM "5a1c0b5e-0000-4000-8000-000000000001"

static void parses(const char *text, size_t count)
{
    static rvd_inventory inventory;
    char reason[256] = "";
    if (rvd_inventory_parse(text, strlen(text), &inventory, reason, sizeof reason) != 0 || inventory.count != count) {
        fprintf(stderr, "did not parse (%s): %s\n", reason, text);
        failures++;
    }
}

static void refused(const char *text, const char *wanted)
{
    static rvd_inventory inventory;
    char reason[256] = "";
    if (rvd_inventory_parse(text, strlen(text), &inventory, reason, sizeof reason) == 0 || strcmp(reason, wanted) != 0) {
        fprintf(stderr, "for %s: got \"%s\", wanted \"%s\"\n", text, reason, wanted);
        failures++;
    }
}

int main(void)
{
    const char *invalid = "The inventory is invalid. Check its entries and try again.";
    parses("[]", 0);
    parses("[{\"id\":\"vm\",\"name\":\"VM\",\"runtime\":{\"backend\":\"LIBVIRT_QEMU_SESSION\",\"instanceId\":\"" VM "\"}},"
           "{\"id\":\"box\",\"name\":\"Box\",\"runtime\":{\"backend\":\"ROOTLESS_PODMAN\",\"instanceId\":\"" BOX "\"},"
           "\"requiredGuarantees\":[\"SEPARATE_KERNEL\",\"SEPARATE_KERNEL\"],\"group\":\"web\"}]\n", 2);
    refused("{}", invalid);
    refused("[] x", invalid);
    refused("[{\"id\":\"vm\",\"name\":\"VM\"}]", invalid);
    refused("[{\"id\":\"vm\",\"name\":\"VM\",\"extra\":1,\"runtime\":{\"backend\":\"ROOTLESS_PODMAN\",\"instanceId\":\"" BOX "\"}}]",
            invalid);
    refused("[{\"id\":\"vm\",\"name\":\"VM\",\"runtime\":{\"backend\":\"XEN\",\"instanceId\":\"" BOX "\"}}]", invalid);
    refused("[{\"id\":\"vm\",\"name\":\"VM\",\"runtime\":{\"backend\":\"ROOTLESS_PODMAN\",\"instanceId\":\"abc\"}}]",
            "Use a full Podman container ID");
    refused("[{\"id\":\"vm\",\"name\":\"VM\",\"runtime\":{\"backend\":\"LIBVIRT_QEMU_SESSION\",\"instanceId\":\"ABC\"}}]",
            "Use a canonical lowercase libvirt domain UUID");
    refused("[{\"id\":\"Vm\",\"name\":\"VM\",\"runtime\":{\"backend\":\"LIBVIRT_QEMU_SESSION\",\"instanceId\":\"" VM "\"}}]",
            "Use a lowercase compartment ID of up to 64 characters");
    refused("[{\"id\":\"vm\",\"name\":\"  \",\"runtime\":{\"backend\":\"LIBVIRT_QEMU_SESSION\",\"instanceId\":\"" VM "\"}}]",
            "Provide a compartment name of up to 128 printable characters");
    refused("[{\"id\":\"vm\",\"name\":\"VM\",\"group\":\"Web\",\"runtime\":{\"backend\":\"LIBVIRT_QEMU_SESSION\",\"instanceId\":\"" VM "\"}}]",
            "Use a lowercase group name of up to 64 characters");
    refused("[{\"id\":\"a\",\"name\":\"A\",\"runtime\":{\"backend\":\"ROOTLESS_PODMAN\",\"instanceId\":\"" BOX "\"}},"
            "{\"id\":\"a\",\"name\":\"B\",\"runtime\":{\"backend\":\"LIBVIRT_QEMU_SESSION\",\"instanceId\":\"" VM "\"}}]",
            "Compartment IDs must be unique");
    refused("[{\"id\":\"a\",\"name\":\"A\",\"runtime\":{\"backend\":\"ROOTLESS_PODMAN\",\"instanceId\":\"" BOX "\"}},"
            "{\"id\":\"b\",\"name\":\"B\",\"runtime\":{\"backend\":\"ROOTLESS_PODMAN\",\"instanceId\":\"" BOX "\"}}]",
            "Each runtime may belong to only one compartment");
    refused("[{\"id\":\"a\",\"name\":\"A\",\"runtime\":{\"backend\":\"ROOTLESS_PODMAN\",\"instanceId\":\"" BOX "\"}},"
            "{\"id\":\"b\",\"name\":\"B\",\"runtime\":{\"backend\":\"INTEGRATED_CONTAINER\",\"instanceId\":\"" BOX "\"}}]",
            "A Podman container can be enrolled as one compartment kind only");

    /* Rendering: protocol 1 sees neither integrated containers nor groups. */
    static rvd_inventory inventory;
    char reason[256];
    const char *two = "[{\"id\":\"box\",\"name\":\"Box\",\"runtime\":{\"backend\":\"ROOTLESS_PODMAN\",\"instanceId\":\"" BOX "\"},"
                      "\"group\":\"web\"},{\"id\":\"vm\",\"name\":\"V\",\"runtime\":{\"backend\":\"LIBVIRT_QEMU_SESSION\","
                      "\"instanceId\":\"" VM "\"}}]";
    char out[2048];
    if (rvd_inventory_parse(two, strlen(two), &inventory, reason, sizeof reason) != 0 ||
        rvd_inventory_render(&inventory, 1, out, sizeof out) < 0 || strstr(out, "group") != NULL ||
        rvd_inventory_render(&inventory, 2, out, sizeof out) < 0 || strstr(out, "\"group\":\"web\"") == NULL) {
        fprintf(stderr, "group shown to the wrong protocol: %s\n", out);
        failures++;
    }

    /* The file: private, in a private directory, read through MYTOP_COMPARTMENTS_FILE. */
    char directory[] = "/tmp/rvd-inventory-XXXXXX";
    if (mkdtemp(directory) == NULL) {
        return 1;
    }
    char file[128];
    snprintf(file, sizeof file, "%s/compartments.json", directory);
    FILE *f = fopen(file, "w");
    fputs(two, f);
    fclose(f);
    chmod(file, 0600);
    setenv("MYTOP_COMPARTMENTS_FILE", file, 1);
    if (rvd_inventory_read((unsigned)geteuid(), 0, &inventory, reason, sizeof reason) != 0 || inventory.count != 2) {
        fprintf(stderr, "private file not read: %s\n", reason);
        failures++;
    }
    chmod(file, 0660);
    if (rvd_inventory_read((unsigned)geteuid(), 0, &inventory, reason, sizeof reason) == 0 ||
        strstr(reason, "must be a regular file owned by the service user") == NULL) {
        fprintf(stderr, "group-writable file accepted: %s\n", reason);
        failures++;
    }
    unlink(file);
    if (rvd_inventory_read((unsigned)geteuid(), 0, &inventory, reason, sizeof reason) == 0 ||
        strstr(reason, "Could not read the compartment inventory") == NULL) {
        fprintf(stderr, "a missing explicit file was accepted: %s\n", reason);
        failures++;
    }
    rmdir(directory);
    return failures == 0 ? 0 : 1;
}
