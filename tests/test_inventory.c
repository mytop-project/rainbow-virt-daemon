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

    /* The person's environment fields (J5). */
#define ENV_ENTRY(fields) "[{\"id\":\"vm\",\"name\":\"VM\",\"runtime\":{\"backend\":\"LIBVIRT_QEMU_SESSION\",\"instanceId\":\"" VM "\"},\"environment\":" fields "}]"
    parses(ENV_ENTRY("{}"), 1);
    parses(ENV_ENTRY("{\"label\":\"blue\",\"kind\":\"enrolled\",\"tags\":[\"work\",\"web-2\"],\"notes\":\"Line one\\nline two\","
                     "\"description\":\"Build box\",\"autostart\":true,\"backup\":false}"),
           1);
    refused(ENV_ENTRY("{\"label\":\"pink\"}"), "Use red, orange, yellow, green, grey, blue, purple or black as the label");
    refused(ENV_ENTRY("{\"kind\":\"template\"}"), "Templates, standard, disposable and service environments are not available yet");
    refused(ENV_ENTRY("{\"tags\":[\"Work\"]}"), "Use tags of up to 32 lowercase letters, digits and hyphens");
    refused(ENV_ENTRY("{\"colour\":\"blue\"}"), invalid);
    refused(ENV_ENTRY("{\"autostart\":\"yes\"}"), invalid);
    {
        rvd_environment_fields fields;
        memset(&fields, 0, sizeof fields);
        char reason[256] = "", json[16384];
        if (rvd_environment_fields_json(&fields, json, sizeof json) < 0 ||
            strcmp(json, "{\"label\":null,\"kind\":\"standalone\",\"tags\":[],\"notes\":\"\",\"description\":\"\",\"autostart\":false,\"backup\":false}") != 0) {
            fprintf(stderr, "defaults: %s\n", json);
            failures++;
        }
        if (rvd_environment_set_field(&fields, "label", "green", reason, sizeof reason) != 0 ||
            rvd_environment_set_field(&fields, "tags", "work,home,work", reason, sizeof reason) != 0 ||
            rvd_environment_set_field(&fields, "notes", "Keys are in \"vault\"\n", reason, sizeof reason) != 0 ||
            rvd_environment_set_field(&fields, "autostart", "true", reason, sizeof reason) != 0) {
            fprintf(stderr, "set_field refused: %s\n", reason);
            failures++;
        }
        rvd_environment_fields_json(&fields, json, sizeof json);
        if (strcmp(json, "{\"label\":\"green\",\"kind\":\"standalone\",\"tags\":[\"work\",\"home\"],\"notes\":\"Keys are in \\\"vault\\\"\\n\","
                         "\"description\":\"\",\"autostart\":true,\"backup\":false}") != 0) {
            fprintf(stderr, "after set_field: %s\n", json);
            failures++;
        }
        if (rvd_environment_set_field(&fields, "label", "teal", reason, sizeof reason) == 0 || strcmp(fields.label, "green") != 0 ||
            rvd_environment_set_field(&fields, "owner", "me", reason, sizeof reason) == 0 ||
            rvd_environment_set_field(&fields, "description", "two\nlines", reason, sizeof reason) == 0) {
            fprintf(stderr, "bad fields were accepted\n");
            failures++;
        }
        char big[RVD_ENV_NOTES_BYTES + 2];
        memset(big, 'x', sizeof big - 1);
        big[sizeof big - 1] = '\0';
        if (rvd_environment_set_field(&fields, "notes", big, reason, sizeof reason) == 0 || strcmp(reason, "Keep notes to 4 KiB of text") != 0) {
            fprintf(stderr, "oversized notes: %s\n", reason);
            failures++;
        }
    }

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
