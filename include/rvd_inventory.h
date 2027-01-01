#ifndef RVD_INVENTORY_H
#define RVD_INVENTORY_H

#include <stddef.h>

/* The compartment inventory: the workloads the user enrolled, read from the same file with the same rules as the Kotlin
 * daemon (CompartmentCatalog.kt): $MYTOP_COMPARTMENTS_FILE, or $XDG_CONFIG_HOME/mytop/compartments.json, or
 * ~/.config/mytop/compartments.json. At most 1 MiB, a regular file owned by the user and writable by nobody else, in
 * directories nobody else can change. An entry may carry an `environment` object with the fields the person sets on the
 * environment (tracker #1037, J5; #1008 section 5.1). */

typedef enum {
    RVD_KIND_ROOTLESS_PODMAN = 0,
    RVD_KIND_LIBVIRT_QEMU_SESSION = 1,
    RVD_KIND_LIBVIRT_QEMU_SYSTEM = 2,
    RVD_KIND_INTEGRATED_CONTAINER = 3
} rvd_kind;

#define RVD_INVENTORY_MAX 128
#define RVD_GUARANTEES 5
#define RVD_ENV_TAGS 16
#define RVD_ENV_NOTES_BYTES 4096
#define RVD_ENV_DESCRIPTION_BYTES 512

/* What the person sets on an environment. `present` is 0 for an entry without an `environment` object: a standalone
 * environment with no label. Labels and kinds are stored as their wire words. */
typedef struct {
    int present;
    char label[8];           /* "" or one of the eight colours of #1008 5.1 */
    char kind[16];           /* "standalone" or "enrolled" until templates, disposables and services exist */
    char tags[RVD_ENV_TAGS][33];
    size_t tag_count;
    char notes[RVD_ENV_NOTES_BYTES + 1];
    char description[RVD_ENV_DESCRIPTION_BYTES + 1];
    int autostart;
    int backup;
} rvd_environment_fields;

typedef struct {
    char id[65];
    char name[512];          /* up to 128 characters of UTF-8 */
    rvd_kind kind;
    char instance[65];       /* a full Podman container ID or a canonical libvirt UUID */
    int guarantees[RVD_GUARANTEES]; /* indexes into the guarantee names, in the order the file listed them */
    size_t guarantee_count;
    char group[65];          /* empty when the compartment has no group */
    rvd_environment_fields environment;
} rvd_compartment;

typedef struct {
    rvd_compartment entries[RVD_INVENTORY_MAX];
    size_t count;
} rvd_inventory;

/* Checks one person-set environment field given as text, as `environment-set` receives it, and stores it in `fields`.
 * Returns 0, or -1 with a reason the person can act on. */
int rvd_environment_set_field(rvd_environment_fields *fields, const char *field, const char *value, char *reason,
                              size_t reason_size);

/* Writes `fields` as a JSON object (always complete, with defaults for an entry that has none). Returns the length, or -1
 * when it does not fit. */
int rvd_environment_fields_json(const rvd_environment_fields *fields, char *buf, size_t capacity);

/* Names as the wire spells them. */
const char *rvd_kind_name(rvd_kind kind);
const char *rvd_guarantee_name(int guarantee);

/* The first protocol whose clients may see a kind: integrated containers arrived with protocol 2. */
int rvd_kind_min_protocol(rvd_kind kind);

/* Parses inventory text. Returns 0, or -1 with the Kotlin daemon's reason in `reason`. */
int rvd_inventory_parse(const char *text, size_t length, rvd_inventory *out, char *reason, size_t reason_size);

/* Reads the inventory file for the user `uid`. `require_file` makes a missing default file an error (a reload after
 * workloads were enrolled). Returns 0, or -1 with the reason in `reason`. */
int rvd_inventory_read(unsigned uid, int require_file, rvd_inventory *out, char *reason, size_t reason_size);

/* The daemon's current inventory, loaded at start and replaced by reload-inventory. */
const rvd_inventory *rvd_inventory_current(void);
int rvd_inventory_load(unsigned uid, char *reason, size_t reason_size);
/* Changes each time the inventory is loaded or reloaded: a plan made before a reload no longer applies. */
unsigned long rvd_inventory_generation(void);

/* The Kotlin client's argument checks: a compartment ID, a backend name with its runtime ID (0 with the kind, or -1 with
 * the reason), and a display name. */
int rvd_inventory_valid_id(const char *text);
int rvd_inventory_runtime(const char *backend, const char *instance, rvd_kind *kind, char *reason, size_t reason_size);
int rvd_inventory_valid_name(const char *text);

/* Reads the inventory file as it is now, a missing file (even a named one) being an empty inventory. */
int rvd_inventory_read_present(unsigned uid, rvd_inventory *out, char *reason, size_t reason_size);

/* Changes the inventory file the way the Kotlin client did: under its lock file, through an owner-only temporary file
 * and an atomic rename, at most 8 KiB, with the same directory rules. `edit` changes the entries read from the file (none
 * when it does not exist) and returns 0, or -1 with the reason. The daemon's own copy changes only on reload-inventory.
 * Returns 0, or -1 with the reason. */
typedef int (*rvd_inventory_editor)(rvd_inventory *inventory, void *context, char *reason, size_t reason_size);
int rvd_inventory_update(unsigned uid, int create_default_directory, rvd_inventory_editor edit, void *context,
                         char *reason, size_t reason_size);

/* Writes the `compartments` reply for a client of `protocol` into `buf`. Returns its length or -1. */
int rvd_inventory_render(const rvd_inventory *inventory, int protocol, char *buf, size_t capacity);

/* Answers `reload-inventory` for a client of `protocol`. Returns the reply length or -1. */
int rvd_inventory_reload(unsigned uid, int protocol, char *buf, size_t capacity);

/* The visible compartment named `id` for a client of `protocol`, or NULL (a hidden one answers as unknown). */
const rvd_compartment *rvd_inventory_find(const char *id, int protocol);

#endif
