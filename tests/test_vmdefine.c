/* The domain XML of vm-define, checked the way the Kotlin LibvirtDomainXmlTest and MultiArchDomainXmlTest checked it. */

#include "rvd_vmdefine.h"

#include <libxml/parser.h>
#include <libxml/xpath.h>
#include <libxml/xpathInternals.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(condition, ...)                                                                                          \
    do {                                                                                                               \
        if (!(condition)) {                                                                                            \
            failures++;                                                                                                \
            fprintf(stderr, "%s:%d: ", __FILE__, __LINE__);                                                            \
            fprintf(stderr, __VA_ARGS__);                                                                              \
            fprintf(stderr, "\n");                                                                                     \
        }                                                                                                              \
    } while (0)

typedef struct {
    char *xml;
    xmlDocPtr doc;
    xmlXPathContextPtr xpath;
} rendered;

static rendered render_full(const char *spec, const char *home, const char *virtiofsd, int read_only_allowed)
{
    rendered r = {NULL, NULL, NULL};
    char reason[2000];
    r.xml = rvd_vm_render_spec(spec, home, virtiofsd, 1000, 1001, read_only_allowed, reason, sizeof reason);
    if (r.xml == NULL) {
        fprintf(stderr, "refused: %s\n  spec: %s\n", reason, spec);
        failures++;
        return r;
    }
    r.doc = xmlReadMemory(r.xml, (int)strlen(r.xml), "domain.xml", NULL, XML_PARSE_NONET | XML_PARSE_NOERROR);
    CHECK(r.doc != NULL, "the XML is not well formed:\n%s", r.xml);
    if (r.doc != NULL) {
        r.xpath = xmlXPathNewContext(r.doc);
        xmlXPathRegisterNs(r.xpath, BAD_CAST "qemu", BAD_CAST "http://libvirt.org/schemas/domain/qemu/1.0");
    }
    return r;
}

static rendered render(const char *spec)
{
    return render_full(spec, "/home/u", NULL, 0);
}

static void done(rendered *r)
{
    xmlXPathFreeContext(r->xpath);
    xmlFreeDoc(r->doc);
    free(r->xml);
}

static int count(const rendered *r, const char *path)
{
    if (r->xpath == NULL) {
        return -1;
    }
    char expression[600];
    snprintf(expression, sizeof expression, "count(%s)", path);
    xmlXPathObjectPtr o = xmlXPathEvalExpression(BAD_CAST expression, r->xpath);
    int n = o != NULL && o->type == XPATH_NUMBER ? (int)o->floatval : -1;
    xmlXPathFreeObject(o);
    return n;
}

static char *value(const rendered *r, const char *path)
{
    static char out[4200];
    out[0] = '\0';
    if (r->xpath == NULL) {
        return out;
    }
    char expression[600];
    snprintf(expression, sizeof expression, "string(%s)", path);
    xmlXPathObjectPtr o = xmlXPathEvalExpression(BAD_CAST expression, r->xpath);
    if (o != NULL && o->type == XPATH_STRING && o->stringval != NULL) {
        snprintf(out, sizeof out, "%s", (const char *)o->stringval);
    }
    xmlXPathFreeObject(o);
    return out;
}

#define EQ(r, path, expected) CHECK(strcmp(value(r, path), expected) == 0, "%s: '%s', not '%s'", path, value(r, path), expected)
#define COUNT(r, path, expected) CHECK(count(r, path) == (expected), "%s: %d, not %d", path, count(r, path), expected)

static int refused(const char *spec, const char *expected)
{
    char reason[2000] = "";
    char *xml = rvd_vm_render_spec(spec, "/home/u", NULL, 1000, 1000, 0, reason, sizeof reason);
    free(xml);
    CHECK(xml == NULL, "accepted: %s", spec);
    CHECK(expected == NULL || strcmp(reason, expected) == 0, "refused with '%s', not '%s'", reason, expected);
    return xml == NULL;
}

/* The Kotlin test's linux() spec with extra fields. */
static char *linux_spec(const char *extra)
{
    static char spec[4000];
    snprintf(spec, sizeof spec,
             "{\"name\":\"dev-box\",\"cpus\":4,\"memoryMiB\":4096,"
             "\"disks\":[{\"path\":\"/home/u/vms/a.qcow2\",\"createSizeGiB\":40}]%s%s}",
             extra[0] ? "," : "", extra);
    return spec;
}

static const char *WINDOWS =
    "{\"name\":\"win11\",\"guest\":\"WINDOWS_11\",\"cpus\":8,\"memoryMiB\":16384,\"firmware\":\"UEFI_SECURE_BOOT\","
    "\"tpm\":true,\"disks\":[{\"path\":\"/v/win.qcow2\",\"createSizeGiB\":128},"
    "{\"path\":\"/v/win11.iso\",\"bus\":\"SATA\",\"cdrom\":true,\"bootOrder\":1}],\"video\":\"QXL\"}";

int main(void)
{
    rendered r = render(linux_spec(""));
    EQ(&r, "/domain/@type", "kvm");
    EQ(&r, "/domain/name", "dev-box");
    EQ(&r, "/domain/vcpu", "4");
    EQ(&r, "/domain/memory", "4096");
    EQ(&r, "/domain/os/type/@machine", "q35");
    EQ(&r, "/domain/os/@firmware", "efi");
    EQ(&r, "/domain/devices/disk/target/@dev", "vda");
    EQ(&r, "/domain/devices/disk/target/@bus", "virtio");
    EQ(&r, "/domain/devices/interface/model/@type", "virtio");
    EQ(&r, "/domain/cpu/@mode", "host-passthrough");
    COUNT(&r, "/domain/devices/memballoon[@model='virtio']", 1);
    COUNT(&r, "/domain/devices/rng[@model='virtio']", 1);
    COUNT(&r, "/domain/os/firmware/feature[@name='secure-boot' and @enabled='no']", 1);
    COUNT(&r, "/domain/memoryBacking", 0);
    COUNT(&r, "/domain/devices/audio", 0);
    COUNT(&r, "/domain/devices/sound", 0);
    COUNT(&r, "/domain/devices/graphics[@type='spice']", 1);
    COUNT(&r, "/domain/devices/channel[@type='spicevmc']", 1);
    CHECK(strstr(r.xml ? r.xml : "", "xmlns:qemu") == NULL, "a plain domain names the qemu namespace");
    /* the exact layout of the Kotlin renderer */
    static const char *head = "<domain type=\"kvm\">\n  <name>dev-box</name>\n  <memory unit=\"MiB\">4096</memory>\n";
    CHECK(r.xml && strncmp(r.xml, head, strlen(head)) == 0, "layout differs:\n%s", r.xml);
    done(&r);

    r = render("{\"name\":\"dev-box\",\"cpus\":4,\"memoryMiB\":4096,\"discardDiskChanges\":true,"
               "\"disks\":[{\"path\":\"/v/guest.qcow2\"},{\"path\":\"/v/live.iso\",\"bus\":\"SATA\",\"cdrom\":true,\"readOnly\":true}]}");
    COUNT(&r, "/domain/devices/disk/transient", 1);
    COUNT(&r, "/domain/devices/disk[@device='cdrom']/transient", 0);
    done(&r);

    r = render(linux_spec("\"display\":\"NONE\""));
    COUNT(&r, "/domain/devices/serial[@type='pty']", 1);
    COUNT(&r, "/domain/devices/console[@type='pty']/target[@type='serial']", 1);
    COUNT(&r, "/domain/devices/graphics", 0);
    done(&r);

    r = render(linux_spec("\"firmware\":\"BIOS\""));
    COUNT(&r, "/domain/os[@firmware]", 0);
    COUNT(&r, "/domain/os/firmware", 0);
    COUNT(&r, "/domain/features/smm", 0);
    done(&r);

    r = render(linux_spec("\"firmware\":\"UEFI_SECURE_BOOT\""));
    COUNT(&r, "/domain/os/firmware/feature[@name='secure-boot' and @enabled='yes']", 1);
    COUNT(&r, "/domain/os/firmware/feature[@name='enrolled-keys' and @enabled='yes']", 1);
    EQ(&r, "/domain/os/loader/@secure", "yes");
    EQ(&r, "/domain/features/smm/@state", "on");
    done(&r);

    r = render(WINDOWS);
    EQ(&r, "/domain/devices/tpm/backend/@version", "2.0");
    EQ(&r, "/domain/devices/tpm/backend/@type", "emulator");
    EQ(&r, "/domain/devices/tpm/@model", "tpm-crb");
    EQ(&r, "/domain/clock/@offset", "localtime");
    COUNT(&r, "/domain/features/hyperv", 1);
    EQ(&r, "/domain/devices/video/model/@type", "qxl");
    COUNT(&r, "/domain/devices/disk[@device='cdrom']/readonly", 1);
    EQ(&r, "/domain/devices/disk[@device='cdrom']/boot/@order", "1");
    EQ(&r, "/domain/devices/disk[@device='cdrom']/target/@dev", "sda");
    EQ(&r, "/domain/devices/disk[@device='cdrom']/driver/@type", "raw");
    done(&r);
    refused("{\"name\":\"win11\",\"guest\":\"WINDOWS_11\",\"cpus\":8,\"memoryMiB\":16384,\"firmware\":\"UEFI_SECURE_BOOT\","
            "\"disks\":[{\"path\":\"/v/win.qcow2\"}],\"video\":\"QXL\"}",
            "Windows 11 needs a TPM 2.0");
    refused("{\"name\":\"win11\",\"guest\":\"WINDOWS_11\",\"cpus\":8,\"memoryMiB\":16384,\"firmware\":\"BIOS\",\"tpm\":true,"
            "\"disks\":[{\"path\":\"/v/win.qcow2\"}],\"video\":\"QXL\"}",
            "Windows 11 needs UEFI firmware");
    refused("{\"name\":\"win11\",\"guest\":\"WINDOWS_11\",\"cpus\":8,\"memoryMiB\":16384,\"tpm\":true,\"acceleration\":\"TCG\","
            "\"disks\":[{\"path\":\"/v/win.qcow2\"}],\"video\":\"QXL\"}",
            "Windows 11 needs KVM acceleration");
    refused("{\"name\":\"win11\",\"guest\":\"WINDOWS_11\",\"cpus\":8,\"memoryMiB\":16384,\"tpm\":true,"
            "\"disks\":[{\"path\":\"/v/win.qcow2\"}]}",
            "Windows has no in-box virtio GPU driver; choose QXL or VGA until the driver ISO is attached");

    r = render(linux_spec("\"connection\":\"SYSTEM\",\"spiceAudio\":true"));
    COUNT(&r, "/domain/devices/audio[@type='spice']", 1);
    COUNT(&r, "/domain/devices/sound/audio[@id='1']", 1);
    COUNT(&r, "/domain/devices/audio[@type='pipewire']", 0);
    done(&r);
    refused(linux_spec("\"connection\":\"SYSTEM\",\"spiceAudio\":true,\"display\":\"NONE\""),
            "SPICE sound needs a SPICE display and cannot be combined with a PipeWire runtime directory");
    refused(linux_spec("\"connection\":\"SYSTEM\",\"spiceAudio\":true,\"pipewireRuntimeDir\":\"/run/user/1000\""),
            "A system VM runs as libvirt's QEMU user and cannot use your PipeWire sound; choose a session VM for sound");

    r = render(linux_spec("\"shares\":[{\"hostDir\":\"/home/u/src\",\"tag\":\"src\"},"
                          "{\"hostDir\":\"/home/u/ro\",\"tag\":\"ro\",\"readOnly\":true}]"));
    EQ(&r, "/domain/memoryBacking/source/@type", "memfd");
    EQ(&r, "/domain/memoryBacking/access/@mode", "shared");
    COUNT(&r, "/domain/devices/filesystem[@type='mount']/driver[@type='virtiofs']", 2);
    EQ(&r, "/domain/devices/filesystem[1]/source/@dir", "/home/u/src");
    COUNT(&r, "/domain/devices/filesystem[target/@dir='ro']/readonly", 1);
    done(&r);

    r = render(linux_spec("\"provisioning\":{\"type\":\"dev.droidtop.shared.containers.engine.VmProvisioning.CloudInit\","
                          "\"seedIsoPath\":\"/v/seed.iso\"}"));
    COUNT(&r, "/domain/devices/disk", 2);
    EQ(&r, "/domain/devices/disk[@device='cdrom']/source/@file", "/v/seed.iso");
    COUNT(&r, "/domain/devices/disk[@device='cdrom']/readonly", 1);
    done(&r);

    r = render(linux_spec("\"provisioning\":{\"type\":\"dev.droidtop.shared.containers.engine.VmProvisioning.Ignition\","
                          "\"configPath\":\"/v/config.ign\"}"));
    CHECK(r.xml && strstr(r.xml, "xmlns:qemu=\"http://libvirt.org/schemas/domain/qemu/1.0\"") != NULL, "no qemu namespace");
    EQ(&r, "/domain/qemu:commandline/qemu:arg[1]/@value", "-fw_cfg");
    EQ(&r, "/domain/qemu:commandline/qemu:arg[2]/@value", "name=opt/com.coreos/config,file=/v/config.ign");
    done(&r);
    refused(linux_spec("\"provisioning\":{\"type\":\"dev.droidtop.shared.containers.engine.VmProvisioning.Ignition\","
                       "\"configPath\":\"/v/a,file=/etc/shadow\"}"),
            "The Ignition config path cannot contain a comma");

    r = render(linux_spec("\"pipewireRuntimeDir\":\"/run/user/1000\""));
    EQ(&r, "/domain/devices/audio/@type", "pipewire");
    EQ(&r, "/domain/devices/audio/@runtimeDir", "/run/user/1000");
    EQ(&r, "/domain/devices/sound/audio/@id", "1");
    EQ(&r, "/domain/devices/sound/codec/@type", "output");
    done(&r);

    r = render(linux_spec("\"display\":\"VNC\""));
    COUNT(&r, "/domain/devices/graphics[@type='vnc']", 1);
    COUNT(&r, "/domain/devices/channel[@type='spicevmc']", 0);
    done(&r);

    r = render(linux_spec("\"video\":\"VIRTIO_3D\""));
    EQ(&r, "/domain/devices/graphics/gl/@enable", "yes");
    EQ(&r, "/domain/devices/video/model/acceleration/@accel3d", "yes");
    done(&r);
    refused(linux_spec("\"video\":\"VIRTIO_3D\",\"display\":\"VNC\""), "3D acceleration needs the SPICE display");

    r = render(linux_spec("\"acceleration\":\"TCG\""));
    EQ(&r, "/domain/@type", "qemu");
    EQ(&r, "/domain/cpu/model", "qemu64");
    done(&r);

    r = render("{\"name\":\"dev-box\",\"cpus\":4,\"memoryMiB\":4096,\"disks\":[{\"path\":\"/v/a\\\"><evil/>&b.qcow2\"}]}");
    COUNT(&r, "//evil", 0);
    EQ(&r, "/domain/devices/disk/source/@file", "/v/a\"><evil/>&b.qcow2");
    done(&r);

    refused("{\"name\":\"bad name\",\"cpus\":4,\"memoryMiB\":4096,\"disks\":[{\"path\":\"/v/a\"}]}",
            "Use a VM name of 1 to 64 letters, digits, dots, dashes or underscores");
    refused("{\"name\":\"a\",\"cpus\":0,\"memoryMiB\":4096,\"disks\":[{\"path\":\"/v/a\"}]}", "Use 1 to 256 virtual CPUs");
    refused("{\"name\":\"a\",\"cpus\":1,\"memoryMiB\":64,\"disks\":[{\"path\":\"/v/a\"}]}", "Use 256 MiB to 4 TiB of memory");
    refused("{\"name\":\"a\",\"cpus\":1,\"memoryMiB\":512,\"disks\":[]}", "Attach 1 to 16 disks");
    refused("{\"name\":\"a\",\"cpus\":1,\"memoryMiB\":512,\"disks\":[{\"path\":\"relative.qcow2\"}]}",
            "Disk path must be an absolute path without control characters or .. segments");
    refused("{\"name\":\"a\",\"cpus\":1,\"memoryMiB\":512,\"disks\":[{\"path\":\"/v/../etc/x\"}]}",
            "Disk path must be an absolute path without control characters or .. segments");
    refused("{\"name\":\"a\",\"cpus\":1,\"memoryMiB\":512,\"disks\":[{\"path\":\"/v/a.iso\",\"cdrom\":true}]}",
            "A CD-ROM is existing media on the SATA or USB bus");
    refused(linux_spec("\"shares\":[{\"hostDir\":\"/h\",\"tag\":\"bad tag\"}]"),
            "Use a share tag of 1 to 36 letters, digits, dashes or underscores");
    refused("{\"name\":\"a\",\"cpus\":1,\"memoryMiB\":512,\"disks\":[{\"path\":\"/v/a\"},{\"path\":\"/v/a\"}]}",
            "Each disk path must be used once");
    refused("{\"name\":\"a\",\"cpus\":1,\"memoryMiB\":512,\"disks\":[{\"path\":\"/v/a\"}],\"colour\":1}",
            "The spec has an unknown field: colour");

    /* the home folder becomes the reserved share, with no path from the spec */
    r = render(linux_spec("\"home\":\"READ_ONLY\""));
    EQ(&r, "/domain/devices/filesystem[target/@dir='home']/source/@dir", "/home/u");
    COUNT(&r, "/domain/devices/filesystem[target/@dir='home']/readonly", 1);
    done(&r);
    refused(linux_spec("\"home\":\"READ_WRITE\",\"shares\":[{\"hostDir\":\"/h\",\"tag\":\"home\"}]"),
            "The share tag home is reserved for the home folder");

    /* system shares: the exact virtiofsd and the ID squash */
    r = render_full(linux_spec("\"connection\":\"SYSTEM\",\"shares\":[{\"hostDir\":\"/srv/a\",\"tag\":\"a\"}]"), "/home/u",
                    "/usr/libexec/virtiofsd", 0);
    EQ(&r, "/domain/devices/filesystem/binary/@path", "/usr/libexec/virtiofsd");
    EQ(&r, "/domain/devices/filesystem/qemu:commandline/qemu:arg[2]/@value", "squash-guest:0:1000:4294967295");
    EQ(&r, "/domain/devices/filesystem/qemu:commandline/qemu:arg[8]/@value", "host:1001:1001:1");
    done(&r);

    /* other architectures (MultiArchDomainXmlTest) */
    r = render("{\"name\":\"arm\",\"arch\":\"AARCH64\",\"acceleration\":\"TCG\",\"cpus\":2,\"memoryMiB\":2048,"
               "\"disks\":[{\"path\":\"/v/arm.qcow2\"}]}");
    EQ(&r, "/domain/os/type/@arch", "aarch64");
    EQ(&r, "/domain/os/type/@machine", "virt");
    EQ(&r, "/domain/features/gic/@version", "3");
    EQ(&r, "/domain/cpu/model", "max");
    COUNT(&r, "/domain/devices/input[@type='keyboard' and @bus='usb']", 1);
    COUNT(&r, "/domain/os/firmware", 0);
    done(&r);
    r = render("{\"name\":\"z\",\"arch\":\"S390X\",\"acceleration\":\"TCG\",\"firmware\":\"BIOS\",\"display\":\"NONE\","
               "\"cpus\":2,\"memoryMiB\":2048,\"disks\":[{\"path\":\"/v/z.qcow2\"}]}");
    COUNT(&r, "/domain/devices/console/target[@type='sclp']", 1);
    COUNT(&r, "/domain/devices/serial", 0);
    COUNT(&r, "/domain/devices/controller[@type='usb']", 0);
    COUNT(&r, "/domain/cpu", 0);
    COUNT(&r, "/domain/features", 0);
    done(&r);
    refused("{\"name\":\"z\",\"arch\":\"S390X\",\"acceleration\":\"TCG\",\"firmware\":\"BIOS\",\"cpus\":2,\"memoryMiB\":2048,"
            "\"disks\":[{\"path\":\"/v/z.qcow2\"}]}",
            "s390x guests have no graphics; use the serial console");
    refused("{\"name\":\"a\",\"arch\":\"AARCH64\",\"firmware\":\"BIOS\",\"cpus\":2,\"memoryMiB\":2048,"
            "\"disks\":[{\"path\":\"/v/a.qcow2\"}]}",
            "aarch64 guests boot through UEFI");

    /* USB devices and cameras become host devices by bus and device number */
    r = render(linux_spec("\"usbDevices\":[\"/dev/bus/usb/001/004\"],\"cameras\":[{\"videoNode\":\"/dev/video0\","
                          "\"usbNode\":\"/dev/bus/usb/003/010\"}]"));
    COUNT(&r, "/domain/devices/hostdev[@type='usb']", 2);
    EQ(&r, "/domain/devices/hostdev[1]/source/address/@bus", "1");
    EQ(&r, "/domain/devices/hostdev[1]/source/address/@device", "4");
    EQ(&r, "/domain/devices/hostdev[2]/source/address/@device", "10");
    done(&r);
    refused(linux_spec("\"usbDevices\":[\"/dev/bus/usb/003/010\"],\"cameras\":[{\"videoNode\":\"/dev/video0\","
                       "\"usbNode\":\"/dev/bus/usb/003/010\"}]"),
            "Attach up to 8 different USB devices; a camera is one of them and cannot also be listed as a USB device");

    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    puts("vmdefine: ok");
    return 0;
}
