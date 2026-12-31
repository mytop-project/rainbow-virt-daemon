#define _GNU_SOURCE

#include "rvd_observe.h"

#include <stdio.h>
#include <string.h>

static int failures;

#define VM "5a1c0b5e-0000-4000-8000-000000000001"

static void residuals(const char *json, const char *wanted)
{
    rvd_residuals found = {{0}, 0};
    char got[1024] = "";
    if (rvd_integrated_residuals(json, "/home/mech", "/run/user/1000", &found) != 0) {
        snprintf(got, sizeof got, "(refused)");
    }
    for (int i = 0; i < found.count; i++) {
        strncat(got, i ? "," : "", sizeof got - strlen(got) - 1);
        strncat(got, rvd_residual_name(found.items[i]), sizeof got - strlen(got) - 1);
    }
    if (strcmp(got, wanted) != 0) {
        fprintf(stderr, "residuals for %s\n  got  %s\n  want %s\n", json, got, wanted);
        failures++;
    }
}

static void config(const char *xml, const char *wanted)
{
    char buf[4096];
    int length = rvd_vm_config_from_xml(xml, "conf-vm", VM, buf, sizeof buf);
    if (length < 0 || strcmp(buf, wanted) != 0) {
        fprintf(stderr, "vm-config for %s\n  got  %s\n  want %s\n", xml ? xml : "(null)", length < 0 ? "(error)" : buf,
                wanted);
        failures++;
    }
}

int main(void)
{
    /* Kotlin integratedResidualAuthority: the order things were found in, starting from the shared kernel. */
    residuals("[{}]", "SHARED_HOST_KERNEL");
    residuals("[]", "(refused)");
    residuals("not json", "(refused)");
    residuals("[{\"Mounts\":[{\"Type\":\"bind\",\"Source\":\"/home/mech\"}]}]",
              "SHARED_HOST_KERNEL,SHARED_HOME_DIRECTORY,HOST_FILESYSTEM_PASSTHROUGH");
    residuals("{\"Mounts\":[{\"Type\":\"bind\",\"Source\":\"/run/user/1000/\"},{\"Type\":\"volume\",\"Source\":\"/x\"}]}",
              "SHARED_HOST_KERNEL,SHARED_USER_RUNTIME_DIR,SHARED_DISPLAY_SOCKET,SHARED_AUDIO_SOCKET,CONTAINER_ENGINE_SOCKET");
    residuals("[{\"Mounts\":[{\"Type\":\"bind\",\"Source\":\"/run/user/1000/wayland-0\"},"
              "{\"Type\":\"bind\",\"Source\":\"/run/user/1000/pulse/native\"},"
              "{\"Type\":\"bind\",\"Source\":\"/run/user/1000/podman/podman.sock\"},"
              "{\"Type\":\"bind\",\"Source\":\"/run/user/1000/other\"},"
              "{\"Type\":\"bind\",\"Source\":\"/tmp/.X11-unix\"},"
              "{\"Type\":\"bind\",\"Source\":\"/dev/dri/renderD128\"}]}]",
              "SHARED_HOST_KERNEL,SHARED_DISPLAY_SOCKET,SHARED_AUDIO_SOCKET,CONTAINER_ENGINE_SOCKET,"
              "HOST_FILESYSTEM_PASSTHROUGH,HOST_GPU_DRI,HOST_DEVICE_NODES");
    residuals("[{\"HostConfig\":{\"Devices\":[{\"PathOnHost\":\"/dev/nvidia0\"}],\"Privileged\":true,"
              "\"NetworkMode\":\"host\",\"SecurityOpt\":[\"label=disable\"],\"CapAdd\":[\"CAP_SYS_ADMIN\"]}}]",
              "SHARED_HOST_KERNEL,HOST_GPU_NVIDIA,HOST_DEVICE_NODES,PRIVILEGED_CONTAINER,HOST_NAMESPACES,RELAXED_CONFINEMENT");
    residuals("[{\"Config\":{\"CreateCommand\":[\"podman\",\"create\",\"--device\",\"/dev/fuse:rw\",\"--gpus=all\"]}}]",
              "SHARED_HOST_KERNEL,HOST_DEVICE_NODES,HOST_GPU_NVIDIA");
    residuals("[{\"Mounts\":[{\"Type\":\"bind\",\"Source\":\"/\"}]}]",
              "SHARED_HOST_KERNEL,SHARED_HOME_DIRECTORY,HOST_FILESYSTEM_PASSTHROUGH");

    /* Kotlin parseVmConfiguration */
    config(NULL, "{\"type\":\"unavailable\",\"reason\":\"Libvirt could not read a persistent VM definition.\"}");
    config("<domain><uuid>00000000-0000-4000-8000-000000000000</uuid></domain>",
           "{\"type\":\"unavailable\",\"reason\":\"Libvirt did not confirm the selected VM definition.\"}");
    config("<domain type='kvm'><uuid> " VM " </uuid><vcpu>1</vcpu><memory unit='KiB'>65536</memory>"
           "<currentMemory unit='KiB'>65536</currentMemory><devices/></domain>",
           "{\"type\":\"report\",\"compartmentId\":\"conf-vm\",\"instanceId\":\"" VM "\",\"vcpus\":1,\"maxVcpus\":1,"
           "\"memoryBytes\":67108864,\"maxMemoryBytes\":67108864,\"disks\":[],\"interfaces\":[]}");
    config("<domain><uuid>" VM "</uuid><vcpu current='2'>4</vcpu><memory unit='GiB'>2</memory>"
           "<currentMemory unit='parsecs'>1</currentMemory><devices>"
           "<disk type='file' device='disk'><driver name='qemu' type='qcow2'/><target dev='vda' bus='virtio'/><readonly/></disk>"
           "<disk device='cd rom'><target dev='sda'/><target dev='sdb'/></disk>"
           "<interface type='network'><model type='virtio'/></interface><interface type='user'/></devices></domain>",
           "{\"type\":\"report\",\"compartmentId\":\"conf-vm\",\"instanceId\":\"" VM "\",\"vcpus\":2,\"maxVcpus\":4,"
           "\"memoryBytes\":null,\"maxMemoryBytes\":2147483648,\"disks\":[{\"target\":\"vda\",\"device\":\"disk\","
           "\"bus\":\"virtio\",\"format\":\"qcow2\",\"readOnly\":true},{\"target\":null,\"device\":null,\"bus\":null,"
           "\"format\":null,\"readOnly\":false}],\"interfaces\":[{\"type\":\"network\",\"model\":\"virtio\"},"
           "{\"type\":\"user\",\"model\":null}]}");
    config("<domain><uuid>" VM "</uuid><vcpu current=' 2'>x</vcpu></domain>",
           "{\"type\":\"report\",\"compartmentId\":\"conf-vm\",\"instanceId\":\"" VM "\",\"vcpus\":null,\"maxVcpus\":null,"
           "\"memoryBytes\":null,\"maxMemoryBytes\":null,\"disks\":null,\"interfaces\":null}");

    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    return 0;
}
