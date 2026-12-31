#!/bin/sh
# Makes the workloads the recordings talk about, on a disposable CI runner, and writes their identities to VARS.json
# and the inventory to INVENTORY.json. A diskless 64 MiB VM on the user's libvirt session (it sits at the firmware's
# "no bootable device", which is enough for start, pause, resume and force-stop) and two stopped rootless Podman
# containers, one enrolled as a plain container and one as an integrated container, which only protocol 2 may see.
set -eu
vars=$1
inventory=$2
here=$(cd "$(dirname "$0")" && pwd)
image=quay.io/libpod/alpine:latest

virsh -c qemu:///session define "$here/vm.xml" >/dev/null
uuid=$(virsh -c qemu:///session domuuid rvd-conformance-vm | tr -d '[:space:]')

podman pull -q "$image" >/dev/null
box=$(podman create --name rvd-conformance-box --network=none "$image" sleep 3600)
integrated=$(podman create --name rvd-conformance-integrated --network=none "$image" sleep 3600)

cat > "$vars" <<JSON
{"VM_UUID": "$uuid", "BOX_RUNTIME": "$box", "INTEGRATED_RUNTIME": "$integrated"}
JSON
cat > "$inventory" <<JSON
[
 {"id": "conf-vm", "name": "Conformance VM", "runtime": {"backend": "LIBVIRT_QEMU_SESSION", "instanceId": "$uuid"}},
 {"id": "conf-box", "name": "Conformance box", "runtime": {"backend": "ROOTLESS_PODMAN", "instanceId": "$box"}, "group": "conformance"},
 {"id": "conf-integrated", "name": "Conformance integrated", "runtime": {"backend": "INTEGRATED_CONTAINER", "instanceId": "$integrated"}}
]
JSON
chmod 600 "$inventory"
cat "$vars"
