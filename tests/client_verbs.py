"""The Kotlin command-line verbs as daemon operations (tracker #1037, J4c step 4), against the conformance workloads.

Runs in the conformance job after the recorded replies are checked, as the same trusted client, on the same daemon and
inventory file. Usage: client_verbs.py SOCKET VARS.json INVENTORY.json
"""
import ctypes
import json
import socket
import subprocess
import sys

SOCK, VARS, INVENTORY = sys.argv[1:4]
V = json.load(open(VARS))
BOX, INTEGRATED, VM = V["BOX_RUNTIME"], V["INTEGRATED_RUNTIME"], V["VM_UUID"]
DELETE = "dev.droidtop.shared.containers.agent.ContainerDeleteReply."
failures = []


def ask(verb, *args):
    line = verb + (" " + json.dumps(list(args), separators=(",", ":")) if args else "")
    with socket.socket(socket.AF_UNIX) as peer:
        peer.settimeout(150)
        peer.connect(SOCK)
        peer.sendall(line.encode() + b"\n")
        with peer.makefile("rb") as stream:
            return json.loads(stream.readline(1 << 22))


def expect(name, ok, got):
    if ok:
        print("ok", name)
    else:
        print("FAIL", name, json.dumps(got))
        failures.append(name)


def entries():
    return {e["id"]: e for e in json.load(open(INVENTORY))}


def failed_with(reply, text):
    return reply.get("type") == "failed" and text in reply.get("reason", "")


if ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0) != 0:  # PR_SET_DUMPABLE, as a trusted client must
    raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE) failed")

# discover
r = ask("discover", "ROOTLESS_PODMAN")
found = {w["instanceId"]: w for w in r.get("workloads", [])}
expect("discover lists the enrolled box", found.get(BOX, {}).get("enrolledCompartmentId") == "conf-box"
       and found[BOX]["name"] == "rvd-conformance-box" and found[BOX]["manager"] is None and r["truncated"] is False, r)
expect("discover matches across the Podman kinds", found.get(INTEGRATED, {}).get("enrolledCompartmentId") == "conf-integrated", r)
r = ask("discover", "LIBVIRT_QEMU_SESSION")
found = {w["instanceId"]: w for w in r.get("workloads", [])}
expect("discover lists the session VM", found.get(VM, {}).get("enrolledCompartmentId") == "conf-vm"
       and found[VM]["name"] == "rvd-conformance-vm", r)
expect("discover refuses an unknown backend",
       failed_with(ask("discover", "XEN"), "Use ROOTLESS_PODMAN, LIBVIRT_QEMU_SESSION or LIBVIRT_QEMU_SYSTEM"), None)
expect("discover checks its arguments", failed_with(ask("discover"), "Usage: rainbow-virtd discover BACKEND"), None)

# check-inventory
r = ask("check-inventory")
expect("check-inventory counts the entries", r == {"type": "valid", "compartments": 3}, r)

# set-requirements
r = ask("set-requirements", "conf-box", "ROOTLESS_PODMAN", BOX, "--add", "MEDIATED_CLIPBOARD")
expect("set-requirements --add replies", r == {"compartmentId": "conf-box", "instanceId": BOX, "restartRequired": True}, r)
expect("set-requirements --add writes the rule",
       entries()["conf-box"].get("requiredGuarantees") == ["MEDIATED_CLIPBOARD"]
       and entries()["conf-box"].get("group") == "conformance", entries())
ask("set-requirements", "conf-box", "ROOTLESS_PODMAN", BOX, "--require", "MEDIATED_FILES", "--require", "MEDIATED_CLIPBOARD")
expect("set-requirements replaces the rules in order",
       entries()["conf-box"].get("requiredGuarantees") == ["MEDIATED_FILES", "MEDIATED_CLIPBOARD"], entries())
ask("set-requirements", "conf-box", "ROOTLESS_PODMAN", BOX)
expect("no rules leaves the key out", "requiredGuarantees" not in entries()["conf-box"], entries())

# environments (J5): one object for every provider
r = ask("environments")
envs = {e["id"]: e for e in r.get("environments", [])}
box, vm = envs.get("conf-box", {}), envs.get("conf-vm", {})
expect("environments lists the box and the VM", r.get("type") == "environments" and box and vm, r)
expect("the box is a rootless Podman environment with no label yet",
       box.get("provider", {}).get("id") == "podman:rootless" and box.get("label") is None and box.get("kind") == "standalone"
       and box.get("state") in ("running", "stopped") and box.get("isolation", {}).get("class") == "Contained", box)
expect("the VM is a session libvirt environment with its resources",
       vm.get("provider", {}).get("id") == "libvirt:qemu:///session" and vm.get("isolation", {}).get("class") == "Separate computer"
       and isinstance(vm.get("resources", {}).get("vcpus"), int) and isinstance(vm.get("resources", {}).get("memoryBytes"), int), vm)
expect("the VM's definition comes from the Rust device tree",
       vm.get("definition", {}).get("os", {}).get("type") == "hvm" and isinstance(vm.get("devices", {}).get("disks"), list)
       and "controllers" in vm.get("devices", {}), vm)
expect("later fields are present and empty", all(k in box and box[k] is None for k in ("template", "network", "provides", "grants"))
       and box.get("notYetProvided", {}).get("grants") == "J5a", box)
r = ask("environment-set", "conf-box", "label", "blue")
expect("environment-set stores the label", r.get("type") == "environmentUpdated" and r.get("environment", {}).get("label") == "blue"
       and entries()["conf-box"].get("environment", {}).get("label") == "blue", r)
ask("environment-set", "conf-box", "tags", "work,web")
r = ask("environment", "conf-box")
expect("environment shows what was set", r.get("type") == "environment" and r.get("label") == "blue" and r.get("tags") == ["work", "web"], r)
expect("environment-set refuses a colour that is not a label",
       failed_with(ask("environment-set", "conf-box", "label", "pink"), "Use red, orange, yellow, green, grey, blue, purple or black"), None)
expect("environment-set refuses a template before templates exist",
       failed_with(ask("environment-set", "conf-box", "kind", "template"), "not available yet"), None)
expect("environment refuses an unknown ID", failed_with(ask("environment", "conf-nothing"), "No enrolled environment with ID conf-nothing"), None)
r = ask("capabilities", "conf-vm")
acts, sets = r.get("actions", {}), r.get("settings", {})
expect("capabilities answers for the trusted window", r.get("type") == "capabilities" and r.get("caller") == "trusted", r)
expect("a stopped VM can start, not stop",
       r.get("state") == "stopped" and acts.get("start", {}).get("status") == "available"
       and acts.get("stop") == {"status": "unavailable", "reason": "It is not running."}
       and acts.get("forceStop", {}).get("status") == "unavailable", r)
expect("later actions and settings say which job brings them",
       "J7" in acts.get("reboot", {}).get("reason", "") and "J6" in sets.get("vcpus", {}).get("reason", "")
       and sets.get("label", {}).get("status") == "available", r)
r = ask("capabilities", "conf-box")
expect("a container has no separate forced power off", r.get("actions", {}).get("forceStop", {}).get("status") == "not-applicable", r)
ask("environment-set", "conf-box", "label", "")
ask("environment-set", "conf-box", "tags", "")
expect("set-requirements refuses another runtime",
       failed_with(ask("set-requirements", "conf-box", "ROOTLESS_PODMAN", INTEGRATED),
                   "bound to a different runtime. Refresh the compartment list before changing its requirements."), None)
expect("set-requirements wants one rule with --add",
       failed_with(ask("set-requirements", "conf-box", "ROOTLESS_PODMAN", BOX, "--add", "A", "B", "C"),
                   "Specify exactly one rule with --add or --remove"), None)
expect("set-requirements names an unknown rule",
       failed_with(ask("set-requirements", "conf-box", "ROOTLESS_PODMAN", BOX, "--require", "FAST"),
                   "Unknown isolation guarantee: FAST"), None)

# enroll
expect("enroll refuses a used ID",
       failed_with(ask("enroll", "conf-box", "Again", "ROOTLESS_PODMAN", BOX), "Compartment ID conf-box is already enrolled"), None)
expect("enroll refuses a used runtime",
       failed_with(ask("enroll", "conf-again", "Again", "ROOTLESS_PODMAN", BOX), "This runtime is already enrolled as conf-box"), None)
expect("enroll refuses the same container as another kind",
       failed_with(ask("enroll", "conf-again", "Again", "INTEGRATED_CONTAINER", BOX),
                   "This container is already enrolled as conf-box with another kind"), None)
expect("enroll checks the workload exists",
       failed_with(ask("enroll", "conf-ghost", "Ghost", "ROOTLESS_PODMAN", "0" * 64), "Could not verify the workload: "), None)
expect("enroll checks the ID", failed_with(ask("enroll", "Bad ID", "x", "ROOTLESS_PODMAN", BOX),
                                           "Use a lowercase compartment ID of up to 64 characters"), None)
expect("enroll checks the runtime ID", failed_with(ask("enroll", "conf-x", "x", "ROOTLESS_PODMAN", "abc"),
                                                   "Use a full Podman container ID"), None)
expect("enroll checks its arguments", failed_with(ask("enroll", "conf-x", "x", "ROOTLESS_PODMAN"),
                                                  "Usage: rainbow-virtd enroll ID NAME BACKEND INSTANCE"), None)
expect("arguments must be a JSON array of strings",
       ask("enroll {}") == {"type": "failed", "reason": "Send the command-line arguments as a JSON array of strings"}, None)

extra = subprocess.run(["podman", "create", "--name", "rvd-verbs-extra", "--network=none", "quay.io/libpod/alpine:latest",
                        "true"], check=True, capture_output=True, text=True).stdout.strip()
r = ask("enroll", "conf-extra", "Extra box: \"quoted\"", "ROOTLESS_PODMAN", extra, "--require", "MEDIATED_FILES")
expect("enroll adds the entry", r == {"compartmentId": "conf-extra", "instanceId": extra, "restartRequired": True}
       and entries()["conf-extra"] == {"id": "conf-extra", "name": "Extra box: \"quoted\"",
                                       "runtime": {"backend": "ROOTLESS_PODMAN", "instanceId": extra},
                                       "requiredGuarantees": ["MEDIATED_FILES"]}, r)
r = ask("reload-inventory")
# protocol 1 leaves the integrated container out
expect("the daemon reads the written file", r.get("type") == "reloaded"
       and [c["id"] for c in r.get("compartments", [])] == ["conf-vm", "conf-box", "conf-extra"], r)

# unenroll
expect("unenroll refuses another runtime",
       failed_with(ask("unenroll", "conf-extra", "ROOTLESS_PODMAN", BOX),
                   "bound to a different runtime. Refresh the compartment list before removing it."), None)
expect("unenroll names a missing ID",
       failed_with(ask("unenroll", "conf-none", "ROOTLESS_PODMAN", BOX), "Compartment ID conf-none is not enrolled"), None)

# container-delete
expect("container-delete refuses a VM",
       failed_with(ask("container-delete", "conf-vm", "LIBVIRT_QEMU_SESSION", VM), "Only containers can be deleted here"), None)
subprocess.run(["podman", "start", extra], check=True, capture_output=True)
subprocess.run(["podman", "wait", extra], check=True, capture_output=True)
r = ask("container-delete", "conf-extra", "ROOTLESS_PODMAN", extra)
expect("container-delete removes it and its entry",
       r == {"type": DELETE + "Deleted", "compartmentId": "conf-extra", "containerId": extra,
             "notes": ["Folders and volumes shared with the container were not touched."]}
       and "conf-extra" not in entries(), r)
gone = subprocess.run(["podman", "container", "exists", extra]).returncode
expect("the container is gone from Podman", gone == 1, gone)
r = ask("container-delete", "conf-extra", "ROOTLESS_PODMAN", extra)
expect("deleting again is refused", r == {"type": DELETE + "Refused",
                                          "reasons": ["Podman cannot find this container. It may already be deleted."]}, r)
ask("reload-inventory")

# image trust
r = ask("image-trust", "quay.io/libpod/alpine:latest")
expect("image-trust answers with the policy's verdict", set(r) == {"reference", "verdict", "matchedScope", "detail"}
       and r["reference"] == "quay.io/libpod/alpine:latest"
       and r["verdict"] in ("SIGNATURE_REQUIRED", "ACCEPT_ANYTHING", "REJECTED", "UNKNOWN"), r)

# integrated containers, from specs staged where the manager stages them
import os
SPECS = os.path.join(os.environ["XDG_RUNTIME_DIR"], "rainbow-virtd", "specs")
os.makedirs(SPECS, mode=0o700, exist_ok=True)


def stage(name, spec):
    path = os.path.join(SPECS, name)
    with open(path, "w") as f:
        json.dump(spec, f)
    return path


CREATE = "dev.droidtop.shared.containers.agent.IntegratedCreateReply."
QUADLET = "dev.droidtop.shared.containers.agent.QuadletReply."
IMAGE = "quay.io/libpod/alpine:latest"
r = ask("integrated-quadlet", stage("quad.json", {"name": "rvd-quad", "image": IMAGE, "command": ["sleep", "100%"],
                                                  "limits": {"cpus": 1.5, "memoryMiB": 64}, "network": "NONE"}))
unit = r.get("unit", "")
expect("integrated-quadlet renders the unit", r.get("type") == QUADLET + "Rendered"
       and "ContainerName=rvd-quad\n" in unit and "Pull=never\n" in unit and "Network=none\n" in unit
       and "PodmanArgs=--memory 64m\n" in unit and "PodmanArgs=--cpus 1.5\n" in unit and "Exec=sleep 100%%\n" in unit
       and unit.endswith("[Install]\nWantedBy=default.target\n"), r)
expect("a spec outside the staging folder is refused",
       failed_with(ask("integrated-quadlet", "/etc/hostname"), "Stage the spec file in $XDG_RUNTIME_DIR/rainbow-virtd/specs"), None)
expect("the spec's name is checked",
       failed_with(ask("integrated-create", stage("bad.json", {"name": "-bad", "image": IMAGE}), "conf-bad"),
                   "Use a container name of 1 to 64 letters, digits, dots, dashes or underscores"), None)
expect("an unknown spec field is refused",
       failed_with(ask("integrated-create", stage("odd.json", {"name": "rvd-odd", "image": IMAGE, "privileged": True}), "conf-odd"),
                   "unknown field: privileged"), None)
if not os.environ.get("WAYLAND_DISPLAY") and not any(n.startswith("wayland-") for n in os.listdir(os.environ["XDG_RUNTIME_DIR"])):
    r = ask("integrated-create", stage("display.json", {"name": "rvd-display", "image": IMAGE, "display": True}), "conf-display")
    expect("display needs a Wayland socket", r == {"type": CREATE + "Refused", "reasons": [
        "display: no Wayland socket name (WAYLAND_DISPLAY) is available in this session"]}, r)

r = ask("integrated-create", stage("create.json", {"name": "rvd-int2", "image": IMAGE, "network": "NONE"}), "conf-int2")
made = r.get("containerId", "")
expect("integrated-create makes and enrols it", r.get("type") == CREATE + "Created" and r.get("compartmentId") == "conf-int2"
       and r.get("shares") == ["SHARED_HOST_KERNEL"]
       and entries().get("conf-int2", {}).get("runtime") == {"backend": "INTEGRATED_CONTAINER", "instanceId": made}, r)
labels = subprocess.run(["podman", "inspect", "--format", "{{index .Config.Labels \"io.mytop.kind\"}}", made],
                        capture_output=True, text=True).stdout.strip()
expect("the container carries the integrated label", labels == "integrated", labels)
r = ask("container-delete", "conf-int2", "INTEGRATED_CONTAINER", made)
expect("the integrated container is deleted", r.get("type") == DELETE + "Deleted", r)

adopted = subprocess.run(["podman", "create", "--name", "rvd-adopt", "--network=none", "--label", "io.mytop.kind=integrated",
                          IMAGE, "true"], check=True, capture_output=True, text=True).stdout.strip()
r = ask("integrated-adopt", "rvd-conformance-box", "conf-boxtwo")
expect("adopting a container without the label is refused", r == {"type": CREATE + "Refused", "reasons": [
    "rvd-conformance-box is not an integrated container made by Mytop; it was not enrolled"]}, r)
r = ask("integrated-adopt", "rvd-adopt", "conf-adopt")
expect("integrated-adopt enrols a labelled container", r == {"type": CREATE + "Created", "compartmentId": "conf-adopt",
       "containerId": adopted, "shares": [], "notes": [
           "Adopted a container started by systemd. Read its isolation details for what it shares; none is claimed."]}, r)
r = ask("integrated-adopt", "rvd-nothing", "conf-nothing")
expect("adopting a missing container fails", r == {"type": CREATE + "Failed",
       "reason": "No container named rvd-nothing. Start its unit first."}, r)
ask("container-delete", "conf-adopt", "INTEGRATED_CONTAINER", adopted)
ask("reload-inventory")

# Distrobox boxes, when the runner has Distrobox
if os.path.exists("/usr/bin/distrobox"):
    trust = ask("image-trust", IMAGE)["verdict"]
    spec = stage("dbx.json", {"name": "rvd-dbx", "image": IMAGE})
    if trust != "SIGNATURE_REQUIRED":
        r = ask("distrobox-create", spec, "conf-dbx")
        expect("distrobox-create asks before fetching an unchecked image", r.get("type") == CREATE + "Refused"
               and "Set acceptUnverifiedImage to fetch it anyway" in " ".join(r.get("reasons", [])), r)
    r = ask("distrobox-create", stage("dbx.json", {"name": "rvd-dbx", "image": IMAGE, "acceptUnverifiedImage": True}), "conf-dbx")
    box = r.get("containerId", "")
    expect("distrobox-create makes and enrols a box", r.get("type") == CREATE + "Created"
           and "SHARED_HOME_DIRECTORY" in r.get("shares", []) and "RELAXED_CONFINEMENT" in r.get("shares", [])
           and entries().get("conf-dbx", {}).get("runtime") == {"backend": "INTEGRATED_CONTAINER", "instanceId": box}, r)
    r = ask("distrobox-create", spec, "conf-dbx2")
    expect("distrobox-create refuses a used name", r == {"type": CREATE + "Refused",
           "reasons": ["A container named rvd-dbx already exists. Choose another name."]}, r)
    ask("reload-inventory")
    r = ask("@proto=2 compartment-distrobox conf-dbx %s check" % box)
    expect("compartment-distrobox check confirms the box", r == {"type": "completed", "operation": "check"}, r)
    r = ask("@proto=2 compartment-distrobox conf-dbx %s upgrade" % box)
    expect("compartment-distrobox upgrade hands over the command",
           r == {"type": "command", "argv": ["/usr/bin/distrobox", "upgrade", "rvd-dbx"], "via": "distrobox"}, r)
    r = ask("@proto=2 compartment-distrobox conf-dbx %s export-app" % box)
    expect("export-app needs a desktop file", r.get("type") == "unavailable"
           and r.get("reason", "").startswith("Choose a supported Distrobox operation"), r)
    r = ask("container-delete", "conf-dbx", "INTEGRATED_CONTAINER", box)
    version = subprocess.run(["distrobox", "version"], capture_output=True, text=True).stdout
    numbers = [int(x) for x in (version.split(":")[-1].strip().split(".") + ["0", "0"])[:2] if x.isdigit()]
    if numbers >= [1, 8]:
        expect("a box is deleted through Distrobox", r.get("type") == DELETE + "Deleted" and r.get("notes", [None, None])[1]
               == "Distrobox also removed the apps and programs rvd-dbx had added to your menu.", r)
    else:
        # Distrobox before 1.8 starts a stopped box to look for exported programs, then can't remove it while it runs.
        expect("old Distrobox's refusal is reported as nothing deleted", r.get("type") in (DELETE + "Deleted", DELETE + "Failed"), r)
        print("Distrobox", version.strip(), "starts the box during rm; cleaning up by hand")
        subprocess.run(["podman", "rm", "--force", box], capture_output=True)
        ask("unenroll", "conf-dbx", "INTEGRATED_CONTAINER", box)
    ask("reload-inventory")
else:
    print("skip Distrobox checks: not installed")

# Compose, Docker compatibility and the Podman socket
r = ask("compose-projects")
expect("compose-projects lists projects", r.get("type") == "projects" and isinstance(r.get("projects"), list), r)
expect("compose-enroll names a missing project",
       failed_with(ask("compose-enroll", "no-such-project", "--dry-run"), "No Compose project named no-such-project has containers"), None)
r = ask("docker-compat")
expect("docker-compat reports the sockets", [s["provider"] for s in r.get("sockets", [])]
       == ["ROOTLESS_PODMAN", "ROOTLESS_DOCKER", "ROOTFUL_PODMAN", "ROOTFUL_DOCKER"] and "steps" in r, r)
r = ask("podman-socket", "status")
expect("podman-socket status answers", set(r) == {"enabled", "active"}, r)
CONTEXT = "dev.droidtop.shared.containers.agent.ContextInstallReply."
r = ask("docker-context", "install", "rvd-test")
again = ask("docker-context", "install", "rvd-test")
expect("docker-context writes the context once", r.get("type") == CONTEXT + "Installed"
       and again.get("type") == CONTEXT + "AlreadyInstalled" and again.get("useCommand") == "docker context use rvd-test"
       and json.load(open(r["path"]))["Endpoints"]["docker"]["Host"].endswith("/podman/podman.sock"), [r, again])
expect("docker-context checks the name", ask("docker-context", "install", "Bad")
       == {"type": CONTEXT + "Refused", "reason": "Use a lowercase context name"}, None)

# container snapshots, metrics and events
SNAP = "dev.droidtop.shared.containers.agent.SnapshotReply."
r = ask("snapshot-create", "conf-box", "first")
expect("snapshot-create commits the box", r.get("type") == SNAP + "Created"
       and r["snapshot"]["detail"] == "localhost/mytop-snapshots/conf-box:first", r)
r = ask("snapshot-list", "conf-box")
expect("snapshot-list shows it", r.get("type") == SNAP + "Listed" and [s["name"] for s in r.get("snapshots", [])] == ["first"]
       and isinstance(r["snapshots"][0]["createdEpochSeconds"], int), r)
expect("a used snapshot name is refused", ask("snapshot-create", "conf-box", "first")
       == {"type": SNAP + "Refused", "reason": "A snapshot named first already exists; choose another name"}, None)
expect("a container snapshot is not reverted", failed_with(ask("snapshot-revert", "conf-box", "first", "--confirm"),
                                                           "Podman snapshots are images"), None)
r = ask("snapshot-delete", "conf-box", "first")
expect("snapshot-delete removes it", r == {"type": SNAP + "Done", "message": "Removed localhost/mytop-snapshots/conf-box:first"}, r)
expect("deleting it again is refused", ask("snapshot-delete", "conf-box", "first")
       == {"type": SNAP + "Refused", "reason": "No snapshot named first"}, None)
METRICS = "dev.droidtop.shared.containers.agent.MetricsReply."
r = ask("compartment-metrics")
ids = [m["compartmentId"] for m in r.get("readings", [])] + r.get("unavailable", [])
expect("compartment-metrics accounts for every workload", r.get("type") == METRICS + "Metrics"
       and sorted(ids) == sorted(entries()), r)
r = ask("compartment-events", "3600")
expect("compartment-events lists the box's events", r.get("type") == METRICS + "Events"
       and any(e["compartmentId"] == "conf-box" for e in r.get("events", [])), r)
expect("compartment-events checks the window", failed_with(ask("compartment-events", "0"), "Use 1 to 86400 seconds"), None)

# vm-define: a small emulated VM on the session, its disk created, then the refusals
import tempfile  # noqa: E402
DISKS = tempfile.mkdtemp(prefix="rvd-define-", dir=os.path.expanduser("~"))
DISK = os.path.join(DISKS, "a.qcow2")
small = {"name": "rvd-define-vm", "cpus": 1, "memoryMiB": 256, "acceleration": "TCG", "firmware": "BIOS",
         "display": "NONE", "disks": [{"path": DISK, "createSizeGiB": 1}]}
r = ask("vm-define", stage("vm.json", small))
uuid = subprocess.run(["virsh", "-c", "qemu:///session", "domuuid", "rvd-define-vm"], capture_output=True, text=True).stdout.strip()
expect("vm-define creates the disk and defines the domain", r.get("type") == "defined" and r.get("uuid") == uuid
       and r.get("createdDisks") == [DISK] and r.get("notes") == [] and os.path.isfile(DISK), r)
state = subprocess.run(["virsh", "-c", "qemu:///session", "domstate", "rvd-define-vm"], capture_output=True, text=True).stdout.strip()
expect("the defined VM is stopped", state == "shut off", state)
# VM snapshots: internal snapshots of the defined (qcow2) VM, enrolled for the purpose
ask("enroll", "conf-defined", "Defined", "LIBVIRT_QEMU_SESSION", uuid)
r = ask("snapshot-create", "conf-defined", "first")
expect("snapshot-create takes a libvirt snapshot", r.get("type") == SNAP + "Created"
       and r["snapshot"] == {"name": "first", "createdEpochSeconds": None, "detail": "libvirt snapshot of " + uuid}, r)
r = ask("snapshot-list", "conf-defined")
expect("snapshot-list shows it with its time", r.get("type") == SNAP + "Listed" and [x["name"] for x in r["snapshots"]] == ["first"]
       and isinstance(r["snapshots"][0]["createdEpochSeconds"], int), r)
expect("a VM revert needs --confirm", ask("snapshot-revert", "conf-defined", "first")
       == {"type": SNAP + "Refused", "reason": "Reverting discards the guest's present state. Repeat with --confirm."}, None)
expect("snapshot-revert reverts", ask("snapshot-revert", "conf-defined", "first", "--confirm")
       == {"type": SNAP + "Done", "message": "Reverted to snapshot first"}, None)
expect("a used VM snapshot name fails", ask("snapshot-create", "conf-defined", "first").get("type") == SNAP + "Failed", None)
expect("snapshot-delete deletes it", ask("snapshot-delete", "conf-defined", "first")
       == {"type": SNAP + "Done", "message": "Deleted snapshot first"}, None)
expect("deleting a missing VM snapshot fails", ask("snapshot-delete", "conf-defined", "first")
       == {"type": SNAP + "Failed", "reason": "libvirt could not delete the snapshot. Check that it exists."}, None)
ask("unenroll", "conf-defined", "LIBVIRT_QEMU_SESSION", uuid)
r = ask("vm-define", stage("vm.json", small))
expect("an existing image is never overwritten", r.get("type") == "refused"
       and DISK + ": already exists; refusing to overwrite it" in r.get("reasons", []), r)
other = dict(small, disks=[{"path": os.path.join(DISKS, "b.qcow2"), "createSizeGiB": 1}])
r = ask("vm-define", stage("vm2.json", other))
expect("a used name fails and its new disk is removed", r.get("type") == "failed"
       and r.get("reason", "").startswith("libvirt could not define the domain on qemu:///session.")
       and not os.path.exists(os.path.join(DISKS, "b.qcow2")), r)
missing = dict(small, name="rvd-define-missing", disks=[{"path": os.path.join(DISKS, "none.qcow2")}])
r = ask("vm-define", stage("vm3.json", missing))
expect("a missing image is refused", r == {"type": "refused", "reasons": [os.path.join(DISKS, "none.qcow2") + ": no such image"]}, r)
r = ask("vm-define", stage("vm4.json", dict(small, colour="blue")))
expect("an unknown field is refused", failed_with(r, "The spec has an unknown field: colour"), r)
r = ask("vm-define", stage("vm5.json", dict(small, name="rvd-define-ro", home="READ_ONLY",
                                             disks=[{"path": os.path.join(DISKS, "c.qcow2"), "createSizeGiB": 1}])))
if r.get("type") == "defined":
    xml = subprocess.run(["virsh", "-c", "qemu:///session", "dumpxml", "rvd-define-ro"], capture_output=True, text=True).stdout
    expect("the home folder is shared read-only", "<target dir='home'/>" in xml and "<readonly/>" in xml
           and r["notes"][0].startswith('Your home folder is attached to the VM as the virtiofs share "home" (read-only).'), r)
    subprocess.run(["virsh", "-c", "qemu:///session", "undefine", "rvd-define-ro"], capture_output=True)
else:
    expect("home sharing is refused only for a missing virtiofsd", r.get("type") == "refused"
           and any(x.startswith("VIRTIOFS: ") for x in r.get("reasons", [])), r)
# vm-delete: an enrolled, stopped VM goes from libvirt and the list; only disks in the Settings folder are deleted
BOUNDARY = os.path.join(os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share"), "lavender-containers", "disks")
os.makedirs(BOUNDARY, exist_ok=True)
INNER = os.path.join(BOUNDARY, "rvd-delete.qcow2")
OUTER = os.path.join(DISKS, "rvd-outside.qcow2")
subprocess.run(["qemu-img", "create", "-f", "qcow2", OUTER, "1G"], capture_output=True)
doomed = dict(small, name="rvd-delete-vm", disks=[{"path": INNER, "createSizeGiB": 1}, {"path": OUTER}])
r = ask("vm-define", stage("vm6.json", doomed))
doomed_uuid = r.get("uuid", "")
expect("the VM to delete is defined", r.get("type") == "defined" and r.get("createdDisks") == [INNER], r)
r = ask("enroll", "conf-doomed", "Doomed", "LIBVIRT_QEMU_SESSION", doomed_uuid)
expect("and enrolled", "conf-doomed" in entries(), r)
VMDEL = "dev.droidtop.shared.containers.agent.VmDeleteReply."
expect("vm-delete wants the full ID", ask("vm-delete", "conf-doomed", doomed_uuid.upper())
       == {"type": VMDEL + "Refused", "reasons": ["Use the VM's full ID."]}, None)
expect("vm-delete refuses a container", failed_with(ask("vm-delete", "conf-box", BOX), "No enrolled VM with ID conf-box"), None)
expect("vm-delete checks its arguments", failed_with(ask("vm-delete", "conf-doomed", doomed_uuid, "--force"),
                                                     "Usage: rainbow-virtd vm-delete ID UUID [--delete-disks]"), None)
r = ask("vm-delete", "conf-doomed", doomed_uuid, "--delete-disks")
gone = subprocess.run(["virsh", "-c", "qemu:///session", "domuuid", "rvd-delete-vm"], capture_output=True).returncode != 0
expect("vm-delete removes the domain, the entry and only the disk in the Settings folder",
       r == {"type": VMDEL + "Deleted", "compartmentId": "conf-doomed", "uuid": doomed_uuid, "deletedDisks": [INNER],
             "keptDisks": [OUTER]} and gone and "conf-doomed" not in entries()
       and not os.path.exists(INNER) and os.path.exists(OUTER), r)
expect("vm-define checks its arguments", failed_with(ask("vm-define"), "Usage: rainbow-virtd vm-define SPEC.json"), None)
subprocess.run(["virsh", "-c", "qemu:///session", "undefine", "--snapshots-metadata", "rvd-define-vm"], capture_output=True)
subprocess.run(["rm", "-rf", DISKS])

if failures:
    print("%d failed: %s" % (len(failures), ", ".join(failures)))
    sys.exit(1)
print("all client verb checks passed")
