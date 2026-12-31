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

if failures:
    print("%d failed: %s" % (len(failures), ", ".join(failures)))
    sys.exit(1)
print("all client verb checks passed")
