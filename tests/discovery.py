"""Replay the discovery contract over the shipped Unix socket entry point."""
import json
import socket
import subprocess
import sys
import tempfile
import time


def exchange(path, command):
    with socket.socket(socket.AF_UNIX) as peer:
        peer.settimeout(2)
        peer.connect(path)
        peer.sendall(command.encode() + b"\n")
        with peer.makefile("rb") as stream:
            line = stream.readline(16385)
            assert line.endswith(b"\n") and len(line) <= 16384
            return json.loads(line)


def closed_without_reply(path, command):
    with socket.socket(socket.AF_UNIX) as peer:
        peer.settimeout(2)
        peer.connect(path)
        try:
            peer.sendall(command.encode() + b"\n")
            return peer.recv(1) == b""
        except (BrokenPipeError, ConnectionResetError):
            return True


def check(path):
    hello = exchange(path, "hello")
    assert hello["callerClass"] == "unknown"
    assert hello["protocol"] == 2 and hello["schemaVersion"] == 1
    assert sorted(hello["operations"]) == ["daemon-capabilities", "hello", "libvirt-connections", "provider-capabilities",
                                           "subscribe"]
    assert exchange(path, "libvirt-connections") == {"connections": []}
    assert exchange(path, "subscribe") == {"error": "Subscriptions need the framed protocol (protocol 3)."}
    catalog = exchange(path, "provider-capabilities")
    assert catalog["schemaVersion"] == 1
    rows = catalog["providers"]
    assert len(rows) == 9
    assert {row["id"]: row["isolationModel"] for row in rows} == {
        "podman-rootless": "shared-kernel", "podman-rootless-service-user": "shared-kernel",
        "podman-system": "shared-kernel", "distrobox": "host-integrated",
        "libvirt-session": "guest-vm", "libvirt-system": "guest-vm",
        "qemu": "guest-vm", "xen": "guest-vm", "remote": "unspecified",
    }
    for row in rows:
        assert row["availability"] == "unsupported" and row["status"] is False and row["actions"] == []
    for op in hello["operations"]:
        if op == "subscribe":
            continue
        expected = exchange(path, op)
        assert "error" not in expected
        for version in (1, 2):
            assert exchange(path, f"@proto={version} {op}") == expected
    codes = hello["errorCodes"]
    for command, code in [
        ("hello\0shell", "INVALID_REQUEST"),
        ("hello shell", "PERMISSION_DENIED"), ("compartment-start abc", "PERMISSION_DENIED"),
        ("x" * 224, "PERMISSION_DENIED"),
    ]:
        assert exchange(path, command) == {"error": codes[code]}
    # A Kotlin read, answered for any program of the user.
    assert exchange(path, "host-capabilities")["type"] == "report"
    # As the Kotlin daemon did: a malformed declaration gets its refusal, and an oversized line no reply at all.
    assert exchange(path, "@proto=3 hello") == {"type": "invalid", "reason": "Malformed client declaration"}
    assert closed_without_reply(path, "x" * 225)
    trusted, providers, action = map(json.loads, subprocess.check_output([sys.argv[2]]).splitlines())
    assert {k: v for k, v in trusted.items() if k != "operations"} == dict(
        {k: v for k, v in hello.items() if k != "operations"}, callerClass="shell")
    assert set(trusted["operations"]) == set(hello["operations"]) | {"audit", "audit-verify", "job-cancel", "job-get", "jobs"}
    assert providers == catalog
    # A trusted caller gets the Kotlin daemon's check before any lifecycle verb acts.
    assert action == {"type": "invalid", "reason": "Unknown compartment ID"}


with tempfile.TemporaryDirectory() as directory:
    path = directory + "/agent.sock"
    with subprocess.Popen([sys.argv[1], "--listen", path, "--no-libvirt", "--audit", directory + "/audit.log"], stderr=subprocess.PIPE) as daemon:
        try:
            for _ in range(100):
                try:
                    exchange(path, "hello")
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    time.sleep(.02)
            check(path)
        finally:
            daemon.terminate()
            audit = daemon.communicate(timeout=2)[1]
        assert b"class=unknown command=hello" in audit
        records = [json.loads(l) for l in open(directory + "/audit.log")]
        assert records and records[0]["seq"] == 1 and all(r["seq"] == i + 1 for i, r in enumerate(records))
        assert {r["command"] for r in records} >= {"hello", "provider-capabilities", "compartment-start"}
        assert any(r["decision"] == "deny" and r["command"] == "compartment-start" for r in records)
        assert b"class=unknown command=provider-capabilities" in audit
