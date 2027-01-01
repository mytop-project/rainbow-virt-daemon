"""The identity helper (tracker #1037, J4f): what it answers, and what it refuses. Usage: identity.py HELPER_SOCKET"""
import ctypes
import os
import socket
import sys

HELPER = sys.argv[1]
failures = []


def ask(fds):
    with socket.socket(socket.AF_UNIX) as helper:
        helper.settimeout(5)
        helper.connect(HELPER)
        if fds:
            socket.send_fds(helper, [b"Q"], fds)
        else:
            helper.sendall(b"Q")
        reply = b""
        while True:
            part = helper.recv(1024)
            if not part:
                return reply.decode()
            reply += part


def expect(name, ok, got):
    print(("ok " if ok else "FAIL ") + name + ("" if ok else ": " + repr(got)))
    if not ok:
        failures.append(name)


python = os.path.realpath(sys.executable)
cgroup = [line[3:] for line in open("/proc/self/cgroup").read().splitlines() if line.startswith("0::")][0]

a, b = socket.socketpair()
r = ask([a.fileno()])
expect("the peer's program and scope, dumpable", r == "ok 0\n%s\n%s\n" % (python, cgroup), r)
if ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0) != 0:  # PR_SET_DUMPABLE 0
    raise OSError(ctypes.get_errno(), "prctl failed")
r = ask([a.fileno()])
expect("a peer that is not dumpable is read and said to be so", r == "ok 1\n%s\n%s\n" % (python, cgroup), r)

with socket.socket(socket.AF_UNIX) as to_helper:
    to_helper.connect(HELPER)  # its peer is the helper itself, which runs as root
    r = ask([to_helper.fileno()])
expect("another user's program is refused", r == "no the peer belongs to another user\n", r)

read_end, write_end = os.pipe()
r = ask([read_end])
expect("a descriptor that is not a socket is refused", r == "no not a connected Unix stream socket\n", r)
r = ask([])
expect("a request without a socket is refused", r == "no send one connected socket\n", r)
r = ask([a.fileno(), b.fileno()])
expect("more than one socket is refused", r == "no send one connected socket\n", r)

if failures:
    sys.exit("%d identity checks failed" % len(failures))
print("all identity checks passed")
