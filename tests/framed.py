"""Protocol 3 (framed mode), many connections at once, socket activation and idle exit, over the real binary."""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

DAEMON = sys.argv[1]
PREAMBLE = b"\0RV3"


def connect(path):
    for _ in range(150):
        try:
            peer = socket.socket(socket.AF_UNIX)
            peer.settimeout(3)
            peer.connect(path)
            return peer
        except (FileNotFoundError, ConnectionRefusedError):
            peer.close()
            time.sleep(.02)
    raise AssertionError("the daemon never listened")


def line(path, command):
    with connect(path) as peer:
        peer.sendall(command.encode() + b"\n")
        with peer.makefile("rb") as stream:
            return json.loads(stream.readline(16385))


def read_exact(peer, size):
    data = b""
    while len(data) < size:
        chunk = peer.recv(size - len(data))
        if not chunk:
            raise AssertionError("connection closed after %d of %d bytes" % (len(data), size))
        data += chunk
    return data


def send_frame(peer, request_id, body):
    peer.sendall(struct.pack(">II", len(body), request_id) + body)


def read_frame(peer):
    length, request_id = struct.unpack(">II", read_exact(peer, 8))
    return request_id, json.loads(read_exact(peer, length))


def framed_checks(path):
    hello_line = line(path, "hello")
    assert hello_line["framedProtocol"] == 3 and hello_line["protocol"] == 2
    assert hello_line["limits"] == {"lineRequest": 224, "frameRequest": 262144, "frameReply": 4194304}
    with connect(path) as peer:
        peer.sendall(PREAMBLE)
        # Several requests on one connection, sent before any reply is read; replies come back in order with their ids.
        send_frame(peer, 7, b"hello")
        send_frame(peer, 8, b"daemon-capabilities")
        send_frame(peer, 9, b"compartment-start abc")
        send_frame(peer, 10, b"compartment-statuses")
        send_frame(peer, 11, "hello\u00e9".encode())
        send_frame(peer, 12, b"hello\nshell")
        send_frame(peer, 13, b"\xc0\xaf")
        replies = [read_frame(peer) for _ in range(7)]
        assert [i for i, _ in replies] == [7, 8, 9, 10, 11, 12, 13]
        assert replies[0][1] == hello_line
        assert replies[1][1] == line(path, "daemon-capabilities")
        assert replies[2][1] == {"error": {"code": "PERMISSION_DENIED", "reason": hello_line["errorCodes"]["PERMISSION_DENIED"]}}
        assert replies[3][1]["error"]["code"] == "UNSUPPORTED_OPERATION"  # allowed read-only, not ported yet
        assert replies[4][1]["error"]["code"] == "PERMISSION_DENIED"
        assert replies[5][1]["error"]["code"] == "INVALID_REQUEST"
        assert replies[6][1]["error"]["code"] == "INVALID_REQUEST"
        # A frame larger than the limit is refused, and the connection then closes.
        peer.sendall(struct.pack(">II", 256 * 1024 + 1, 14))
        request_id, reply = read_frame(peer)
        assert request_id == 14 and reply["error"]["code"] == "REQUEST_TOO_LARGE"
        assert peer.recv(1) == b""
    with connect(path) as peer:
        peer.sendall(b"\0RVX")  # a NUL that does not start the preamble is an invalid line
        with peer.makefile("rb") as stream:
            assert json.loads(stream.readline()) == {"error": hello_line["errorCodes"]["INVALID_REQUEST"]}


def concurrency_checks(path):
    # Stalled peers (one line half-written, one framed connection idle) do not hold up anyone else.
    stalled = [connect(path) for _ in range(3)]
    stalled[0].sendall(b"hel")
    stalled[1].sendall(PREAMBLE)
    stalled[2].sendall(PREAMBLE + struct.pack(">II", 100, 1) + b"partial")
    started = time.monotonic()
    for _ in range(20):
        assert line(path, "daemon-capabilities")["protocol"] == 2
    assert time.monotonic() - started < 1.5, "requests waited behind stalled peers"
    # The half-written line and the partial frame are dropped after the 2 second limit; the idle framed one stays.
    time.sleep(2.6)
    assert stalled[0].recv(1) == b""
    assert stalled[2].recv(1) == b""
    send_frame(stalled[1], 5, b"hello")
    assert read_frame(stalled[1])[0] == 5
    for peer in stalled:
        peer.close()


def run_listening(directory):
    path = directory + "/agent.sock"
    with subprocess.Popen([DAEMON, "--listen", path, "--trust", directory + "/none.conf", "--no-libvirt",
                           "--audit", directory + "/audit.log"], stderr=subprocess.PIPE) as daemon:
        try:
            framed_checks(path)
            concurrency_checks(path)
        finally:
            daemon.terminate()
            daemon.communicate(timeout=3)


def run_activated(directory):
    path = directory + "/activated.sock"
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(path)
    listener.listen(8)
    os.chmod(path, 0o600)

    def hand_over():
        os.dup2(listener.fileno(), 3)
        os.environ["LISTEN_PID"] = str(os.getpid())
        os.environ["LISTEN_FDS"] = "1"

    with subprocess.Popen([DAEMON, "--socket-activated", "--idle-exit", "1", "--trust", directory + "/none.conf", "--no-libvirt",
                           "--audit", directory + "/audit.log"],
                          preexec_fn=hand_over, pass_fds=(), close_fds=False, stderr=subprocess.PIPE) as daemon:
        assert line(path, "daemon-capabilities")["protocol"] == 2
        # With no connection for one second the daemon exits by itself; the service manager keeps the socket.
        assert daemon.wait(timeout=5) == 0
    assert os.path.exists(path), "an activated daemon must not remove the socket it was given"
    listener.close()
    # Without a passed socket, --socket-activated refuses to start.
    assert subprocess.run([DAEMON, "--socket-activated", "--no-libvirt"], capture_output=True).returncode == 1
    assert subprocess.run([DAEMON, "--listen", path, "--libvirt", "qemu+ssh://host/system"],
                          capture_output=True).returncode == 2
    assert subprocess.run([DAEMON], capture_output=True).returncode == 2


with tempfile.TemporaryDirectory() as directory:
    run_listening(directory)
    run_activated(directory)
