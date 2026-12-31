#!/usr/bin/env python3
"""Record a daemon's replies, or check another daemon against a recording.

    conformance.py record SOCKET VARS.json OUT.json [--source TEXT]
    conformance.py check  SOCKET VARS.json FIXTURE.json [--only PREFIX]... [--report OUT.json]

The requests are in conformance/requests.json and are sent in order, one request per connection, as the line protocol
(one request line, one reply line). VARS.json names the workloads that conformance/setup-fixture.sh made, so a template
like {VM_UUID} becomes the real UUID. Before anything is stored or compared, every such value, and the home and runtime
directories, are put back as their {NAME}, so a recording made on one runner compares on another.

check sends the same requests and compares each reply as its request's compare mode says. Without --only every request
is compared; with it only names that start with one of the prefixes are, which is how a job that ports one area turns
that area's comparison on. It exits 1 if any compared request differs.
"""
import argparse
import itertools
import json
import os
import re
import socket
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent / "conformance"
OVERSIZED = "a" * 300
POLICY = (
    ["NATIVE_PROCESS", "CONTAINER", "VIRTUAL_MACHINE", "SYSTEM_SERVICE"],
    ["FOREGROUND", "HIDDEN", "UNKNOWN"],
    ["UNMANAGED", "MANAGED", "KEEP_ACTIVE"],
    ["NORMAL", "ELEVATED", "CRITICAL", "UNKNOWN"],
    ["NORMAL", "ELEVATED", "CRITICAL", "UNKNOWN"],
)


def requests():
    listed = json.loads((HERE / "requests.json").read_text())["requests"]
    # The resource policy preview is a pure function of its five arguments, so every combination is recorded exactly.
    generated = [
        {"name": "policy/" + "-".join(combo).lower(), "send": "resource-policy-preview " + " ".join(combo), "compare": "exact"}
        for combo in itertools.product(*POLICY)
    ]
    generated.append({"name": "policy/invalid", "send": "resource-policy-preview CONTAINER LOUD", "compare": "exact"})
    return listed + generated


def exchange(path, line, timeout):
    """One connection: send the line, read one reply line. None means the daemon closed without replying."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
        peer.settimeout(timeout)
        peer.connect(path)
        try:
            peer.sendall(line.encode() + b"\n")
        except (BrokenPipeError, ConnectionResetError):
            return None
        data = b""
        deadline = time.monotonic() + timeout
        while b"\n" not in data:
            peer.settimeout(max(0.1, deadline - time.monotonic()))
            try:
                chunk = peer.recv(65536)
            except (ConnectionResetError, socket.timeout):
                return None if not data else data.decode(errors="replace")
            if not chunk:
                return None if not data else data.decode(errors="replace")
            data += chunk
        return data.split(b"\n", 1)[0].decode()


class Values:
    """The fixture's real values and their {NAME}s, plus values captured from earlier replies."""

    def __init__(self, path):
        self.named = {k: str(v) for k, v in json.loads(Path(path).read_text()).items()}
        self.named["OVERSIZED"] = OVERSIZED
        for name, value in (("HOME", os.environ.get("HOME")), ("RUNTIME_DIR", os.environ.get("XDG_RUNTIME_DIR")),
                            ("USER", os.environ.get("USER"))):
            if value and len(value) > 3:
                self.named.setdefault(name, value)

    def fill(self, template):
        def one(match):
            name = match.group(1)
            if name not in self.named:
                raise KeyError(name)
            return self.named[name]
        return re.sub(r"\{([A-Z_]+)\}", one, template)

    def normalize(self, text):
        for name, value in sorted(self.named.items(), key=lambda item: (-len(item[1]), item[0])):
            if name != "OVERSIZED" and value:
                text = text.replace(value, "{" + name + "}")
        return text


def find_key(node, key):
    if isinstance(node, dict):
        if key in node and isinstance(node[key], (str, int)):
            return str(node[key])
        node = list(node.values())
    if isinstance(node, list):
        for item in node:
            found = find_key(item, key)
            if found is not None:
                return found
    return None


def parsed(text):
    try:
        return {"json": json.loads(text)}
    except (ValueError, TypeError):
        return {"text": text}


def drop(node, keys):
    if isinstance(node, dict):
        return {k: drop(v, keys) for k, v in node.items() if k not in keys}
    if isinstance(node, list):
        return [drop(item, keys) for item in node]
    return node


def shape(node):
    if isinstance(node, dict):
        return {k: shape(v) for k, v in sorted(node.items())}
    if isinstance(node, list):
        shapes = []
        for item in node:
            s = shape(item)
            if s not in shapes:
                shapes.append(s)
        return sorted(shapes, key=lambda s: json.dumps(s, sort_keys=True))
    if node is None:
        return "null"
    if isinstance(node, bool):
        return "bool"
    if isinstance(node, (int, float)):
        return "number"
    return "string"


def run(path, values, only=None):
    """Send every request; yield (request, filled line, stored reply)."""
    for request in requests():
        if only and not any(request["name"].startswith(prefix) for prefix in only):
            yield request, None, {"skipped": True}
            continue
        missing = [name for name in request.get("needs", []) if name not in values.named]
        if missing:
            yield request, None, {"missing": missing}
            continue
        line = values.fill(request["send"])
        started = time.monotonic()
        try:
            text = exchange(path, line, request.get("timeout", 20))
        except OSError as error:
            text = None
            stored = {"error": type(error).__name__}
        else:
            stored = {"closed": True} if text is None else parsed(values.normalize(text))
        for name, key in request.get("capture", {}).items():
            found = text and "json" in parsed(text) and find_key(parsed(text)["json"], key)
            # A value already known under another name keeps that name, and short values are not names at all: they
            # would replace unrelated text.
            if found and len(found) >= 8 and found not in values.named.values():
                values.named[name] = found
                stored = parsed(values.normalize(text))
        stored["seconds"] = round(time.monotonic() - started, 2)
        yield request, line, stored


def comparable(request, stored):
    body = {k: v for k, v in stored.items() if k in ("json", "text", "closed", "error")}
    if "json" in body:
        body["json"] = drop(body["json"], set(request.get("ignore", [])))
    mode = request["compare"]
    if mode == "shape" and "json" in body:
        return {"shape": shape(body["json"])}
    if mode == "closed":
        return {"closed": body.get("closed", False)}
    if mode == "none":
        return {"replied": "json" in body or "text" in body}
    return body


def shorten(node):
    """Long strings (a screenshot, a console capture) are only ever compared by type, so the recording keeps a stub."""
    if isinstance(node, dict):
        return {k: shorten(v) for k, v in node.items()}
    if isinstance(node, list):
        return [shorten(item) for item in node]
    if isinstance(node, str) and len(node) > 512:
        return f"<{len(node)} characters>"
    return node


def record(args):
    values = Values(args.vars)
    replies = []
    for request, line, stored in run(args.socket, values):
        if request["compare"] == "shape" and "json" in stored:
            stored["json"] = shorten(stored["json"])
        replies.append({"name": request["name"], "send": request["send"], "compare": request["compare"], **stored})
        shown = "closed" if stored.get("closed") else ("missing " + ",".join(stored["missing"]) if "missing" in stored else "")
        print(f"{request['name']:48} {stored.get('seconds', 0):6}s {shown}", flush=True)
    out = {"source": args.source, "recorded": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "variables": sorted(k for k in values.named if k != "OVERSIZED"), "replies": replies}
    Path(args.out).write_text(json.dumps(out, indent=1, sort_keys=False) + "\n")
    print(f"Recorded {len(replies)} replies to {args.out}")


def check(args):
    values = Values(args.vars)
    fixture = {r["name"]: r for r in json.loads(Path(args.fixture).read_text())["replies"]}
    results = {"same": [], "different": [], "skipped": [], "not-recorded": []}
    details = []
    for request, line, stored in run(args.socket, values, args.only):
        name = request["name"]
        if stored.get("skipped") or "missing" in stored:
            results["skipped"].append(name)
            continue
        expected = fixture.get(name)
        if expected is None:
            results["not-recorded"].append(name)
            continue
        want, got = comparable(request, expected), comparable(request, stored)
        if want == got:
            results["same"].append(name)
        else:
            results["different"].append(name)
            details.append({"name": name, "sent": line, "expected": want, "got": got})
    for item in details:
        print(f"DIFFERENT {item['name']}\n  sent     {item['sent']}\n  expected {json.dumps(item['expected'])[:600]}\n"
              f"  got      {json.dumps(item['got'])[:600]}")
    print(" ".join(f"{k}={len(v)}" for k, v in results.items()))
    if args.report:
        Path(args.report).write_text(json.dumps({"results": results, "details": details}, indent=1) + "\n")
    return 1 if results["different"] else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    rec = sub.add_parser("record")
    rec.add_argument("socket")
    rec.add_argument("vars")
    rec.add_argument("out")
    rec.add_argument("--source", default="")
    chk = sub.add_parser("check")
    chk.add_argument("socket")
    chk.add_argument("vars")
    chk.add_argument("fixture")
    chk.add_argument("--only", action="append")
    chk.add_argument("--only-file", help="a file of prefixes, one per line, # for comments")
    chk.add_argument("--report")
    for parser_ in (rec, chk):
        parser_.add_argument("--not-dumpable", action="store_true",
                             help="mark this process not dumpable first, as a trusted client must be")
    args = parser.parse_args()
    if args.not_dumpable:
        import ctypes
        if ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0) != 0:  # PR_SET_DUMPABLE
            raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE) failed")
    if args.command == "check" and args.only_file:
        lines = Path(args.only_file).read_text().splitlines()
        args.only = (args.only or []) + [l.strip() for l in lines if l.strip() and not l.lstrip().startswith("#")]
    if args.command == "record":
        record(args)
        return 0
    return check(args)


if __name__ == "__main__":
    sys.exit(main())
