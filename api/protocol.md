# Socket protocol

The contract the native runtime keeps and the conformance suite replays against both daemons. It is written from the
Kotlin daemon in `mytop-containers` (`container-agent`, `engine-contract`) as of its `develop` branch. Where this file and
that daemon disagree, the daemon's behavior is what clients depend on today, and this file is wrong and gets fixed.

## Transport

- A Unix stream socket at `$XDG_RUNTIME_DIR/rainbow-virtd/agent.sock`. A daemon older than the rename listens at
  `$XDG_RUNTIME_DIR/mytop-container-agent/agent.sock`; clients fall back to it when the first is absent.
- Only the same user may connect. The Kotlin daemon reads the peer's credentials (`SO_PEERCRED`) and refuses other users.
  The native runtime does the same with `SO_PEERCRED` and also keeps the socket directory private to the user.
- One request, one reply, per connection. The request is a single line of UTF-8 ending in a newline, at most 224 bytes.
  The reply is a single JSON object on one line ending in a newline.
- A reply is at most 16 KiB, except `compartment-statuses` (32 KiB). A request longer than 224 bytes is refused.
- Timeouts: reading the request and writing the reply each give up after 2 seconds. A slow operation names its own limit.

## Protocol versions

- A request may begin with `@proto=N ` (N is 1 or 2; the current maximum is 2). Without it the client is protocol 1 and
  must never be sent a kind or field it does not know, because it may decode strictly.
- Protocol 2 adds the `INTEGRATED_CONTAINER` kind and the `group` field on a compartment. A protocol 1 client does not see
  integrated containers at all, and a protocol 1 reply omits `group`. A hidden compartment answers as an unknown ID.
- A malformed `@proto=` prefix, an unsupported number, or an empty command is refused.

## Errors

A failed request is `{"error": "<plain sentence>"}`, a one-key object. A client treats exactly that shape as an error.
Replies that describe a refusal of a specific operation (for example a rejected create) use their own `type` and are not
this shape.

## Discriminators

Sealed replies carry a `"type"` field naming the variant. The native runtime emits the same names and the same field names,
and does not add fields that a protocol 1 client would reject.

## Operations in replacement step 1 (read only)

### `daemon-capabilities`

Request: `daemon-capabilities`. Reply: `{"protocol": 2, "compartmentKinds": ["ROOTLESS_PODMAN", "LIBVIRT_QEMU_SESSION", "INTEGRATED_CONTAINER"]}`.
`protocol` is the newest wire protocol the daemon speaks. `compartmentKinds` lists every kind it knows, in this order. A client
that wants to see the kinds beyond the first two declares `@proto=2` on later requests.

### `host-capabilities`

Request: `host-capabilities`. Reply is one of:

- `{"type": "report", "report": {"evidence": [...], "bridges": [...]}}`
- `{"type": "unavailable", "reason": "The host capability probe failed"}`

Each `evidence` item is `{"capability", "status", "basis", "detail"}`. `capability` is one of `KVM_DEVICE`,
`NESTED_VIRTUALIZATION`, `QEMU_SYSTEM`, `LIBVIRT_SESSION`, `LIBVIRT_SYSTEM`, `SWTPM`, `OVMF_UEFI`, `OVMF_SECURE_BOOT`,
`VIRTIOFS`, `SPICE`, `VNC`, `USB_REDIRECT`, `NVIDIA_CDI`, `NVIDIA_DEVICE_NODES`, `QEMU_BRIDGE_HELPER`, `DRI_RENDER_NODE`.
`status` is `AVAILABLE`, `UNAVAILABLE` or `UNKNOWN`; `basis` is `OBSERVED` (seen directly on the host) or `INFERRED`.
`detail` says what was checked and what was found, for a person to read. `bridges` lists the bridges QEMU's bridge helper
will attach a guest to. A probe reports facilities only; it grants a workload no guarantee, and only an observed positive
counts as usable.

### `info`

The engine capability report (`EngineInfoReply`). For a protocol 2 client it includes the full `compartmentKinds` list.
Shape to be recorded from the Kotlin daemon in the conformance suite before it is implemented here.

### `compartments`

The inventory: every enrolled workload with its runtime binding and, for protocol 2 clients, its `group`. Shape to be
recorded from the Kotlin daemon in the conformance suite before it is implemented here.

### `compartment-statuses`

The inventory with each workload's current state, observed under one slot so two overviews never run at once. Shape to be
recorded from the Kotlin daemon in the conformance suite before it is implemented here.

## Not yet specified

Everything after step 1: `desktop-capabilities`, `desktop-snapshot`, `desktop-isolation`, `desktop-validate`, lifecycle
(`compartment-start`, `-stop`, `-pause`, `-resume`, `-metrics`, `-events`, `-console`, `-display`, `-capabilities`,
`-execution-current`), and create, define, delete and enroll. They are specified when their step starts.
