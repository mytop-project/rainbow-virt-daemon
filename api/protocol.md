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
- A reply is at most 16 KiB, except `compartment-statuses` (32 KiB). A request longer than 224 bytes gets no reply: the
  daemon closes the connection, as the Kotlin daemon did.
- Timeouts: reading the request and writing the reply each give up after 2 seconds. A slow operation names its own limit.

## Framed mode (protocol 3, native runtime only)

A connection whose first four bytes are `00 52 56 33` (`\0RV3`) is in framed mode for its whole life. After the preamble
each request is a frame: a 4-byte big-endian body length, a 4-byte big-endian request id chosen by the client, then the
body. The body is one command in the same words as a line request (`hello`, `provider-capabilities`, ...), UTF-8, with
no control characters, at most 262144 bytes. Each reply is a frame with the same id and a JSON body of at most 4 MiB.

- Any number of requests per connection. They are answered one at a time, in order; the daemon reads the next frame only
  after the previous reply is sent, so a client that does not read cannot make the daemon buffer without limit.
- A reply body is the same JSON object the line protocol returns for that command, except errors, which carry a stable
  code: `{"error": {"code": "<CODE>", "reason": "<plain sentence>"}}`. Codes: `INVALID_REQUEST` (body not a valid command
  line), `PERMISSION_DENIED` (this caller may not run it), `UNSUPPORTED_OPERATION` (allowed, not implemented here),
  `REQUEST_TOO_LARGE` (the length field is over the limit; the daemon answers with that id and closes the connection),
  `REPLY_TOO_LARGE`.
- Timing: a frame has to arrive within 2 seconds of the last byte received; between frames a connection may stay idle
  for 300 seconds.
- A first byte of NUL that does not start the preamble is an invalid line request.
- Line requests (protocols 1 and 2) are unchanged and still one per connection. `@proto=3` on a line is refused: protocol 3
  exists only as framed mode. `hello` reports `framedProtocol` and the `limits` (`lineRequest`, `frameRequest`,
  `frameReply`).

## Connections, activation and trust (native runtime)

- Many connections are served at once in one poll loop (at most 64 at a time; more wait in the listen backlog). A peer that
  stops half way through a request is dropped after 2 seconds and never holds up anyone else.
- `--socket-activated` serves the one listening socket systemd passes (`LISTEN_PID`, `LISTEN_FDS=1`, descriptor 3) and never
  removes its path; `--idle-exit SECONDS` exits after that long with no connection. `--listen PATH` creates the socket
  itself (mode 0600).
- The trust list is read once at start from `--trust FILE` (default `/usr/share/rainbow-virt-daemon/trust.conf`). One rule
  per line: `shell EXECUTABLE CGROUP_PREFIX`; `%U` in the prefix stands for the caller's own user ID. The package trusts
  `/usr/bin/rainbow-environment-manager` in `app.slice/rainbow-environment-manager.scope` of the user's own manager. The file must be a regular file owned by root and writable by nobody else;
  a missing file trusts nobody, and a file that is unsafe or has any malformed line is ignored whole (fail closed).
- A caller matches a rule only when its executable is exactly the rule's, its cgroup is the rule's scope or below it, and
  it is not dumpable (the program called `prctl(PR_SET_DUMPABLE, 0)`, so other programs of the same user cannot attach to
  it or read its memory). The daemon reads this from the system (root ownership of `/proc/PID/stat`), never from the
  request.
- A daemon running as the user cannot read the program of a caller that is not dumpable. The identity helper
  `rainbow-virtd-identity` (tracker #1037, J4f) reads it instead: a socket-activated system service
  (`rainbow-virtd-identity.socket`, `/run/rainbow-virtd-identity.sock`) running as a dynamic user with only
  `CAP_SYS_PTRACE`. The daemon passes it the caller's connection (`SCM_RIGHTS`, with one byte); the helper answers
  `ok D\nEXE\nCGROUP\n` (D is 1 for a caller that is not dumpable) or `no REASON\n`, only about callers of the asking
  user, reads `/proc` and nothing else, and logs every answer. The daemon uses the socket only when root made it (a
  root-owned socket in a root-owned folder nobody else can write); without it, it reads what it can itself and such callers
  stay read only. `--identity-socket PATH` and `--no-identity-helper` are for tests. When J23 moves the daemon into the
  system service, the daemon reads these facts itself.

## Protocol versions

- A request may begin with `@proto=N ` (N is 1 or 2; the current maximum is 2). Without it the client is protocol 1 and
  must never be sent a kind or field it does not know, because it may decode strictly.
- Protocol 2 adds the `INTEGRATED_CONTAINER` kind and the `group` field on a compartment. A protocol 1 client does not see
  integrated containers at all, and a protocol 1 reply omits `group`. A hidden compartment answers as an unknown ID.
- A malformed `@proto=` prefix, an unsupported number, or a declaration with no command after it is answered
  `{"type":"invalid","reason":"Malformed client declaration"}`. A line without a declaration is always a command; an
  empty or unknown one is answered `{"type":"invalid","reason":"Expected start, inspect, or stop"}`, the Kotlin daemon's
  reply from before compartments existed. A program that is not on the trust list gets the permission error instead.

## Errors

A failed request is `{"error": "<plain sentence>"}`, a one-key object. A client treats exactly that shape as an error.
Replies that describe a refusal of a specific operation (for example a rejected create) use their own `type` and are not
this shape.

## Discriminators

Sealed replies carry a `"type"` field naming the variant. The native runtime emits the same names and the same field names,
and does not add fields that a protocol 1 client would reject.

## The Kotlin daemon's requests (tracker #1037, J4b to J4d)

The native daemon answers every request the Kotlin `rainbow-virtd` answered, with the same replies, so clients do not
notice the switch. `conformance/kotlin-c3e9cea.json` is the reference: replies recorded from the frozen Kotlin daemon.
`conformance/ported.txt` lists the requests answered so far; CI compares those on every push. A request not ported yet
gets `{"error": "This command is not available in the native runtime yet."}`. The native operations below (`hello`,
`libvirt-connections`, `subscribe`, jobs and the audit log) are looked up first.

Programs that are not on the trust list may send every Kotlin request that only reads, as they could before. Requests
that change a workload need a trusted caller.

### The Kotlin command-line verbs (J4c step 4)

The Kotlin client ran these verbs in its own process. The native daemon answers them as operations, so the trust check
and the audit log cover them; only trusted callers may send them. A request is the verb, then one space and the
command-line arguments that followed it as a JSON array of strings, for example
`enroll ["box","My box","ROOTLESS_PODMAN","<64-hex container ID>","--require","MEDIATED_FILES"]`. A verb with no
arguments may be sent alone. Line requests are limited to 224 bytes, so a long name or path needs framed mode.

The reply is the JSON the Kotlin client printed as its last line, or `{"type":"failed","reason":"..."}` carrying the
message the Kotlin client gave.

| Verb | Arguments | Reply |
| --- | --- | --- |
| `enroll` | ID NAME BACKEND INSTANCE [`--require` GUARANTEE]... | `{"compartmentId","instanceId","restartRequired":true}` |
| `unenroll` | ID BACKEND INSTANCE | the same |
| `set-requirements` | ID BACKEND INSTANCE, then [`--require` G]... or `--add` G or `--remove` G | the same |
| `check-inventory` | none | `{"type":"valid","compartments":N}` (the Kotlin client printed this as a sentence) |
| `discover` | BACKEND | `{"backend","workloads":[{"instanceId","name","enrolledCompartmentId","manager"}],"truncated"}` |
| `container-delete` | ID BACKEND INSTANCE | `type` ends in `ContainerDeleteReply.Deleted` (`compartmentId`, `containerId`, `notes`), `.Refused` (`reasons`) or `.Failed` (`reason`, `removed`) |
| `image-trust` | IMAGE | `{"reference","verdict","matchedScope","detail"}` |
| `integrated-create` | SPEC COMPARTMENT_ID | `type` ends in `IntegratedCreateReply.Created` (`compartmentId`, `containerId`, `shares`, `notes`), `.Refused` (`reasons`) or `.Failed` (`reason`) |
| `integrated-quadlet` | SPEC [`--install`] | `QuadletReply.Rendered` (`unit`), `.Installed` (`unitPath`, `startCommand`, `adoptCommand`) or `.Refused` (`reasons`) |
| `integrated-adopt` | NAME COMPARTMENT_ID | as `integrated-create` |
| `distrobox-create` | SPEC COMPARTMENT_ID | as `integrated-create` |
| `compose-projects` | none | `{"type":"projects","projects":[{"name","services":[{"service","containerIds","dependsOn"}],"startOrder","problems"}]}` or `unavailable` |
| `compose-enroll` | PROJECT [`--dry-run`] | `{"group","enroll":[compartments],"alreadyEnrolled","problems"}` |
| `docker-compat` | none | `{"sockets":[{"path","provider","present","detail"}],"dockerCliPresent","composePresent","preferredSocket","steps"}` |
| `docker-context` | `install` [NAME] | `ContextInstallReply.Installed` / `.AlreadyInstalled` (`path`, `name`, `useCommand`) or `.Refused` (`reason`) |
| `podman-socket` | `status` or `enable` | `{"enabled","active"}` (each true, false or null) |
| `snapshot-create`, `snapshot-list`, `snapshot-delete` | COMPARTMENT_ID [NAME] | `SnapshotReply.Created`, `.Listed`, `.Done`, `.Refused` or `.Failed`: committed Podman images for a container, libvirt internal snapshots for a VM |
| `snapshot-revert` | COMPARTMENT_ID NAME `--confirm` | `SnapshotReply.Done`, `.Refused` or `.Failed`; a VM only |
| `vm-define` | SPEC | `{"type":"defined","uuid","createdDisks","notes"}`, `refused` (`reasons`) or `failed` (`reason`) |
| `vm-delete` | ID UUID [`--delete-disks`] | `type` ends in `VmDeleteReply.Deleted` (`compartmentId`, `uuid`, `deletedDisks`, `keptDisks`), `.Refused` (`reasons`) or `.Failed` (`reason`, `removed`) |
| `compartment-metrics` | none | `MetricsReply.Metrics` (`readings`, `unavailable`) |
| `compartment-events` | [SECONDS] | `MetricsReply.Events` (`events`, `notes`) or `.Failed` |

A SPEC argument is the path of a regular file of at most 64 KiB owned by the user in
`$XDG_RUNTIME_DIR/rainbow-virtd/specs/`. Reply `type` values that name Kotlin classes are copied as the Kotlin client
printed them. With no `WAYLAND_DISPLAY` in its environment, the daemon shares the runtime folder's one `wayland-N` socket
for `display`, and refuses display sharing when there are several.

`rainbow-virtd-client [--socket PATH] VERB [ARGUMENT]...` sends these verbs (and any other request) in framed mode and
prints the reply, with the Kotlin client's exit codes. J4e installs it as `rainbow-virtd`.

`vm-define` checks a VmSpec against the daemon's own `host-capabilities` report and the libvirt report for the spec's
connection, creates new images with `qemu-img`, writes a generated cloud-init seed (xorriso, genisoimage or mkisofs),
and defines a stopped domain through the libvirt C API. The home folder is the daemon user's own, never a path from the
spec. `vm-delete` undefines a stopped, enrolled VM with its NVRAM, managed save and snapshot metadata, takes it out of
the list, and deletes only disk files inside `$XDG_DATA_HOME/lavender-containers/disks` when asked. Each is run once
per request: its reply is never recomputed to fit a buffer.

`compartment-display` and `compartment-console` capture through the libvirt C API (a screenshot of screen zero, up to
three seconds of the serial console in safe mode), bound to the VM's activation. A line reply may reach 16 MiB for an
8 MiB preview; in framed mode a preview that does not fit the 4 MiB frame is refused.

The inventory edits write the file the way the Kotlin client did: under `.<file>.lock` (a POSIX record lock), through
an owner-only temporary file and an atomic rename, at most 8 KiB, with the same directory checks. The daemon's own copy
changes on `reload-inventory`, as before.

## Operations in replacement step 1 (read only)

### `daemon-capabilities`

Request: `daemon-capabilities`. Reply: `{"protocol": 2, "compartmentKinds": ["ROOTLESS_PODMAN", "LIBVIRT_QEMU_SESSION", "LIBVIRT_QEMU_SYSTEM", "INTEGRATED_CONTAINER"]}`.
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

## Native discovery extensions (schemaVersion 1)

Both commands take no arguments and work with either line version. A legacy daemon
may return an error. In that case assume no additional capabilities.

- `hello` reports the maximum `protocol`, `callerClass` (unknown or shell), and
  `operations`, an unordered list of implemented command names permitted to this
  peer. Each connection gets a fresh policy check. No client-supplied class is accepted.
  The packaged trust list is empty, so today all socket clients are unknown.
- `errorCodes` in hello maps stable keys to the exact legacy error strings. Match
  the single `error` value by equality against this dictionary. INVALID_REQUEST
  covers framing, read and parse failures, PERMISSION_DENIED takes precedence
  over implementation checks, and UNSUPPORTED_OPERATION means no handler matched
  an allowed request. Treat unmatched errors as failures. No extra fields are
  added to legacy errors.
- `provider-capabilities` returns `schemaVersion` and an unordered `providers`
  array. Each unique `id` identifies a backend and scope. `isolationModel` describes
  architecture only (shared-kernel, host-integrated, guest-vm or unspecified).
  No isolation guarantee or host probe is implied. `availability` is unsupported
  for all current entries because the native daemon lacks adapters. `status`
  means status query support and `actions` lists callable action names. Both
  are disabled today. Treat unknown values as unavailable. The legacy kind
  list remains a vocabulary and does not indicate runtime support.

## libvirt connections and events (native runtime, job J2 of tracker #1037)

The daemon holds one libvirt connection per URI open through libvirt's C API, with keep-alive (5 s, 3 misses) and
reconnect with back-off (1 s doubling to 60 s). `--libvirt URI` names them (repeatable, at most 4; `qemu:///session` when
none is given; `qemu:///system` and libvirt's in-process `test:///default` are the other URIs allowed; remote URIs come
with job J14). `--no-libvirt` opens none.

### `libvirt-connections`

Read only, any caller. Reply: `{"connections": [{"uri", "state", "libraryVersion", "hypervisorVersion", "reason"}]}`.
`state` is `connecting`, `connected` or `disconnected`; versions are libvirt's numbers (major * 1000000 + minor * 1000 +
release) and 0 when not connected; `reason` says in plain words why a connection is not up, and is empty when it is.

### `subscribe [SINCE]` (framed mode only)

Read only, any caller. Reply `{"subscribed": true, "cursor": N}` with N the newest event number. From then on every new
event arrives as a frame with **request id 0** (so clients must not use id 0 for requests; a request with id 0 is
`INVALID_REQUEST`). With `SINCE`, the events after that number are sent first. A subscriber that falls more than 1024
events behind, or names a `SINCE` that has left the journal, gets `{"event": "reset", "seq": N}` and must re-read the
state it shows. A subscribed connection has no idle limit. On a line request `subscribe` answers
`{"error": "Subscriptions need the framed protocol (protocol 3)."}`.

Events (one JSON object per frame):

- `{"event": "connection", "seq", "connection", "state": "connected"|"disconnected", "reason"}`
- `{"event": "domain-lifecycle", "seq", "connection", "uuid", "name", "state", "detail"}`, `state` one of `defined`,
  `undefined`, `started`, `suspended`, `resumed`, `stopped`, `shutdown`, `pmsuspended`, `crashed`, `other`; `detail` is
  libvirt's numeric detail for that state.
- `{"event": "domain-reboot", "seq", "connection", "uuid", "name", "state": "", "detail": 0}`
- `{"event": "device-added" | "device-removed", ..., "device": "<alias>"}`: trusted (shell) callers only.

Which environments a caller sees will narrow to the enrolled ones when the inventory moves to this daemon (job J4b);
until then every domain on the open connections is reported.

## Jobs and the audit log (native runtime, job J3 of tracker #1037)

Both are for trusted (shell) callers only; any other caller is refused (`PERMISSION_DENIED`).

### Jobs

Anything that takes longer than a moment runs as a job the daemon owns, so it outlives the program that asked for it.

- `jobs`: `{"jobs": [JOB, ...]}`, newest first. `job-get ID`: one `JOB`. `job-cancel ID`: `{"cancelAsked": true, "job": ID}`,
  or an error when there is no such running job or it cannot be stopped safely; the job then reports its own end.
- `JOB` is `{"id", "title", "target", "state", "progress", "step", "cancellable", "cancelAsked", "started", "updated",
  "reason", "result"}`. `state` is `running`, `succeeded`, `failed` or `cancelled`; `progress` 0 to 100 or -1 when it
  cannot be measured; `started` and `updated` are Unix seconds; `result` a JSON object or null.
- Every change is pushed to subscribers as `{"event": "job", "seq", "job", "title", "target", "state", "progress", "step",
  "reason"}` (trusted subscribers only). At most 64 jobs are kept; finished ones are forgotten oldest first. Jobs live in
  memory, so a daemon restart forgets finished ones.

### Audit log

One JSON line per policy decision in `--audit FILE` (default `$XDG_STATE_HOME/rainbow-virtd/audit.log`, else
`~/.local/state/rainbow-virtd/audit.log`; owner-only, refused when anyone else can read or write it):

`{"seq", "time", "decision", "uid", "pid", "class", "exe", "command", "prev", "hash"}`, where `command` is the first word of
the request, `prev` the previous record's hash and `hash` the SHA-256 of the record up to (not including) `,"hash"`. The
first record of a new log has a `prev` of 64 zeros. Past 16 MiB the file becomes `FILE.1` (one kept) and the chain goes on.
A log whose last record does not verify at start is kept as `FILE.broken` and a new chain begins with a
`{"event": "chain-restart", "reason"}` record.

- `audit [SINCE [LIMIT]]`: `{"records": [RECORD, ...], "next": N}`, records numbered above SINCE, at most LIMIT (1 to
  1000, default 100). Continue with `audit N`.
- `audit-verify`: `{"ok": true, "records": N}` or `{"ok": false, "records": N, "brokenAt": SEQ, "reason": "..."}`.
