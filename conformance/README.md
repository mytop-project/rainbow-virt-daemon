# Conformance with the Kotlin daemon

The native daemon replaces the Kotlin `rainbow-virtd` (in `mytop-containers/container-agent`). Clients must not
notice the switch, so the native daemon is held to the Kotlin daemon's own replies (tracker #1037, jobs J4a to J4e).

The Kotlin daemon is frozen at `mytop-containers` `c3e9cea` (2026-12-31). That commit includes the host stack report
(`d5de66c` and the three commits after it). New daemon work goes only into this repository.

## What is here

- `requests.json`: the requests, in order. They cover every operation the Kotlin daemon answers on its socket:
  hello and info, the inventory, host and provider reports, per-workload reads, the desktop API, plans for CPU and
  memory changes, the error replies, the legacy single-container verbs, and a lifecycle run of a container and a VM.
  `scripts/conformance.py` adds every combination of `resource-policy-preview`, since it is a pure function.
- `setup-fixture.sh` and `vm.xml`: the workloads the requests talk about, made on a disposable CI runner.
- `kotlin-c3e9cea.json`: the recording. Values that differ between runners (UUIDs, container IDs, execution IDs,
  the home and runtime directories) are stored as `{NAME}`.

## Compare modes

- `exact`: the same reply after normalization, minus any keys the request lists under `ignore`.
- `shape`: the same keys and value types. Used for reports that describe the runner itself (host capabilities,
  providers, libvirt capabilities, cgroup readings) and for previews whose contents change every run.
- `closed`: the daemon closes the connection without a reply (an oversized request).

## Recording and checking

`.github/workflows/record-kotlin.yml` builds the Kotlin daemon at the frozen commit, makes the workloads, records,
then replays the same requests against the same daemon. That second pass must compare as the same throughout, which
shows the recording is stable before it is used against the native daemon. The recording is uploaded as an artifact
and checked in here.

`conformance/ported.txt` lists the requests the native daemon answers so far, by name prefix; the `conformance` job in
CI compares those on every push. Each porting job adds its own. When J4e lands every request
is compared, and the Kotlin daemon is removed.

## Not on the socket

These Kotlin verbs run in the command-line client, not in the daemon, so they have no socket replies to record. The
native daemon gains them as socket operations (J4c and J4d), with the replies designed on #1037:
`vm-define`, `vm-delete`, `container-delete`, `enroll`, `unenroll`, `set-requirements`, `discover`, `check-inventory`,
`integrated-create`, `integrated-quadlet`, `integrated-adopt`, `distrobox-create`, `compose-enroll`, `compose-projects`,
`snapshot-create`, `snapshot-list`, `snapshot-delete`, `snapshot-revert`, `image-trust`, `docker-context`,
`podman-socket`, `docker-compat`, `compartment-metrics` and `compartment-events`.

## What the recording shows

The native daemon copies these replies as they are, so the switch changes nothing for clients. Changing any of them
later is a protocol change, designed on #1037 like any other.

- Force-stop is accepted only with an execution ID. Without one the reply is the generic "Expected compartment-start,
  compartment-inspect, compartment-stop, compartment-pause, or compartment-resume", which doesn't mention force-stop.
- Stopping a paused container fails with Podman's exit code 125. The desktop snapshot offers only Resume for a
  paused workload, which matches.
- An unknown command gets the legacy "Expected start, inspect, or stop".
- A memory plan for a container with no memory limit is refused (`EXECUTION_OR_FINITE_LIMITS_UNVERIFIED`).
- A graceful VM stop is not recorded: the fixture VM has no guest to answer ACPI. J4d adds a small guest image for it.
