# rainbow-virt-daemon

The native runtime for Onii Rainbow's container and virtual machine daemon, shared by Lavender, Lilac and OniiDroid.
It replaces the Kotlin `rainbow-virtd` in `mytop-containers`, one operation at a time, behind the same socket protocol.

- Standard C (C11) is the default. Rust is for security-sensitive parts (image trust, parsing untrusted input, isolation checks).
- The plan, order of replacement and decisions are in [docs/native-runtime-spec.md](docs/native-runtime-spec.md).
- The public interface is checked in under `api/` and changes with the code that implements it.
- Builds and tests run in CI only (`.github/workflows/ci.yml`). Commit to `develop`; no pull requests.

Status: scaffold. Nothing here serves the daemon yet.
