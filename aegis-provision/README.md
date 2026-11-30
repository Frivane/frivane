# aegis-provision

The Own Server installer runs on the administrator's device. It accepts SSH credentials for a VPS, checks the host fingerprint and system prerequisites, selects a signed package for its architecture, and requests a device invitation. The same crate exposes a CLI, a Rust library and an FFI for platform apps.

| If you are changing… | Start here |
| --- | --- |
| Which hosts can be installed or updated | [Read-only preflight and plan](src/preflight.rs) |
| How the remote install progresses or resumes | [Install orchestration](src/install.rs) · [Installer shipped inside the signed package](installer/install-own-server.py) |
| How a device receives its own identity | [Local enrollment](src/enroll.rs) · [End-user flow](../docs/users/self-hosted.md) |
| What the app or CLI can call | [Rust interface](src/lib.rs) · [FFI](src/ffi.rs) · [CLI](src/main.rs) |

The SSH fingerprint authenticates the VPS. The [package policy](../aegis-own-server-policy/README.md) authenticates the software to install. A successful SSH login satisfies only the first connection's access requirements. Preserve the distinction between a remote installation that committed and an invitation that failed to reach the device; the latter can require a new invitation.

From the workspace root, use `cargo test --locked -p aegis-provision --lib` for crate tests. A full install check also needs a fresh supported VPS, a trusted package, and a client that redeems its invitation and carries traffic.
