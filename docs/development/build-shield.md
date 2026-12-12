# Building with Aegis-Shield (LLVM / obfuscation)

Full **Control Flow Flattening** and other LLVM passes are **not part of** a regular `cargo build`: they are a separate CI stage or a local `clang` plus proprietary plugins.

Important:
- this document is about the **optional release-hardening path**, not about the project's current mandatory build/runtime baseline
- the presence of `shield/*` in the repository does not mean that the full LLVM/encrypted-Lua target state is already implemented in the open-source runtime

## Recommended flow

1. Build the artifact with `cargo build --release` without obfuscation (reproducibility, debugging).
2. Pass the binary through the chosen LLVM obfuscator (or a commercial pipeline), **keeping** compatibility with the target glibc/macOS.
3. Sign the release (codesign / gpg) separately from development.

## Environment variables (runtime Shield)

| Variable | Purpose |
|------------|------------|
| `AEGIS_SHIELD=0` | Skip the sentinel in a debug build only; a release build ignores the bypass, logs a warning and continues the check |
| `AEGIS_STATE_KEY` | 64 hex characters: the encryption key of the state file |
| `AEGIS_STRING_KEY` / `AEGIS_ENCRYPTED_BLOB` | XOR decoding of auxiliary data |
| `AEGIS_OPAQUE_SECRET` | Secret for the 0xFAC7 extension in ClientHello |

The current client calls the sentinel with `exit_if_debugger = false`:
detecting a debugger or a VM only logs a warning. The name `sleep_if_vm` does
not mean that this path delays execution. The API itself can terminate the
process if other calling code explicitly passes `exit_if_debugger = true`; this
is not the current client's behavior. The sentinel does not protect against an
administrator, a local malicious process or a disk copy. XOR string decoding is
obfuscation, not cryptographic encryption or key protection.

## Lua

Build with the interpreter: `cargo build -p aegis-core --features lua` and, if needed, `-p aegis-client --features lua` (forward the feature in `aegis-client/Cargo.toml`).
