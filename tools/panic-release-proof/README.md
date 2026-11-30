# Release panic proof

This test executable checks a property the tunnel workers rely on during cleanup. It starts a guarded operation, raises an intentional panic inside it, and records whether the guard's destructor ran while the stack unwound. The caller expects both a caught panic and completed cleanup.

Run `bash scripts/test-release-panic-policy.sh` from the workspace root on a supported Unix host. The script builds the binary with the workspace release profile in a temporary directory and checks its exit status and output. Use it when changing the release panic strategy or the cleanup contract. [Test executable](src/main.rs) · [Test driver](../../scripts/test-release-panic-policy.sh)
