# Dedicated Linux x64 runner workspace guard

This source is for the dedicated `aegis-linux-x64-linux-builder` guest only. Install
`guard.py` as root-owned mode 0755 at
`/usr/local/libexec/aegis-runner-workspace-guard.py`; install `hook.sh` as
root-owned mode 0755 at `/usr/local/libexec/aegis-runner-workspace-hook.sh`.
Create `/var/lib/aegis-runner-workspace-quarantine` as root:root 0700. A
sudoers rule may allow the `runner` account exactly
`/usr/local/libexec/aegis-runner-workspace-guard.py` with no arguments.
Set in the runner application `.env`:
`ACTIONS_RUNNER_HOOK_JOB_STARTED=/usr/local/libexec/aegis-runner-workspace-hook.sh`
and restart only the dedicated runner service after its active job finishes.
GitHub runs the hook synchronously before checkout; the hook fails the job if
its guard refuses. Test source with
`python3 -I -B scripts/qa/runner-workspace-guard/test_guard.py` and
`python3 -I -B scripts/qa/runner-workspace-guard/test_pinned_powershell.py`.

For the initial manual repair, first verify that GitHub reports the runner
online and idle, then stop only the guest runner service while invoking the
guard. This excludes a concurrent runner-account writer during the inspected
rename. Normal pre-job invocations are serialized by the runner hook.

The guard retains a broken checkout by one same-filesystem rename into the
private quarantine. It writes metadata-only exclusive intent and completion
receipts. Never automatically delete retained directories. The operator must
review them and manage capacity separately.

Cargo creates internal hard-linked aliases in `target/`. The guard admits them
only when its bounded scan observes every name reported by the inode link
count; any link with a name outside the workspace still fails closed before a
rename.

The Authenticode refusal contracts require a real PowerShell runtime even in
the Linux job. The dedicated runner pins the official PowerShell 7.7.0 x64
archive by size and SHA-256 in `install_pinned_powershell.py`. Download the
constant `ASSET_URL` to a root-readable local file, independently compare its
SHA-256 with `ASSET_SHA256`, then, while the runner is idle, install with:

```
sudo /usr/bin/python3 -I /usr/local/libexec/aegis-install-pinned-powershell.py \
  --archive /path/to/powershell-7.7.0-linux-x64.tar.gz
```

Install the committed installer itself root-owned mode 0755 at the exact
`/usr/local/libexec` path first. The installer permits only regular files and
directories, verifies the complete archive before extraction, installs into an
immutable versioned directory, and refuses to replace an unrelated `pwsh`.
`verify_pinned_powershell.py` is run after checkout on every self-hosted Rust
job; therefore an absent, changed or non-executable runtime fails before the
long test sequence.
