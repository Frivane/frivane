# Ubuntu 26.04 module integration

`ubuntu2604.rs` implements the coordinator's `Distro`, `PackageKind`, and `Step`
types from `super`. It adds no crate dependencies and does not execute commands.
`matches` selects exact `ID=ubuntu` / `VERSION_ID=26.04`; it does not establish
Desktop edition, architecture, or boot-policy admission. Confirm the installed
Desktop packages/session independently. Only x86_64 release-set11 is in scope.
An empty `client_package_file` is an unsupported-architecture refusal.

The helper must authenticate the administrative release and matching client
package, then execute argument vectors directly with closed stdin. Paths come
from its trusted root store, never from an arbitrary UI command. Preserve the
exit code and diagnostic of every command, including unknown refusal codes.
The explanation table supplements the original diagnostic; it does not replace
it or treat any refusal as success. `dpkg` dependency errors stop installation.

Sequence, from B-02 `fixlc2.py` prep(u26)/apply_policy and the Linux install guide:

1. Before starting, review cloud-init completion if it is present, following
   `docs/users/linux/install.md` (including the JSON conditions for exit 2).
   This requires an explicit core preflight; a successful `status --wait` alone
   does not prove the JSON conditions. The current Distro API has no structured
   output validator. Do not proceed past an unreviewed cloud-init result.
2. Execute `prepare_steps` through marker creation. Existing marker or dangling
   link refuses before modification. Disable the update timers through boot
   verification and while full-wide is installed.
3. Persist the next cursor and boot ID; require a normal reboot with a different
   boot ID before starting `after_reboot_checks`.
4. Execute prepare-cloud, ordinary dracut rebuild, detect, and apply-dracut.
   The apply step also has `needs_reboot_after=true`. Persist its next cursor
   and require another changed boot ID. **Do not recreate the vector at index 0**
   or run verify in the old boot.
5. Resume at verify-boot; only on success install the exact client DEB. Core
   then owns assess-only, device prepare/inspect/redeem and full-wide install,
   including its systemd-run completion check, connection and uninstall.

Preparation is explicit opt-in. It does not pin/downgrade packages, add boot
exceptions, remove foreign firewall policy or substitute classic for dracut.
An ordinary Desktop initrd may differ from the reviewed Cloud Image; keep that
refusal and its source location. Installed Desktop acceptance is separate from
module tests. The test module is included under `cfg(test)` by the implementation.

## Integration

The shared crate now lives at `aegis-desktop/`. Its registry imports this module,
the core checks cloud-init JSON before the first command, and a plan-bound
persisted cursor handles both reboots. Tests execute in the real workspace crate.
Architecture names include arm64 packages; boot admission remains with the
original policy. A package build is not installed Desktop acceptance.
