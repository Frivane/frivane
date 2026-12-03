# AEGIS Linux desktop

Rust desktop entry point using the system Zenity and pkexec. No additional
registry dependencies are introduced: all five dependencies are already in
the workspace lock. `LANG=ru_*` selects Russian; other locales use English.

The UI sends one fixed action to `/usr/libexec/aegis-desktop-helper`.
The helper accepts exactly one argument and no caller-supplied commands,
paths, environment overrides, backend or installation options. Import bytes
travel over stdin, are bounded and canonical-checked, and remain in root-only
storage. The device ID is constrained to the existing registry grammar.

The `distro` registry selects exact ID/VERSION_ID data from `/etc/os-release`:
Ubuntu 24.04, Ubuntu 26.04, Debian 13 and AlmaLinux 9.8. One crate owns all
four modules. Package names cover amd64/arm64 and x86_64/aarch64; this does not
qualify an unreviewed ARM boot profile. The original installer still decides
admission and can refuse Desktop images that differ from reviewed profiles.

Setup uses the documented B-02 sequence. A root journal binds the restart
barrier to the previous boot ID, the distribution and a digest of its plan.
Each successful command advances a saved cursor. Ubuntu 26.04 stops at both
reboots and resumes with verification after its second reboot. Debian first
requires a normal reboot after the package transaction, because native apply
requires dpkg/status to predate the running boot. Ubuntu cloud
preparation first checks the documented structured cloud-init status, accepting
exit 2 only for DEPRECATED diagnostics. Commands have bounded time/output. A temporary per-user autostart entry resumes
after login. The original installer performs its manifest, source, package,
host and boot admission; its refusal text is displayed without rewriting it.
The invitation is removed from root staging after successful redemption and
from the selected user file after checking its saved identity and digest.
An ambiguous redemption resumes the client's saved request without rereading
the invitation. An installer refusal retains the enrolled identity.

Connect/Disconnect use the existing service, including its boot admission
and fail-closed Stop semantics. The status view reports service state; it
does not independently certify tunnel coverage or external address.
Diagnostics export only explicit service state fields, never invitation or
identity bytes, command lines, arbitrary journal text or network addresses.

Removal retains byte-checked copies of the installed UI/helper with a fixed
recovery menu and action-specific polkit policy before normally removing the
dependent desktop package. The original reviewed client purge then runs with
its retained administrative release. A refusal preserves the recovery entry
for retry, including after reboot. Neither dpkg nor RPM dependency checks are forced and no
guard is cleared outside the original purge. This path needs installed guest
validation before release.

Build the normal release with `AEGIS_BUILD_DESKTOP=1` and the exact client DEB
and split manifest at revision `16410`. Desktop artifacts go into a separate
`desktop/` output directory; existing split manifests are unchanged. The Rust
build-only `aegis-desktop-package` tool validates architecture, exact dependency
version, the administrative release checksums, and its all-regular-files
roster before creating the DEB/RPM and SHA256 sidecar. Debian-specific dependencies
(nftables/libnftables1 >= 1.1.3) are not imposed on Ubuntu. The package includes legal
notices. The artifact SBOM generator recognizes both desktop ELF payloads;
the embedded administrative archive still needs its separate release SBOMs.

Headless installed acceptance commands:

```text
aegis-desktop --no-gui join
# Enter the invitation file path at the prompt.
aegis-desktop --no-gui reboot
aegis-desktop --no-gui resume
aegis-desktop --no-gui status
aegis-desktop --no-gui disconnect
aegis-desktop --no-gui connect
aegis-desktop --no-gui diagnostics /path/to/new-diagnostics.txt
aegis-desktop --no-gui uninstall
```

`join` stops at `await_reboot`; a same-boot `resume` cannot advance past it.
Headless mode still uses the real helper and polkit authorization, with no
fake networking or installer-result shortcuts. Refused/incomplete installation
is never reported as successful. A collected transient-unit result after an
interrupted installation is conservatively refused, retaining the identity
for the documented recovery procedure.


The RPM hook in `scripts/build-rpm-packages.sh` accepts
`AEGIS_DESKTOP_ADMIN_RELEASE_DIR` for the complete administrative release and
`AEGIS_BUILD_DESKTOP=1`. It uses the exact generated EL9 client RPM. Build RPMs
on EL9 for each architecture; a host build for macOS is not a Linux artifact.
`aegis-desktop-package` accepts `--distro ubuntu2404|ubuntu2604|debian13|almalinux98`.
All runtime payload and metadata generation remain in this crate.

See [delivery](packaging/README.md) for unsigned preparation and the loader.
Installed acceptance on all four Desktop editions remains required before release.
The existing RPM read-only assessment refuses before redemption; this integration
does not treat that refusal as admission or skip it.
