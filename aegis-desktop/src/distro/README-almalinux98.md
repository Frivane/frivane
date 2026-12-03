# AlmaLinux 9.8 module

`almalinux98.rs` implements the std-only `Distro` contract in the coordination
handoff. It imports `Distro`, `PackageKind`, and `Step` from its parent module.
The shared core owns registration, execution, authentication, state, reboot
receipts, invitation handling and removal. No parallel core is shipped here.

`matches` selects exact `ID=almalinux` and `VERSION_ID=9.8`. It does not infer
the desktop environment from `os-release`: AlmaLinux installations can share
these identifiers. Workstation provenance must be proved by the installed guest
and official media receipt, not by this parser.

Commands follow release-set 11 `fixlc2.py:221-231,253-263`. Preparation removes
cloud-init with all repositories disabled, disables rpcbind, then asks the core
to reboot. A missing rpcbind unit can return nonzero: preserve that result for
review; this module does not suppress failures. The core must prove a new boot
before continuing. There is no reviewed AlmaLinux DEB initrd-policy backend;
`after_reboot_checks` is empty by design, matching B-02's RPM branch. This is
not a boot-protection receipt. Ordinary installation must still run the
installer's boot and host admission and preserve every refusal.

Client installation accepts a core-validated absolute path to the authenticated
RPM as one argv operand after `--`. The filename is pinned to set 11; unsupported
architectures return an empty filename, which the core must reject before any
command. Version/SELinux queries collect diagnostics, not admission proofs.
Do not treat successful `semodule --list-modules=full` as proof that the AEGIS
module was installed. RPM scriptlets own policy installation. Laboratory CA,
probe services, network addresses and release fetching are absent.

The common read-only preview is currently a blocker: `install.sh:6524-6530`
returns exit 2 on RPM initrds before RPM database inspection. It is not an
AlmaLinux Desktop observation, nor a reason to skip preview and redeem an
invitation. The shared `aegis-desktop/` crate now registers this module and uses RPM
removal for the dependent desktop package. The original client purge retains
its guarded RPM cleanup. Read-only assessment refusal still stops enrollment.

The common systemd-run installation must write stdout/stderr under `/var/log`,
not `/root` (B-02 `fixlc2.py:275-283`, SELinux 209/STDOUT). Do not copy that
laboratory runner into the distro module. Use the client's normal RPM purge,
never `dnf remove` as a substitute for guarded cleanup.

Tests in `almalinux98_tests.rs` cover identity ambiguity, exact release and
artifact selection, argv isolation, command ordering, reboot boundary, bounded
steps, SELinux diagnostics and typed refusal text. The tests now compile in the shared workspace crate. Package names cover
x86_64 and aarch64; installed acceptance for each architecture is separate.
