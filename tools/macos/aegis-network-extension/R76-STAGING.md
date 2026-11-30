# R76 unsigned ObserveHelper / ObserveChild staging

This source adds two **inert** binary roles to the existing unsigned AEGIS
assembly. `aegis-ne-observe-helper` is a C executable that exits 2 without
registering a Mach service. `aegis-ne-observe-child` is a Rust executable that
checks its own `dev.aegis.macos.ObserveChild` Team/App Group role and held input
generation, then exits 2 even if that check succeeds. Neither emits Ready,
opens Store, starts H2, reads packet flow or changes routes. At R76 `FACTORY`
was absent from the provider; since B-06 S07 the provider source registers the
composite session factory, so the staged manifest no longer carries a
`factory_registered` field (the assembler cannot observe it in the bytes).

The assembler accepts `--helper-binary` and `--child-binary` only together,
and only with Team `ABCDE12345`, host `dev.aegis.macos`, provider
`dev.aegis.macos.PacketTunnel` and App Group
`group.ABCDE12345.dev.aegis.macos`. It places the two background bundles in
`AEGIS.app/Contents/Library/Helpers/`. The output contains review-only
`helper.entitlements`, `child.entitlements`, and `profiles-expected.json` with
exact expected `Contents/embedded.provisionprofile` locations. No profile is
created, copied or embedded. `assembly.json` remains explicit about unsigned,
uninstalled, no XPC registration and no Ready; it makes no FACTORY claim.

`build-observe-helper.sh` requires a fresh absolute output path. The child is
the Cargo `aegis-ne-observe-child` bin under the Apple feature. Native binary
hashes in `assembly.json` bind the exact bytes copied into the bundles. Layout
tests use deliberately non-executable Mach-O-header fixtures; they do not
prove a signed, launchable, provisioned or installed product.

**Next boundary:** obtain approved helper and child App IDs/profiles with the
App Group grant and verify the actual signed entitlements/code requirements
against these fixed roles before any launch registration. Add the authenticated
helper-child protocol, child-owned Store/H2/ACK/packet lifecycle and real
physical-reap stop acknowledgement before connecting to the provider. This
R76 source must not be treated as installed acceptance or beta exit.

The inert helper/child do not own the provider Mach service. That name lives
in the PacketTunnel system extension's `NetworkExtension.NEMachServiceName`
and is bound to both host/provider App Groups; see the README's B-06/E Mach
service packaging and installed no-reboot acceptance checklist. Product
assembly still excludes these diagnostic roles. The assembler's new checks
do not grant entitlements or establish launchd registration.
