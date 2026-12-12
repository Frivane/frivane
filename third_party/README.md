# Vendored dependencies

[h2](h2/README.md) is an upstream HTTP/2 crate patched through the root
`[patch.crates-io]`. [AEGIS-PATCH.md](h2/AEGIS-PATCH.md) records the local
pseudo-header emission-order delta. Preserve upstream README, license, tests and
source layout; they are not AEGIS-authored directories needing new module READMEs.

`tungstenite` 0.24.0, `webrtc-util` 0.17.1, `rtc-dtls` 0.21.0, `rtc-ice`
0.21.0, `aws-lc-sys` 0.44.0 and `quinn-proto` 0.11.19 are path forks of
crates.io archives. Each `UPSTREAM.json` records the archive checksum and the
local patches named by `AEGIS-PATCH.md`. `aws-lc-sys` keeps the upstream
`LICENSE` files; the crate ships no separate NOTICE. Its patch is the Chrome
157 TCP signature GREASE prefix and the outer-ClientHello placement of client
custom extensions (see [aws-lc-sys/AEGIS-PATCH.md](aws-lc-sys/AEGIS-PATCH.md)).
`quinn-proto` keeps its upstream `LICENSE-MIT` and `LICENSE-APACHE`; its one
patch advertises Chrome 157's 65536 `max_datagram_frame_size` instead of the
`u16` clamp (see [quinn-proto/AEGIS-PATCH.md](quinn-proto/AEGIS-PATCH.md)). The published
`rtc-dtls` and `rtc-ice` archives contain no license file. Their `LICENSE-MIT`
and `LICENSE-APACHE` are the workspace-root texts from crate `rtc` 0.21.0 at
git `c8321cab79ae745aad973d62034ec84d301e893c`, the commit named by each
crate's `.cargo_vcs_info.json`. Their published `Cargo.lock` is not carried.

When updating upstream, reapply and inspect the documented patch, update the lockfile
and run `scripts/test-h2-pseudo-header-order-contract.sh` and
`scripts/audit-vendored-dependencies.sh` as appropriate. The latter checks the
vendored crates and can require
network advisory data. [The directory index](../docs/PROJECT-MAP.md)
catalogues all vendored subdirectories without modifying them.

Client Firefox: the unmodified ruzstd 0.9.1 and twox-hash 2.1.5 are kept in
the directories of the same names, with UPSTREAM.json, all upstream files and
the MIT texts. The first is the only new direct dependency for zstd, and the
second is its checksum verification. The server recipe does not include them.
License inventory: packaging/licenses/firefox-client.json; distribution record:
NOTICE.
