# rtc-ice 0.21.0, vendored for Chrome 157 ICE Binding requests

Upstream crate checksum `4f437cc58721fdb3f0a2ab8b90660d3c19ea2817bc4e2117b2d80f3f6cfba5f3`.
The published `Cargo.lock` is not carried.

## The delta

* Binding requests use Chrome's attribute order. Controlling checks carry
  `USERNAME`, `GOOG-NETWORK-INFO` (`0xC057`, value `00 01 00 00`),
  `ICE-CONTROLLING`, `USE-CANDIDATE`, `PRIORITY`, `MESSAGE-INTEGRITY`,
  `FINGERPRINT`. Controlled checks omit `USE-CANDIDATE` and send
  `ICE-CONTROLLED`. The network-info value is the captured network id 1,
  cost 0.
* The consent interval defaults to 2.5 seconds. Chrome's controlled peer
  sent at 2.5 seconds; the controlling peer measured 2.66 seconds.
* ice-ufrag is 4 characters and ice-pwd is 24. Chrome's USERNAME was
  `remote-ufrag:local-ufrag` with the Chrome half 4 bytes long. The alphabet
  is RFC 5245 `ice-char`.

## Why

Those values are fixed in this crate. `SettingEngine` can set a password and
a keepalive, and cannot add `GOOG-NETWORK-INFO` or move `USE-CANDIDATE`.

## Custody

`UPSTREAM.json` records crate `rtc-ice` 0.21.0 and archive SHA-256
`4f437cc58721fdb3f0a2ab8b90660d3c19ea2817bc4e2117b2d80f3f6cfba5f3`.
That is the SHA-256 of the local `rtc-ice-0.21.0.crate`, and it matches
the crates.io index cache. One reverse patch is recorded per changed file:

* `AEGIS-PATCH-1.diff` — `Cargo.toml`
* `AEGIS-PATCH-2.diff` — `src/agent/agent_config.rs`
* `AEGIS-PATCH-3.diff` — `src/agent/agent_selector.rs`
* `AEGIS-PATCH-4.diff` — `src/attributes/mod.rs`
* `AEGIS-PATCH-5.diff` — `src/rand/mod.rs`

`src/attributes/chrome_network_info.rs` is not in the published archive.
`UPSTREAM.json` records it under `local_additions`.

The published `Cargo.lock` stays out of this tree. The vendored manifest is
rewritten, so that lock is not the lock of this package. Every other file
from the crate archive is carried here.

`LICENSE-MIT` and `LICENSE-APACHE` are not in the published `rtc-ice`
archive. That archive's `Cargo.toml` says `license = "MIT/Apache-2.0"`.
`.cargo_vcs_info.json` records git `c8321cab79ae745aad973d62034ec84d301e893c`.
The workspace-root crate `rtc` 0.21.0 from that same commit is in the local
cargo registry cache and contains these two license files. They are copied
here unchanged. They are local metadata, not members of the `rtc-ice` crate
archive.
