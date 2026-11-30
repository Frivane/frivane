# webrtc-util 0.17.1, vendored for one dependency edge

Upstream crate checksum `b65c1e0143a43d40f69e1d8c2ffc8734e379b49c06d45892ea4104c388bf9ead`.
The published `Cargo.lock` is not carried: it resolved `pin-utils` and is not
the product graph.

## The delta

`Cargo.toml`, the non-Windows `nix` dependency:

    nix = "0.26.2"

becomes `default-features = false` and `features = ["net"]`.

## Why

`nix` 0.26 enables `aio` by default, and `aio` depends on `pin-utils` 0.1.1.
That crate is unmaintained (RUSTSEC-2026-0441) and has no patched release.
`webrtc-util` calls `nix` only from `src/ifaces/ffi/unix/mod.rs`
(`getifaddrs` and socket address types). Feature `net` covers both and does
not enable `aio`. No other file in this crate names `nix`.
