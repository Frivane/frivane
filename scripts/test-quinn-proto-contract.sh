#!/usr/bin/env bash
# Run the local protocol fork as its own Cargo package, outside the workspace.
set -euo pipefail
umask 022

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/aegis-quinn-proto.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

cp -R "$root/third_party/quinn-proto" "$work/proto"
cp "$root/rust-toolchain.toml" "$work/proto/rust-toolchain.toml"
cargo test --locked --manifest-path "$work/proto/Cargo.toml"
cargo test --locked --manifest-path "$work/proto/Cargo.toml" --features browser-family-firefox
cargo clippy --locked --manifest-path "$work/proto/Cargo.toml" --all-targets --features browser-family-firefox -- -D warnings
