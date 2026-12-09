#!/usr/bin/env bash
# Проверяет локальный форк HTTP/2 вне основного workspace.
set -euo pipefail
umask 022

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/aegis-h2.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

cp -R "$root/third_party/h2" "$work/h2"
cp "$root/rust-toolchain.toml" "$work/h2/rust-toolchain.toml"
# Upstream HPACK-корпус исключён из crate-архива; здесь нужен локальный набор формы запроса.
selector=client::aegis_request_shape_tests::
listed="$(cargo test --locked --manifest-path "$work/h2/Cargo.toml" --lib "$selector" -- --list)"
printf '%s\n' "$listed"
printf '%s\n' "$listed" | grep -Eq '^client::aegis_request_shape_tests::.*: test$'
cargo test --locked --manifest-path "$work/h2/Cargo.toml" --lib "$selector" -- --test-threads=1
