#!/usr/bin/env bash
# Проверяет Apple-only логику Safari с включённым нативным backend.
set -euo pipefail
umask 022

test "$(uname -s)" = Darwin
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
cargo test --locked -p aegis-family-safari --all-features --lib -- --test-threads=1
