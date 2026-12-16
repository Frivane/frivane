#!/usr/bin/env bash
# Exploration of a transport family must never hold a user flow (R1, R2, N3).
# The workspace suite runs with --all-features, and legacy-challenge-v1 keeps
# only raw LegacyTls, so relay_exploration_tests compiles to nothing there.
# Run it here with the features of the released Linux client instead (the
# Windows kit's chrome-like-tls and chrome-like-quic are a subset) and require
# exactly the reviewed tests: none missing, none ignored.
set -euo pipefail
umask 022

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
features='raw-socket,chrome-like-tls,chrome-like-quic'
module='relay_exploration_tests::'
expected=5
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/aegis-relay-exploration.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

cargo test --locked -p aegis-client --bin aegis-client --features "$features" \
  "$module" -- --list > "$work/list"
listed="$(grep -c "^${module}[a-z0-9_]*: test\$" "$work/list" || true)"
if [[ "$listed" != "$expected" ]]; then
  echo "expected $expected relay exploration tests, listed $listed" >&2
  exit 1
fi
cargo test --locked -p aegis-client --bin aegis-client --features "$features" \
  "$module" -- --test-threads=1 2>&1 | tee "$work/run"
if ! grep -q "^test result: ok\. $expected passed; 0 failed; 0 ignored;" "$work/run"; then
  echo "expected exactly $expected passed and 0 ignored relay exploration tests" >&2
  exit 1
fi
