#!/usr/bin/env bash
set -euo pipefail

cargo test -p aegis-core packet_observer --features macos-bpf -- --test-threads=1
witness=$(mktemp)
trap 'rm -f "$witness"' EXIT
cargo test --locked -p aegis-client --lib runtime_event_stream::tests::runtime_event_stream_writes_packet_observer -- --exact --test-threads=1 | tee "$witness"
grep -F 'test runtime_event_stream::tests::runtime_event_stream_writes_packet_observer ... ok' "$witness" >/dev/null
