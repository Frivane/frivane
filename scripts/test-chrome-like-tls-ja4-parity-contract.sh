#!/usr/bin/env bash
# Contract (M2): the outer ClientHello of both relay TLS paths against the
# committed live Chrome 157 capture (aegis-chrome-profile/fixtures).
#
#   enrolled  the production seam of enrolled profiles; must be the capture in full
#   legacy    `tls-probe --backend chrome_like_experimental`; must be the capture
#             without trust_anchors (0xca34), which that path deliberately never
#             sends, and without any other difference
#
# The expected values are derived from the capture by
# scripts/lib/chrome157_hello_contract.py; no hash is written here. Each captured
# hello is also the base of the negative controls: one extension dropped or added
# on either path must be refused, or the contract fails.
#
# Scope: one first flight over loopback. It is not proof of browser identity
# beyond the ClientHello or of acceptance in a restricted network. The earlier
# version compared only sorted cipher and extension sets with an older capture;
# see docs/operations/historical-evidence-corrections-2026-10-11.md (S-05).
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CAP="${ROOT}/scripts/lib/clienthello-raw-capture.py"
COMPARE="${ROOT}/scripts/lib/chrome157_hello_contract.py"
TARGET="${CARGO_TARGET_DIR:-${ROOT}/target}"
BIN="${TARGET}/debug/aegis-client"
ENROLLED_TEST="relay::secure::chrome_family_tests::enrolled_outer_clienthello_is_the_live_chrome_157_family"

fail() { echo "FAIL: $*" >&2; exit 1; }
command -v python3 >/dev/null || fail "python3 required"
command -v cargo >/dev/null || fail "cargo required"
WORK="$(mktemp -d)" || fail "no scratch directory"
trap 'rm -rf "${WORK}"' EXIT

python3 -I -B "${ROOT}/scripts/tests/test_chrome157_hello_contract.py" || fail "comparison self-test"

# Build unconditionally: an earlier featureless build leaves another backend at
# the same path, and the contract would then measure that one.
echo "building aegis-client --features chrome-like-tls ..." >&2
( cd "${ROOT}" && cargo build -q --locked -p aegis-client --features chrome-like-tls ) \
  || fail "could not build the chrome-like-tls feature"
[[ -x "${BIN}" ]] || fail "${BIN} not produced"

# The enrolled path: the test drives the production seam and writes the record.
# A selection that runs nothing leaves no file, so it cannot pass.
( cd "${ROOT}" && AEGIS_M2_ENROLLED_HELLO="${WORK}/enrolled.raw" \
    cargo test -q --locked -p aegis-client --bin aegis-client --features chrome-like-tls \
    "${ENROLLED_TEST}" -- --exact ) || fail "enrolled first flight"
[[ -s "${WORK}/enrolled.raw" ]] || fail "the enrolled path produced no ClientHello"

probe() {  # $1=backend $2=port $3=output
  local log="${WORK}/$1.log" pid
  python3 -I -B "${CAP}" "$2" "$3" 15 >"${log}" 2>&1 &
  pid=$!
  for _ in $(seq 1 50); do grep -q LISTEN "${log}" 2>/dev/null && break; sleep 0.2; done
  # The listener closes after the ClientHello; the handshake never completes.
  "${BIN}" tls-probe --addr "127.0.0.1:$2" --server-name relay.test \
    --backend "$1" --alpn h2,http/1.1 >/dev/null 2>&1
  wait "${pid}" || { cat "${log}" >&2; fail "$1 backend produced no ClientHello"; }
}
probe chrome_like_experimental 19551 "${WORK}/legacy.raw"
probe rustls 19552 "${WORK}/rustls.raw"

python3 -I -B "${COMPARE}" compare enrolled "${WORK}/enrolled.raw" || exit 1
python3 -I -B "${COMPARE}" compare legacy "${WORK}/legacy.raw" || exit 1
python3 -I -B "${COMPARE}" distinct "${WORK}/rustls.raw" || exit 1

echo "PASS: the enrolled ClientHello is the Chrome 157 capture in full; the legacy one is that"
echo "  capture without trust_anchors (0xca34) and is not a Chrome match; rustls is distinguishable"
