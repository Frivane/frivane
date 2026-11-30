#!/usr/bin/env bash
# Contract: the enrolled ClientHello of THIS SOURCE TREE is a separately supplied
# private capture of real Chrome in canonical form: everything but the server name and
# what Chrome draws per connection (random, session id, key shares, GREASE), and has the same JA4 (GREASE removed; tshark reads the bytes second).
#
# Until 24 November 2026 this contract compared tshark's printed JA4 of a Chrome 151
# capture with the legacy `tls-probe` path and said "identical to live Chrome". Both
# halves were wrong: tshark keeps the GREASE value of signature_algorithms, so Chrome 157
# does not even equal itself, and enrolled profiles do not use that path. The legacy path
# is compared, as the subset it is, by test-chrome-like-tls-ja4-parity-contract.sh.
#
# A debug test build of the source is measured here. The programs of a release archive
# are measured by scripts/security/capture_release_client_hello.py and the signed receipt.
# QUIC, HTTP/2, behaviour and any real network are outside this contract.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REF="${AEGIS_PRIVATE_CHROME157_CLIENTHELLO:-}"
REF_SHA="${AEGIS_PRIVATE_CHROME157_SHA256:-}"
COMPARE="${ROOT}/scripts/lib/chrome_parity_receipt.py"
ENROLLED_TEST="relay::secure::chrome_family_tests::enrolled_outer_clienthello_is_the_live_chrome_157_family"

fail() { echo "FAIL: $*" >&2; exit 1; }
if [[ -z "${REF}" && -z "${REF_SHA}" ]]; then
  fail "private Chrome capture not supplied; captured-browser parity untested"
fi
[[ -n "${REF}" && -n "${REF_SHA}" ]] || fail "incomplete private Chrome capture custody"
TSHARK="$(command -v tshark)" || fail "tshark required as the second reader"
command -v python3 >/dev/null || fail "python3 required"
command -v cargo >/dev/null || fail "cargo required"
WORK="$(mktemp -d)" || fail "private scratch unavailable"
WORK="$(cd "${WORK}" && pwd -P)" || fail "private scratch path unavailable"
trap 'rm -rf "${WORK}"' EXIT
python3 "${ROOT}/scripts/lib/private_chrome_capture_custody.py" \
  "${REF}" "${REF_SHA}" "${WORK}/reference.raw" || fail "private Chrome capture custody check failed"

# The test drives the production seam of enrolled profiles and writes the record. A
# selection that runs nothing leaves no file, so it cannot pass.
( cd "${ROOT}" && AEGIS_M2_ENROLLED_HELLO="${WORK}/enrolled.raw" \
    cargo test -q --locked -p aegis-client --bin aegis-client --features chrome-like-tls \
    "${ENROLLED_TEST}" -- --exact ) || fail "enrolled first flight"
[[ -s "${WORK}/enrolled.raw" ]] || fail "the enrolled path produced no ClientHello"

python3 -I -B "${COMPARE}" "${WORK}/reference.raw" "${WORK}/enrolled.raw" "${TSHARK}" || fail "comparison with the capture"
echo "PASS: the enrolled first flight of this source is the supplied Chrome 157 capture (ClientHello only)"
