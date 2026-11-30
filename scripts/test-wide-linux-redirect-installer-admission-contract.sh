#!/usr/bin/env bash
# Real installer/profile/unit matrix using the shared relocated lifecycle host.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
unset AEGIS_WIDE_PROTECTION_SCOPE
AEGIS_LEGACY_GUARD_PROFILE_MATRIX=1 bash "$ROOT/scripts/test-legacy-tun-guard-lifecycle-contract.sh"
