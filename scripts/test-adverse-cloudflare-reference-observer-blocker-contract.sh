#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/aegis-adverse-reference-blocker.XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT

bash "${ROOT}/scripts/record-adverse-cloudflare-reference-observer-blocker.sh" "${TMP_DIR}/artifact"

python3 - "${TMP_DIR}/artifact" <<'PY'
import json
import pathlib
import sys

artifact = pathlib.Path(sys.argv[1])
result = json.loads((artifact / "result.json").read_text())
assert result["artifact"] == "adverse-cloudflare-reference-observer-blocker", result
assert result["status"] == "BLOCKED_CLIENT_OBSERVER_UNAVAILABLE", result
assert result["verdict"] == "BLOCKED", result
assert result["completion_claim_allowed"] is False, result
assert result["full_mimicry_pass_claimed"] is False, result
assert result["full_aegis_completion_claimed"] is False, result
assert result["reference_endpoint"] == "ref.example.net", result
assert result["reference_origin"] == "203.0.113.218", result
assert result["required_observation_point"] == "separate_client_side_observer_vps", result
assert result["origin_side_only_substitution_allowed"] is False, result
assert result["origin_side_only_substitution_used"] is False, result
assert result["adverse_profiles_faked"] is False, result
assert result["captured_adverse_profiles"] == [], result
assert result["next_action"] == "provision_client_observer_vps_for_adverse_reference", result
assert result["clean_fiber_baseline"]["preserved"] is True, result
assert result["clean_fiber_baseline"]["profiles_covered"] == ["clean_fiber"], result
for transport in ["https_ws", "grpc_stream"]:
    assert result["missing_adverse_profiles"][transport] == [
        "mobile_peak",
        "congested_wifi",
        "slow_mobile",
        "middlebox_delay",
    ], result
checks = json.loads((artifact / "ssh-observer-checks.json").read_text())
assert len(checks["checks"]) == 3, checks
assert all(check["status"] == "permission_denied" for check in checks["checks"]), checks
assert (artifact / "README.md").is_file()
PY

echo "ok"
