#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Historical evidence lives outside Git (docs/operations/evidence-archive.md).
EVIDENCE_ROOT="${AEGIS_EVIDENCE_DIR:-${HOME}/aegis-evidence}"
OUT_DIR="${1:-${EVIDENCE_ROOT}/live/2026-05-03/adverse-cloudflare-reference-observer-blocker}"

mkdir -p "${OUT_DIR}"

cat >"${OUT_DIR}/ssh-observer-checks.json" <<'JSON'
{
  "checks": [
    {
      "observer_candidate": "203.0.113.214",
      "ssh_user": "root",
      "command": "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=8 root@203.0.113.214 'printf observer-ok-root'",
      "exit_code": 255,
      "status": "permission_denied",
      "stderr_summary": "Permission denied (publickey,password)."
    },
    {
      "observer_candidate": "203.0.113.214",
      "ssh_user": "debian",
      "command": "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=8 debian@203.0.113.214 'printf observer-ok-debian'",
      "exit_code": 255,
      "status": "permission_denied",
      "stderr_summary": "Permission denied (publickey,password)."
    },
    {
      "observer_candidate": "203.0.113.214",
      "ssh_user": "ubuntu",
      "command": "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=8 ubuntu@203.0.113.214 'printf observer-ok-ubuntu'",
      "exit_code": 255,
      "status": "permission_denied",
      "stderr_summary": "Permission denied (publickey,password)."
    }
  ]
}
JSON

python3 - "${OUT_DIR}" <<'PY'
import json
import pathlib
import time
import sys

out = pathlib.Path(sys.argv[1])
required_profiles = [
    "mobile_peak",
    "congested_wifi",
    "slow_mobile",
    "middlebox_delay",
]
transports = ["https_ws", "grpc_stream"]
clean_fiber_baseline = {
    "preserved": True,
    "reference_timing_baseline": "evidence-archive/live/2026-05-03/mimicry-reference-timing-baseline/result.json",
    "websocket_reference": "evidence-archive/live/2026-05-03/mimicry-reference-timing-baseline/cloudflare-websocket-reference/result.json",
    "grpc_reference": "evidence-archive/live/2026-05-03/mimicry-reference-timing-baseline/cloudflare-grpc-reference/result.json",
    "profiles_covered": ["clean_fiber"],
    "ja3_status": "MEASURED",
    "ja4_status": "MEASURED",
    "ndpi_risk_count": 0,
    "suricata_alert_count": 0,
}
result = {
    "artifact": "adverse-cloudflare-reference-observer-blocker",
    "schema_version": 1,
    "status": "BLOCKED_CLIENT_OBSERVER_UNAVAILABLE",
    "verdict": "BLOCKED",
    "completion_claim_allowed": False,
    "full_mimicry_pass_claimed": False,
    "full_aegis_completion_claimed": False,
    "reference_endpoint": "ref.example.net",
    "reference_origin": "203.0.113.218",
    "provider": "cloudflare_fronted_path",
    "required_observation_point": "separate_client_side_observer_vps",
    "origin_side_only_substitution_allowed": False,
    "origin_side_only_substitution_used": False,
    "adverse_profiles_faked": False,
    "required_transports": transports,
    "required_adverse_profiles": required_profiles,
    "captured_adverse_profiles": [],
    "missing_adverse_profiles": {
        transport: required_profiles for transport in transports
    },
    "clean_fiber_baseline": clean_fiber_baseline,
    "blockers": [
        "client_side_observer_vps_unavailable",
        "adverse_cloudflare_reference_profiles_missing",
        "origin_side_only_substitution_rejected"
    ],
    "observer_access_checks": "ssh-observer-checks.json",
    "next_action": "provision_client_observer_vps_for_adverse_reference",
    "next_action_requirements": [
        "provision or restore non-interactive SSH access to a client-side observer VPS distinct from reference origin 203.0.113.218",
        "capture WebSocket and gRPC reference traffic to ref.example.net from the observer side",
        "cover mobile_peak, congested_wifi, slow_mobile, and middlebox_delay profiles",
        "measure JA3/JA4, timing, size, upload/download ratio, nDPI risk count, and Suricata alert count from client-side pcaps",
        "preserve existing clean_fiber baseline and do not replace missing adverse client-side evidence with origin-side-only captures"
    ],
    "generated_at_unix_ms": int(time.time() * 1000),
}
(out / "result.json").write_text(json.dumps(result, indent=2) + "\n")

readme = """# Adverse Cloudflare Reference Observer Blocker

## Verdict
`BLOCKED_CLIENT_OBSERVER_UNAVAILABLE`

## Scope
This artifact records why adverse Cloudflare reference profiles were not captured. The existing `clean_fiber` Cloudflare reference baseline is preserved, but the requested adverse profiles require a separate client-side observer VPS. Origin-side-only capture is explicitly rejected.

## Required Target
- Reference endpoint: `ref.example.net`
- Reference origin: `203.0.113.218`
- Required observation point: separate client-side observer VPS, not the reference origin

## Missing Profiles
- `https_ws`: `mobile_peak`, `congested_wifi`, `slow_mobile`, `middlebox_delay`
- `grpc_stream`: `mobile_peak`, `congested_wifi`, `slow_mobile`, `middlebox_delay`

## Next Action
`provision_client_observer_vps_for_adverse_reference`

No full mimicry PASS, full AEGIS completion, legacy_tls HTTP-like camouflage, MASQUE/UDP through normal Cloudflare, Android, macOS NetworkExtension, or universal anti-DPI guarantee is claimed.
"""
(out / "README.md").write_text(readme)
(out / "commands.txt").write_text(
    "scripts/record-adverse-cloudflare-reference-observer-blocker.sh evidence-archive/live/2026-05-03/adverse-cloudflare-reference-observer-blocker\n"
)
PY

echo "BLOCKED ${OUT_DIR}/result.json"
