#!/usr/bin/env bash
# Synthetic fleet fixtures only; never inherit live endpoints.
export AEGIS_FLEET_INFRA_7_HOST=203.0.113.217
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/aegis-phase-c-fronted-runner.XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT

bundle="${TMP_DIR}/aegis-linux.tar.gz"
provider_doc="${TMP_DIR}/fronted-provider-constraints.md"
touch "${bundle}"
cat >"${provider_doc}" <<'EOF'
# Provider Constraints

The provider fronted HTTP-like contour documents provider constraints,
supported https_ws transports, allowed fronted authorities, cache behavior, and
operational limits.
EOF

bash "${ROOT}/scripts/run-phase-c-fronted-transport-two-vps-live.sh" \
  --artifact-dir "${TMP_DIR}/artifacts" \
  --server-host 203.0.113.212 \
  --client-host 203.0.113.214 \
  --ssh-user root \
  --bundle-archive "${bundle}" \
  --front-authority front.example.test \
  --front-edge-server edge.example.test:443 \
  --front-transport-scope https_ws \
  --provider-doc "${provider_doc}" \
  --origin-relay-address 203.0.113.212:443 \
  --blocked-relay-address 203.0.113.212:9443 \
  --dry-run >"${TMP_DIR}/dry-run.txt"

grep -q -- '--relay-transport-priority https_ws' "${TMP_DIR}/dry-run.txt"
grep -q -- 'build-phase-c-fronted-provider-preflight.sh' "${TMP_DIR}/dry-run.txt"
grep -q -- '--front-authority front.example.test' "${TMP_DIR}/dry-run.txt"
grep -q -- '--relay-endpoint 203.0.113.212:9443\\,front.example.test' "${TMP_DIR}/dry-run.txt"
grep -q -- '--relay-endpoint edge.example.test:443\\,front.example.test' "${TMP_DIR}/dry-run.txt"
grep -q 'measured scenarios: normal_fronted_https_ws primary_path_blocked provider_edge_rotation' "${TMP_DIR}/dry-run.txt"
grep -q 'phase-c-fronted-probe-attempt' "${ROOT}/scripts/run-phase-c-fronted-transport-two-vps-live.sh"
grep -q 'phase-c-fronted-blocked-result' "${ROOT}/scripts/run-phase-c-fronted-transport-two-vps-live.sh"
if grep -q 'json_escape' "${ROOT}/scripts/run-phase-c-fronted-transport-two-vps-live.sh"; then
  echo "fronted runner should use Rust JSON writers instead of shell json_escape" >&2
  exit 1
fi

if bash "${ROOT}/scripts/run-phase-c-fronted-transport-two-vps-live.sh" \
  --artifact-dir "${TMP_DIR}/placeholder-artifacts" \
  --server-host '<relay-vps>' \
  --client-host 203.0.113.214 \
  --ssh-user root \
  --bundle-archive "${bundle}" \
  --front-authority '<provider-fronted-authority>' \
  --front-edge-server edge.example.test:443 \
  --provider-doc "${provider_doc}" \
  --dry-run >"${TMP_DIR}/placeholder.txt" 2>&1; then
  echo "expected placeholder live runner inputs to fail" >&2
  exit 1
fi
grep -q 'still contains a placeholder value' "${TMP_DIR}/placeholder.txt"

cat >"${TMP_DIR}/fake-preflight-fail.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "fake preflight failed before redeploy" >&2
exit 23
EOF
cat >"${TMP_DIR}/fake-redeploy-should-not-run.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
touch "${AEGIS_REDEPLOY_MARKER:?}"
echo "redeploy should not run after failed preflight" >&2
exit 99
EOF
chmod +x "${TMP_DIR}/fake-preflight-fail.sh" "${TMP_DIR}/fake-redeploy-should-not-run.sh"

if AEGIS_FRONTED_PREFLIGHT_SCRIPT="${TMP_DIR}/fake-preflight-fail.sh" \
  AEGIS_FRONTED_REDEPLOY_SCRIPT="${TMP_DIR}/fake-redeploy-should-not-run.sh" \
  AEGIS_REDEPLOY_MARKER="${TMP_DIR}/redeploy-called" \
  bash "${ROOT}/scripts/run-phase-c-fronted-transport-two-vps-live.sh" \
    --artifact-dir "${TMP_DIR}/preflight-blocked-artifacts" \
    --server-host 203.0.113.212 \
    --client-host 203.0.113.214 \
    --ssh-user root \
    --bundle-archive "${bundle}" \
    --front-authority front.example.test \
    --front-edge-server edge.example.test:443 \
    --front-transport-scope https_ws \
    --provider-doc "${provider_doc}" \
    --origin-relay-address 203.0.113.212:443 \
    --blocked-relay-address 203.0.113.212:9443 >"${TMP_DIR}/preflight-blocked.txt" 2>&1; then
  echo "expected failed preflight to stop live runner" >&2
  exit 1
fi
grep -q 'fake preflight failed before redeploy' "${TMP_DIR}/preflight-blocked.txt"
if [[ -e "${TMP_DIR}/redeploy-called" ]]; then
  echo "redeploy was called despite failed preflight" >&2
  exit 1
fi

if bash "${ROOT}/scripts/run-phase-c-fronted-transport-two-vps-live.sh" \
  --artifact-dir "${TMP_DIR}/artifacts" \
  --server-host 203.0.113.212 \
  --client-host 203.0.113.214 \
  --ssh-user root \
  --bundle-archive "${bundle}" \
  --front-authority front.example.test \
  --front-edge-server edge.example.test:443 \
  --provider-doc "${TMP_DIR}/missing-provider.md" \
  --dry-run >"${TMP_DIR}/missing-provider.txt" 2>&1; then
  echo "expected missing provider doc to fail" >&2
  exit 1
fi
grep -q 'Provider doc not found' "${TMP_DIR}/missing-provider.txt"

echo "ok"
