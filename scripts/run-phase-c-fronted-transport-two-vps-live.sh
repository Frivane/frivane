#!/usr/bin/env bash
# Fresh two-VPS Phase C fronted HTTP-like live runner.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REDEPLOY_SCRIPT="${AEGIS_FRONTED_REDEPLOY_SCRIPT:-${ROOT}/scripts/redeploy-two-vps-current-bundle.sh}"
PREFLIGHT_SCRIPT="${AEGIS_FRONTED_PREFLIGHT_SCRIPT:-${ROOT}/scripts/build-phase-c-fronted-provider-preflight.sh}"
EVIDENCE_SCRIPT="${AEGIS_FRONTED_EVIDENCE_SCRIPT:-${ROOT}/scripts/build-phase-c-fronted-transport-evidence.sh}"
GATE_SCRIPT="${AEGIS_PHASE_C_GATE_SCRIPT:-${ROOT}/scripts/build-phase-c-resilience-gate.sh}"

usage() {
  cat <<'EOF'
Usage:
  scripts/run-phase-c-fronted-transport-two-vps-live.sh \
    --artifact-dir <dir> \
    --server-host <host> \
    --client-host <host> \
    --ssh-user <user> \
    --bundle-archive <aegis-linux.tar.gz> \
    --front-authority <cdn/fronted authority> \
    --front-edge-server <edge-or-provider-host:443> \
    --provider-doc <fronted-provider-constraints.md> \
    [--front-transport-scope https_ws|grpc_stream|masque_derived] \
    [--server-private-key-path <path>] \
    [--client-private-key-path <path>] \
    [--server-port <port>] \
    [--client-port <port>] \
    [--origin-relay-address <host:port>] \
    [--blocked-relay-address <host:port>] \
    [--preserve-origin-cert auto|yes|no] \
    [--probe-url <url>] \
    [--phase-b-score-parity-json <path>] \
    [--multi-relay-json <path>] \
    [--bundle-mirrors-json <path>] \
    [--dry-run]

This runner intentionally starts with a clean two-VPS redeploy. It configures a
blocked primary endpoint plus a provider/fronted HTTP-like endpoint, runs
three measured SOCKS probes, builds Phase C fronted transport evidence, and can
optionally refresh the Phase C resilience gate when the other gate inputs are
provided.
EOF
}

ARTIFACT_DIR=""
SERVER_HOST=""
CLIENT_HOST=""
SSH_USER=""
BUNDLE_ARCHIVE=""
FRONT_AUTHORITY=""
FRONT_EDGE_SERVER=""
FRONT_TRANSPORT_SCOPE="https_ws"
PROVIDER_DOC=""
SERVER_PRIVATE_KEY_PATH=""
CLIENT_PRIVATE_KEY_PATH=""
SERVER_PORT=22
CLIENT_PORT=22
ORIGIN_RELAY_ADDRESS=""
BLOCKED_RELAY_ADDRESS=""
PRESERVE_ORIGIN_CERT="${AEGIS_FRONTED_ORIGIN_CERT_PRESERVE:-auto}"
PROBE_URL="https://api.ipify.org"
PHASE_B_SCORE_PARITY_JSON=""
MULTI_RELAY_JSON=""
BUNDLE_MIRRORS_JSON=""
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --artifact-dir) ARTIFACT_DIR="$2"; shift 2 ;;
    --server-host) SERVER_HOST="$2"; shift 2 ;;
    --client-host) CLIENT_HOST="$2"; shift 2 ;;
    --ssh-user) SSH_USER="$2"; shift 2 ;;
    --bundle-archive) BUNDLE_ARCHIVE="$2"; shift 2 ;;
    --front-authority) FRONT_AUTHORITY="$2"; shift 2 ;;
    --front-edge-server) FRONT_EDGE_SERVER="$2"; shift 2 ;;
    --front-masque-server) FRONT_EDGE_SERVER="$2"; shift 2 ;;
    --front-transport-scope) FRONT_TRANSPORT_SCOPE="$2"; shift 2 ;;
    --provider-doc) PROVIDER_DOC="$2"; shift 2 ;;
    --server-private-key-path) SERVER_PRIVATE_KEY_PATH="$2"; shift 2 ;;
    --client-private-key-path) CLIENT_PRIVATE_KEY_PATH="$2"; shift 2 ;;
    --server-port) SERVER_PORT="$2"; shift 2 ;;
    --client-port) CLIENT_PORT="$2"; shift 2 ;;
    --origin-relay-address) ORIGIN_RELAY_ADDRESS="$2"; shift 2 ;;
    --blocked-relay-address) BLOCKED_RELAY_ADDRESS="$2"; shift 2 ;;
    --preserve-origin-cert) PRESERVE_ORIGIN_CERT="$2"; shift 2 ;;
    --probe-url) PROBE_URL="$2"; shift 2 ;;
    --phase-b-score-parity-json) PHASE_B_SCORE_PARITY_JSON="$2"; shift 2 ;;
    --multi-relay-json) MULTI_RELAY_JSON="$2"; shift 2 ;;
    --bundle-mirrors-json) BUNDLE_MIRRORS_JSON="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

require_value() {
  local name="$1"
  local value="$2"
  if [[ -z "${value}" ]]; then
    echo "Missing required ${name}" >&2
    usage >&2
    exit 1
  fi
}

reject_placeholder() {
  local name="$1"
  local value="$2"
  if [[ "${value}" == \<*\> ]]; then
    echo "${name} still contains a placeholder value: ${value}" >&2
    exit 1
  fi
}

require_file() {
  local name="$1"
  local path="$2"
  if [[ ! -f "${path}" ]]; then
    echo "${name} not found: ${path}" >&2
    exit 1
  fi
}

require_value "--artifact-dir" "${ARTIFACT_DIR}"
require_value "--server-host" "${SERVER_HOST}"
require_value "--client-host" "${CLIENT_HOST}"
require_value "--ssh-user" "${SSH_USER}"
require_value "--bundle-archive" "${BUNDLE_ARCHIVE}"
require_value "--front-authority" "${FRONT_AUTHORITY}"
require_value "--front-edge-server" "${FRONT_EDGE_SERVER}"
require_value "--provider-doc" "${PROVIDER_DOC}"
reject_placeholder "--server-host" "${SERVER_HOST}"
reject_placeholder "--client-host" "${CLIENT_HOST}"
reject_placeholder "--ssh-user" "${SSH_USER}"
reject_placeholder "--bundle-archive" "${BUNDLE_ARCHIVE}"
reject_placeholder "--front-authority" "${FRONT_AUTHORITY}"
reject_placeholder "--front-edge-server" "${FRONT_EDGE_SERVER}"
reject_placeholder "--provider-doc" "${PROVIDER_DOC}"
case "${FRONT_TRANSPORT_SCOPE}" in
  https_ws|grpc_stream|masque_derived) ;;
  *)
    echo "--front-transport-scope must be one of: https_ws, grpc_stream, masque_derived" >&2
    exit 1
    ;;
esac
case "${PRESERVE_ORIGIN_CERT}" in
  auto|yes|no|1|0|true|false) ;;
  *)
    echo "--preserve-origin-cert must be one of: auto, yes, no" >&2
    exit 1
    ;;
esac
require_file "Bundle archive" "${BUNDLE_ARCHIVE}"
require_file "Provider doc" "${PROVIDER_DOC}"
if [[ -n "${SERVER_PRIVATE_KEY_PATH}" ]]; then require_file "Server private key" "${SERVER_PRIVATE_KEY_PATH}"; fi
if [[ -n "${CLIENT_PRIVATE_KEY_PATH}" ]]; then require_file "Client private key" "${CLIENT_PRIVATE_KEY_PATH}"; fi
if [[ ! "${SERVER_PORT}" =~ ^[0-9]+$ || ! "${CLIENT_PORT}" =~ ^[0-9]+$ ]]; then
  echo "SSH ports must be numeric" >&2
  exit 1
fi

if [[ -z "${ORIGIN_RELAY_ADDRESS}" ]]; then
  ORIGIN_RELAY_ADDRESS="${SERVER_HOST}:443"
fi
if [[ -z "${BLOCKED_RELAY_ADDRESS}" ]]; then
  BLOCKED_RELAY_ADDRESS="${SERVER_HOST}:9443"
fi
reject_placeholder "--origin-relay-address" "${ORIGIN_RELAY_ADDRESS}"
reject_placeholder "--blocked-relay-address" "${BLOCKED_RELAY_ADDRESS}"

ATTEMPTS_JSONL="${ARTIFACT_DIR}/fronted-transport-attempts.jsonl"
PROVIDER_DOC_COPY="${ARTIFACT_DIR}/fronted-provider-constraints.md"
EVIDENCE_JSON="${ARTIFACT_DIR}/phase-c-fronted-transport-evidence.json"
EVIDENCE_MD="${ARTIFACT_DIR}/phase-c-fronted-transport-evidence.md"
PREFLIGHT_JSON="${ARTIFACT_DIR}/phase-c-fronted-provider-preflight.json"
PREFLIGHT_MD="${ARTIFACT_DIR}/phase-c-fronted-provider-preflight.md"
ORIGIN_CERT_FINGERPRINT_FILE="${ARTIFACT_DIR}/origin-cert-fingerprint.txt"
SERVED_CERT_FINGERPRINT_FILE="${ARTIFACT_DIR}/served-cert-fingerprint.txt"
ORIGIN_CERT_PRESERVE_LOG="${ARTIFACT_DIR}/origin-cert-preserve.log"
ORIGIN_CERT_RESTORE_LOG="${ARTIFACT_DIR}/origin-cert-restore.log"
GATE_JSON="${ARTIFACT_DIR}/phase-c-resilience-gate.json"
GATE_MD="${ARTIFACT_DIR}/phase-c-resilience-gate.md"

ssh_opts=(-o StrictHostKeyChecking=accept-new -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o ConnectTimeout=15 -o BatchMode=yes)
scp_opts=(-o StrictHostKeyChecking=accept-new -o ConnectTimeout=15 -o BatchMode=yes)
server_ssh_opts=(-o StrictHostKeyChecking=accept-new -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o ConnectTimeout=15 -o BatchMode=yes)
if [[ -n "${CLIENT_PRIVATE_KEY_PATH}" ]]; then
  ssh_opts+=(-i "${CLIENT_PRIVATE_KEY_PATH}")
  scp_opts+=(-i "${CLIENT_PRIVATE_KEY_PATH}")
fi
if [[ -n "${SERVER_PRIVATE_KEY_PATH}" ]]; then
  server_ssh_opts+=(-i "${SERVER_PRIVATE_KEY_PATH}")
fi

step() {
  printf '\n==> %s\n' "$*"
}

epoch_ms() {
  printf '%s000\n' "$(date +%s)"
}

run_aegis_measure() {
  if [[ -x "${AEGIS_MEASURE_BIN:-}" ]]; then
    "${AEGIS_MEASURE_BIN}" "$@"
  elif [[ -x "${ROOT}/target/debug/aegis-measure" ]] &&
    "${ROOT}/target/debug/aegis-measure" phase-c-fronted-probe-attempt --help >/dev/null 2>&1
  then
    "${ROOT}/target/debug/aegis-measure" "$@"
  else
    cargo run -q --manifest-path "${ROOT}/Cargo.toml" -p aegis-measure -- "$@"
  fi
}

run_client_ssh() {
  ssh "${ssh_opts[@]}" -p "${CLIENT_PORT}" "${SSH_USER}@${CLIENT_HOST}" "$@"
}

run_server_ssh() {
  ssh "${server_ssh_opts[@]}" -p "${SERVER_PORT}" "${SSH_USER}@${SERVER_HOST}" "$@"
}

origin_cert_preserve_enabled() {
  case "${PRESERVE_ORIGIN_CERT}" in
    yes|1|true) return 0 ;;
    no|0|false) return 1 ;;
  esac
  [[ "${FRONT_TRANSPORT_SCOPE}" != "masque_derived" ]] || return 1
  [[ "${SERVER_HOST}" == "${AEGIS_FLEET_INFRA_7_HOST:?required fleet endpoint}" ]] && return 0
  grep -qi 'cloudflare_http_proxy' "${PROVIDER_DOC}" && return 0
  return 1
}

write_blocked_result() {
  local classification="$1"
  local detail="$2"
  mkdir -p "${ARTIFACT_DIR}"
  run_aegis_measure phase-c-fronted-blocked-result \
    --classification "${classification}" \
    --detail "${detail}" \
    --front-authority "${FRONT_AUTHORITY}" \
    --front-edge-server "${FRONT_EDGE_SERVER}" \
    --front-transport-scope "${FRONT_TRANSPORT_SCOPE}" \
    --origin-relay-address "${ORIGIN_RELAY_ADDRESS}" >"${ARTIFACT_DIR}/result.json"
}

preserve_origin_cert() {
  local preserve_output=""
  step "Preserve Cloudflare Origin cert before destructive redeploy"
  if ! preserve_output="$(run_server_ssh "bash -s -- '${FRONT_AUTHORITY}'" <<'EOF'
set -euo pipefail
front_authority="$1"
preserve_dir="/root/.aegis-fronted-origin-cert-preserve"
meta_path="${preserve_dir}/meta.env"
public_meta_path="${preserve_dir}/origin-cert-public-metadata.txt"

resolve_path() {
  local base="$1"
  local value="$2"
  if [[ "${value}" = /* ]]; then
    printf '%s\n' "${value}"
  else
    printf '%s/%s\n' "${base}" "${value}"
  fi
}

extract_field() {
  local cfg="$1"
  local field="$2"
  awk -F= -v field="${field}" '
    $1 ~ "^[[:space:]]*" field "[[:space:]]*$" {
      value=$2
      sub(/^[[:space:]]*/, "", value)
      sub(/[[:space:]]*$/, "", value)
      gsub(/^"/, "", value)
      gsub(/"$/, "", value)
      print value
      exit
    }
  ' "${cfg}"
}

cert_path=""
key_path=""
config_path=""
for cfg in /etc/aegis/server/aegis-server.toml /etc/aegis/server.toml; do
  if [[ -f "${cfg}" ]]; then
    cfg_dir="$(dirname "${cfg}")"
    cert_candidate="$(extract_field "${cfg}" cert || true)"
    key_candidate="$(extract_field "${cfg}" key || true)"
    if [[ -n "${cert_candidate}" && -n "${key_candidate}" ]]; then
      cert_path="$(resolve_path "${cfg_dir}" "${cert_candidate}")"
      key_path="$(resolve_path "${cfg_dir}" "${key_candidate}")"
      config_path="${cfg}"
      break
    fi
  fi
done

if [[ -z "${cert_path}" ]]; then
  for pair in \
    "/etc/aegis/tls/origin.pem:/etc/aegis/tls/origin-key.pem" \
    "/etc/aegis/server/certs/server.pem:/etc/aegis/server/certs/server-key.pem"; do
    cert_candidate="${pair%%:*}"
    key_candidate="${pair#*:}"
    if [[ -f "${cert_candidate}" && -f "${key_candidate}" ]]; then
      cert_path="${cert_candidate}"
      key_path="${key_candidate}"
      break
    fi
  done
fi

if [[ -z "${cert_path}" || -z "${key_path}" || ! -f "${cert_path}" || ! -f "${key_path}" ]]; then
  echo "CLASSIFICATION=BLOCKED_BY_ORIGIN_CERT_MISSING"
  exit 42
fi

cert_pub="$(openssl x509 -in "${cert_path}" -pubkey -noout | openssl pkey -pubin -outform DER 2>/dev/null | openssl dgst -sha256 | awk '{print $2}')"
key_pub="$(openssl pkey -in "${key_path}" -pubout -outform DER 2>/dev/null | openssl dgst -sha256 | awk '{print $2}')"
if [[ -z "${cert_pub}" || -z "${key_pub}" || "${cert_pub}" != "${key_pub}" ]]; then
  echo "CLASSIFICATION=BLOCKED_BY_ORIGIN_CERT_MISSING"
  echo "DETAIL=origin cert/key public keys do not match"
  exit 42
fi

fingerprint="$(openssl x509 -in "${cert_path}" -noout -fingerprint -sha256 | cut -d= -f2)"
mkdir -p "${preserve_dir}"
chmod 700 "${preserve_dir}"
cp "${cert_path}" "${preserve_dir}/origin.pem"
cp "${key_path}" "${preserve_dir}/origin.key"
chmod 0644 "${preserve_dir}/origin.pem"
chmod 0600 "${preserve_dir}/origin.key"
openssl x509 -in "${cert_path}" -noout -subject -issuer -dates -serial -fingerprint -sha256 >"${public_meta_path}"
chmod 0644 "${public_meta_path}"
cat >"${meta_path}" <<META
FRONT_AUTHORITY=${front_authority}
ORIGIN_CERT_FINGERPRINT=${fingerprint}
ORIGIN_CERT_SOURCE=${cert_path}
ORIGIN_KEY_SOURCE=${key_path}
ORIGIN_CONFIG_SOURCE=${config_path}
META
chmod 0600 "${meta_path}"
printf 'ORIGIN_CERT_FINGERPRINT=%s\n' "${fingerprint}"
printf 'ORIGIN_CERT_SOURCE=%s\n' "${cert_path}"
printf 'ORIGIN_CONFIG_SOURCE=%s\n' "${config_path}"
EOF
  )"; then
    printf '%s\n' "${preserve_output}" >"${ORIGIN_CERT_PRESERVE_LOG}"
    if grep -q 'CLASSIFICATION=BLOCKED_BY_ORIGIN_CERT_MISSING' "${ORIGIN_CERT_PRESERVE_LOG}"; then
      write_blocked_result "BLOCKED_BY_ORIGIN_CERT_MISSING" "Cloudflare Origin cert/key missing or invalid before destructive purge"
      echo "BLOCKED_BY_ORIGIN_CERT_MISSING: origin cert/key missing or invalid before purge" >&2
      return 42
    fi
    write_blocked_result "BLOCKED_BY_ORIGIN_CERT_MISSING" "Cloudflare Origin cert preservation failed before destructive purge"
    echo "BLOCKED_BY_ORIGIN_CERT_MISSING: origin cert preservation failed before purge" >&2
    return 42
  fi
  printf '%s\n' "${preserve_output}" >"${ORIGIN_CERT_PRESERVE_LOG}"
  sed -n 's/^ORIGIN_CERT_FINGERPRINT=//p' "${ORIGIN_CERT_PRESERVE_LOG}" | sed -n '1p' >"${ORIGIN_CERT_FINGERPRINT_FILE}"
  if [[ ! -s "${ORIGIN_CERT_FINGERPRINT_FILE}" ]]; then
    write_blocked_result "BLOCKED_BY_ORIGIN_CERT_MISSING" "Cloudflare Origin cert fingerprint was not recorded"
    echo "BLOCKED_BY_ORIGIN_CERT_MISSING: origin cert fingerprint was not recorded" >&2
    return 42
  fi
}

restore_origin_cert() {
  local restore_output=""
  local origin_host="${ORIGIN_RELAY_ADDRESS%:*}"
  local origin_port="${ORIGIN_RELAY_ADDRESS##*:}"
  step "Restore Cloudflare Origin cert after redeploy and verify served fingerprint"
  if ! restore_output="$(run_server_ssh "bash -s -- '${FRONT_AUTHORITY}' '${origin_host}' '${origin_port}'" <<'EOF'
set -euo pipefail
front_authority="$1"
origin_host="$2"
origin_port="$3"
preserve_dir="/root/.aegis-fronted-origin-cert-preserve"
meta_path="${preserve_dir}/meta.env"

if [[ ! -f "${preserve_dir}/origin.pem" || ! -f "${preserve_dir}/origin.key" || ! -f "${meta_path}" ]]; then
  echo "CLASSIFICATION=ORIGIN_CERT_RESTORE_FAILED"
  echo "DETAIL=preserved origin cert/key is missing"
  exit 43
fi

expected="$(awk -F= '/^ORIGIN_CERT_FINGERPRINT=/{print $2; exit}' "${meta_path}")"
config_path=""
for cfg in /etc/aegis/server/aegis-server.toml /etc/aegis/server.toml; do
  if [[ -f "${cfg}" ]]; then
    config_path="${cfg}"
    break
  fi
done
if [[ -z "${config_path}" ]]; then
  echo "CLASSIFICATION=ORIGIN_CERT_RESTORE_FAILED"
  echo "DETAIL=aegis-server config not found after redeploy"
  exit 43
fi

target_cert="/etc/aegis/server/certs/server.pem"
target_key="/etc/aegis/server/certs/server-key.pem"
mkdir -p "$(dirname "${target_cert}")"
cp "${preserve_dir}/origin.pem" "${target_cert}"
cp "${preserve_dir}/origin.key" "${target_key}"
chmod 0644 "${target_cert}"
chmod 0600 "${target_key}"
if getent group aegis >/dev/null 2>&1; then
  chown root:aegis "${target_cert}" "${target_key}" || true
  chmod 0640 "${target_cert}" "${target_key}"
else
  chown root:root "${target_cert}" "${target_key}" || true
  chmod 0644 "${target_cert}"
  chmod 0600 "${target_key}"
fi

if grep -q '^[[:space:]]*cert[[:space:]]*=' "${config_path}"; then
  sed -i -E "s#^[[:space:]]*cert[[:space:]]*=.*#cert = \"${target_cert}\"#" "${config_path}"
else
  printf '\ncert = "%s"\n' "${target_cert}" >>"${config_path}"
fi
if grep -q '^[[:space:]]*key[[:space:]]*=' "${config_path}"; then
  sed -i -E "s#^[[:space:]]*key[[:space:]]*=.*#key = \"${target_key}\"#" "${config_path}"
else
  printf 'key = "%s"\n' "${target_key}" >>"${config_path}"
fi

systemctl daemon-reload
systemctl restart aegis-server.service
sleep 2
systemctl is-active aegis-server.service >/dev/null

served="$(openssl s_client -connect "${origin_host}:${origin_port}" -servername "${front_authority}" -showcerts </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2)"
if [[ -z "${served}" || "${served}" != "${expected}" ]]; then
  echo "CLASSIFICATION=ORIGIN_CERT_RESTORE_FAILED"
  echo "DETAIL=served fingerprint mismatch"
  echo "EXPECTED=${expected}"
  echo "SERVED=${served}"
  exit 43
fi

printf 'ORIGIN_CERT_FINGERPRINT=%s\n' "${expected}"
printf 'SERVED_CERT_FINGERPRINT=%s\n' "${served}"
printf 'ORIGIN_CERT_TARGET=%s\n' "${target_cert}"
printf 'ORIGIN_CONFIG_TARGET=%s\n' "${config_path}"
EOF
  )"; then
    printf '%s\n' "${restore_output}" >"${ORIGIN_CERT_RESTORE_LOG}"
    write_blocked_result "ORIGIN_CERT_RESTORE_FAILED" "Cloudflare Origin cert restore or served fingerprint verification failed"
    echo "ORIGIN_CERT_RESTORE_FAILED: restore or served fingerprint verification failed" >&2
    return 43
  fi
  printf '%s\n' "${restore_output}" >"${ORIGIN_CERT_RESTORE_LOG}"
  sed -n 's/^SERVED_CERT_FINGERPRINT=//p' "${ORIGIN_CERT_RESTORE_LOG}" | sed -n '1p' >"${SERVED_CERT_FINGERPRINT_FILE}"
  if [[ ! -s "${SERVED_CERT_FINGERPRINT_FILE}" ]]; then
    write_blocked_result "ORIGIN_CERT_RESTORE_FAILED" "served cert fingerprint was not recorded"
    echo "ORIGIN_CERT_RESTORE_FAILED: served cert fingerprint was not recorded" >&2
    return 43
  fi
}

run_client_probe() {
  local scenario="$1"
  local status="FAIL"
  local detail="probe_failed"
  local started_ms=""
  local finished_ms=""

  started_ms="$(epoch_ms)"
  if output="$(
    run_client_ssh "set -euo pipefail
cfg=/etc/aegis/client/aegis.toml
listen=\$(awk '
  /^\\[socks\\]/ { in_socks=1; next }
  /^\\[/ { in_socks=0 }
  in_socks && /^listen[[:space:]]*=/ { gsub(/\"/, \"\", \$3); print \$3; exit }
' \"\${cfg}\")
user=\$(awk '
  /^\\[socks\\]/ { in_socks=1; next }
  /^\\[/ { in_socks=0 }
  in_socks && /^username[[:space:]]*=/ { gsub(/\"/, \"\", \$3); print \$3; exit }
' \"\${cfg}\")
token=\$(awk '
  /^\\[socks\\]/ { in_socks=1; next }
  /^\\[/ { in_socks=0 }
  in_socks && /^auth_token[[:space:]]*=/ { gsub(/\"/, \"\", \$3); print \$3; exit }
' \"\${cfg}\")
test -n \"\${listen}\"
test -n \"\${token}\"
test -n \"\${user}\" || user=aegis
[[ \"\${user}\" =~ ^[a-zA-Z0-9_-]+$ && \"\${token}\" =~ ^[a-zA-Z0-9_-]+$ ]] || { echo 'Probe requires config-safe generated SOCKS credentials; use soak-linux-operator-modes.sh with --socks-password-file for other values.' >&2; exit 2; }
printf 'proxy-user = \"%s:%s\"\\n' \"\${user}\" \"\${token}\" | curl --config - -4 -fsS --max-time 25 --socks5-hostname \"\${listen}\" '${PROBE_URL}'"
  )"; then
    status="PASS"
    detail="${output}"
  fi
  finished_ms="$(epoch_ms)"
  run_aegis_measure phase-c-fronted-probe-attempt \
    --scenario "${scenario}" \
    --status "${status}" \
    --front-authority "${FRONT_AUTHORITY}" \
    --front-edge-server "${FRONT_EDGE_SERVER}" \
    --front-transport-scope "${FRONT_TRANSPORT_SCOPE}" \
    --origin-relay-address "${ORIGIN_RELAY_ADDRESS}" \
    --blocked-relay-address "${BLOCKED_RELAY_ADDRESS}" \
    --probe-url "${PROBE_URL}" \
    --started-ms "${started_ms}" \
    --finished-ms "${finished_ms}" \
    --detail "${detail}" >>"${ATTEMPTS_JSONL}"
}

configure_client_transport_scope() {
  local toml_transport=""
  local runtime_transport=""
  case "${FRONT_TRANSPORT_SCOPE}" in
    https_ws)
      toml_transport="https_ws"
      runtime_transport="HttpsWs"
      ;;
    grpc_stream)
      toml_transport="grpc_stream"
      runtime_transport="GrpcStream"
      ;;
    masque_derived)
      toml_transport="masque_derived"
      runtime_transport="MasqueDerived"
      ;;
  esac
  step "Force client runtime transport scope to ${FRONT_TRANSPORT_SCOPE}"
  run_client_ssh "set -euo pipefail
cfg=/etc/aegis/client/aegis.toml
test -f \"\${cfg}\"
sed -i -E 's#^[[:space:]]*transport_priority[[:space:]]*=.*#transport_priority = [\"${toml_transport}\"]#' \"\${cfg}\"
sed -i -E 's#^[[:space:]]*rotate_transports_per_session[[:space:]]*=.*#rotate_transports_per_session = false#' \"\${cfg}\"
sed -i -E 's#^[[:space:]]*max_transport_attempts[[:space:]]*=.*#max_transport_attempts = 1#' \"\${cfg}\"
systemctl restart aegis-client.service
sleep 3
systemctl is-active aegis-client.service >/dev/null
printf '%s\n' '${runtime_transport}' >/var/lib/aegis-client/fronted-transport-scope.expected"
}

validate_runtime_transport_scope() {
  local runtime_transport=""
  case "${FRONT_TRANSPORT_SCOPE}" in
    https_ws) runtime_transport="HttpsWs" ;;
    grpc_stream) runtime_transport="GrpcStream" ;;
    masque_derived) runtime_transport="MasqueDerived" ;;
  esac
  step "Validate runtime selected ${runtime_transport} and relay session succeeded"
  if [[ ! -f "${ARTIFACT_DIR}/runtime-events.jsonl" ]]; then
    echo "runtime-events.jsonl missing; cannot validate ${runtime_transport}" >&2
    return 1
  fi
  if ! grep -q "\"event_code\":\"relay_transport_selected\".*\"relay_server\":\"${FRONT_EDGE_SERVER}\".*\"transport\":\"${runtime_transport}\"" "${ARTIFACT_DIR}/runtime-events.jsonl"; then
    echo "missing relay_transport_selected for ${runtime_transport} via ${FRONT_EDGE_SERVER}" >&2
    return 1
  fi
  if ! grep -q "\"event_code\":\"relay_session_succeeded\".*\"chosen_transport\":\"${runtime_transport}\".*\"relay_server\":\"${FRONT_EDGE_SERVER}\"" "${ARTIFACT_DIR}/runtime-events.jsonl"; then
    echo "missing relay_session_succeeded for ${runtime_transport} via ${FRONT_EDGE_SERVER}" >&2
    return 1
  fi
}

redeploy_args=(
  --server-host "${SERVER_HOST}"
  --client-host "${CLIENT_HOST}"
  --ssh-user "${SSH_USER}"
  --bundle-archive "${BUNDLE_ARCHIVE}"
  --server-port "${SERVER_PORT}"
  --client-port "${CLIENT_PORT}"
  --server-name "${FRONT_AUTHORITY}"
  --relay-endpoint "${FRONT_EDGE_SERVER},${FRONT_AUTHORITY}"
  --relay-endpoint "${BLOCKED_RELAY_ADDRESS},${FRONT_AUTHORITY}"
  --relay-address "${FRONT_EDGE_SERVER}"
)
case "${FRONT_TRANSPORT_SCOPE}" in
  https_ws)
    redeploy_args+=(--relay-transport-priority "${FRONT_TRANSPORT_SCOPE}")
    ;;
  grpc_stream|masque_derived)
    # The installer uses relay priority only while rendering the first client
    # bundle. The runner rewrites the installed client config below, which
    # keeps strict runtime scope validation without depending on install-time
    # alias support in older bundles.
    ;;
esac
if [[ -n "${SERVER_PRIVATE_KEY_PATH}" ]]; then
  redeploy_args+=(--server-private-key-path "${SERVER_PRIVATE_KEY_PATH}")
fi
if [[ -n "${CLIENT_PRIVATE_KEY_PATH}" ]]; then
  redeploy_args+=(--client-private-key-path "${CLIENT_PRIVATE_KEY_PATH}")
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
  printf '[dry-run] mkdir -p %q\n' "${ARTIFACT_DIR}"
  printf '[dry-run] cp %q %q\n' "${PROVIDER_DOC}" "${PROVIDER_DOC_COPY}"
  printf '[dry-run] %q' "${PREFLIGHT_SCRIPT}"
  printf ' %q' \
    --front-authority "${FRONT_AUTHORITY}" \
    --front-masque-server "${FRONT_EDGE_SERVER}" \
    --origin-relay-address "${ORIGIN_RELAY_ADDRESS}" \
    --provider-doc "${PROVIDER_DOC_COPY}" \
    --output-json "${PREFLIGHT_JSON}" \
    --output-markdown "${PREFLIGHT_MD}"
  printf '\n'
  printf '[dry-run] %q' "${REDEPLOY_SCRIPT}"
  printf ' %q' "${redeploy_args[@]}" --dry-run
  printf '\n'
  if origin_cert_preserve_enabled; then
    printf '[dry-run] preserve Cloudflare Origin cert/key on %q outside /etc/aegis before redeploy\n' "${SERVER_HOST}"
    printf '[dry-run] restore Cloudflare Origin cert/key after redeploy and verify served fingerprint for %q\n' "${FRONT_AUTHORITY}"
  fi
  printf '[dry-run] measured scenarios: normal_fronted_%s primary_path_blocked provider_edge_rotation\n' "${FRONT_TRANSPORT_SCOPE}"
  exit 0
fi

mkdir -p "${ARTIFACT_DIR}"
if [[ "$(cd "$(dirname "${PROVIDER_DOC}")" && pwd)/$(basename "${PROVIDER_DOC}")" != "$(cd "$(dirname "${PROVIDER_DOC_COPY}")" && pwd)/$(basename "${PROVIDER_DOC_COPY}")" ]]; then
  cp "${PROVIDER_DOC}" "${PROVIDER_DOC_COPY}"
fi
: >"${ATTEMPTS_JSONL}"

step "Validate fronted provider boundary before destructive redeploy"
bash "${PREFLIGHT_SCRIPT}" \
  --front-authority "${FRONT_AUTHORITY}" \
  --front-masque-server "${FRONT_EDGE_SERVER}" \
  --origin-relay-address "${ORIGIN_RELAY_ADDRESS}" \
  --provider-doc "${PROVIDER_DOC_COPY}" \
  --output-json "${PREFLIGHT_JSON}" \
  --output-markdown "${PREFLIGHT_MD}"

if origin_cert_preserve_enabled; then
  preserve_origin_cert
fi

step "Fresh purge/redeploy current build with fronted ${FRONT_TRANSPORT_SCOPE} endpoint"
redeploy_log="$(mktemp "${TMPDIR:-/tmp}/aegis-fronted-redeploy.XXXXXX.log")"
if ! bash "${REDEPLOY_SCRIPT}" "${redeploy_args[@]}" >"${redeploy_log}" 2>&1; then
  sed -E \
    -e 's/token=[^&[:space:]]+/token=REDACTED/g' \
    -e 's/--proxy-user '\''[^'\'']+'\''/--proxy-user '\''REDACTED'\''/g' \
    -e 's/Password:.*/Password:                    REDACTED/g' \
    "${redeploy_log}" >&2
  rm -f "${redeploy_log}"
  if origin_cert_preserve_enabled; then
    restore_origin_cert || true
  fi
  exit 1
fi
rm -f "${redeploy_log}"

if origin_cert_preserve_enabled; then
  restore_origin_cert
fi

configure_client_transport_scope

step "Measure normal fronted ${FRONT_TRANSPORT_SCOPE} path"
run_client_probe "normal_fronted_${FRONT_TRANSPORT_SCOPE}"

step "Measure primary blocked path recovery through fronted ${FRONT_TRANSPORT_SCOPE}"
run_client_probe primary_path_blocked

step "Measure provider edge rotation contour after client restart"
run_client_ssh "systemctl restart aegis-client.service; sleep 3"
run_client_probe provider_edge_rotation

step "Collect client runtime events"
scp "${scp_opts[@]}" -P "${CLIENT_PORT}" "${SSH_USER}@${CLIENT_HOST}:/var/log/aegis-client/runtime-events.jsonl" "${ARTIFACT_DIR}/runtime-events.jsonl" || true

validate_runtime_transport_scope

step "Build Phase C fronted transport evidence"
evidence_status=0
bash "${EVIDENCE_SCRIPT}" \
  --attempts-jsonl "${ATTEMPTS_JSONL}" \
  --provider-doc "${PROVIDER_DOC_COPY}" \
  --output-json "${EVIDENCE_JSON}" \
  --output-markdown "${EVIDENCE_MD}" || evidence_status=$?

if [[ "${evidence_status}" -eq 0 && -n "${PHASE_B_SCORE_PARITY_JSON}" && -n "${MULTI_RELAY_JSON}" && -n "${BUNDLE_MIRRORS_JSON}" ]]; then
  step "Refresh Phase C resilience gate"
  bash "${GATE_SCRIPT}" \
    --phase-b-score-parity-json "${PHASE_B_SCORE_PARITY_JSON}" \
    --multi-relay-json "${MULTI_RELAY_JSON}" \
    --bundle-mirrors-json "${BUNDLE_MIRRORS_JSON}" \
    --fronted-transport-json "${EVIDENCE_JSON}" \
    --output-json "${GATE_JSON}" \
    --output-markdown "${GATE_MD}"
fi

step "Phase C fronted transport live runner completed"
exit "${evidence_status}"
