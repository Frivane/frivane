#!/usr/bin/env bash
# Orchestrate AEGIS purge/redeploy across a server VPS and a client VPS.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PURGE_SCRIPT="${ROOT}/scripts/purge-installed-aegis.sh"

usage() {
  cat <<'EOF'
Usage:
  scripts/redeploy-two-vps-release.sh \
    --server-host <host> \
    --client-host <host> \
    --ssh-user <user> \
    [--server-port <port>] \
    [--client-port <port>] \
    [--server-private-key-path <path>] \
    [--client-private-key-path <path>] \
    [--server-name <tls-name>] \
    [--relay-address <host:port>] \
    [--manifest-url <url>] \
    [--bootstrap-url <url>] \
    [--dry-run]

Flow:
  1. Stream the local purge helper to both hosts and execute it with --force.
  2. Install the relay server on the server host from the public release path.
  3. Download the generated client bundle from the server host.
  4. Upload that bundle to the client host and install aegis-client from it.
  5. Verify systemd/config/runtime-event expectations on both hosts.

Authentication:
  - default: plain ssh/scp (key-based or agent-based auth)
  - optional password path: export AEGIS_SSH_PASSWORD and ensure sshpass exists
EOF
}

SERVER_HOST=""
CLIENT_HOST=""
SSH_USER=""
SERVER_PORT=22
CLIENT_PORT=22
SERVER_PRIVATE_KEY_PATH=""
CLIENT_PRIVATE_KEY_PATH=""
SERVER_NAME=""
RELAY_ADDRESS=""
MANIFEST_URL=""
BOOTSTRAP_URL="${AEGIS_REDEPLOY_BOOTSTRAP_URL:-https://github.com/example-org/aegis-release/releases/latest/download/bootstrap-install.sh}"
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server-host)
      SERVER_HOST="$2"
      shift 2
      ;;
    --client-host)
      CLIENT_HOST="$2"
      shift 2
      ;;
    --ssh-user)
      SSH_USER="$2"
      shift 2
      ;;
    --server-port)
      SERVER_PORT="$2"
      shift 2
      ;;
    --client-port)
      CLIENT_PORT="$2"
      shift 2
      ;;
    --server-private-key-path)
      SERVER_PRIVATE_KEY_PATH="$2"
      shift 2
      ;;
    --client-private-key-path)
      CLIENT_PRIVATE_KEY_PATH="$2"
      shift 2
      ;;
    --server-name)
      SERVER_NAME="$2"
      shift 2
      ;;
    --relay-address)
      RELAY_ADDRESS="$2"
      shift 2
      ;;
    --manifest-url)
      MANIFEST_URL="$2"
      shift 2
      ;;
    --bootstrap-url)
      BOOTSTRAP_URL="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "${SERVER_HOST}" || -z "${CLIENT_HOST}" || -z "${SSH_USER}" ]]; then
  usage >&2
  exit 1
fi

if [[ ! "${SERVER_PORT}" =~ ^[0-9]+$ || ! "${CLIENT_PORT}" =~ ^[0-9]+$ ]]; then
  echo "SSH ports must be numeric" >&2
  exit 1
fi
if [[ -n "${SERVER_PRIVATE_KEY_PATH}" && ! -f "${SERVER_PRIVATE_KEY_PATH}" ]]; then
  echo "Server private key not found: ${SERVER_PRIVATE_KEY_PATH}" >&2
  exit 1
fi
if [[ -n "${CLIENT_PRIVATE_KEY_PATH}" && ! -f "${CLIENT_PRIVATE_KEY_PATH}" ]]; then
  echo "Client private key not found: ${CLIENT_PRIVATE_KEY_PATH}" >&2
  exit 1
fi

if [[ -z "${SERVER_NAME}" ]]; then
  SERVER_NAME="${SERVER_HOST}"
fi
if [[ -z "${RELAY_ADDRESS}" ]]; then
  RELAY_ADDRESS="${SERVER_HOST}:8443"
fi
if [[ ! -f "${PURGE_SCRIPT}" ]]; then
  echo "Local purge helper not found: ${PURGE_SCRIPT}" >&2
  exit 1
fi

SSH_BIN="${AEGIS_REDEPLOY_SSH_BIN:-ssh}"
SCP_BIN="${AEGIS_REDEPLOY_SCP_BIN:-scp}"
SSHPASS_BIN="${AEGIS_REDEPLOY_SSHPASS_BIN:-sshpass}"
SSH_PASSWORD="${AEGIS_SSH_PASSWORD:-}"
SERVER_BUNDLE_PATH="${AEGIS_SERVER_CLIENT_BUNDLE_PATH:-/etc/aegis/server/client-bundle.tar.gz}"
CLIENT_REMOTE_BUNDLE="${AEGIS_CLIENT_REMOTE_BUNDLE_PATH:-/tmp/aegis-client-bundle.tar.gz}"

SSH_PREFIX=()
SSH_OPTS=(-o StrictHostKeyChecking=accept-new -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o ConnectTimeout=15)
SCP_OPTS=(-o StrictHostKeyChecking=accept-new -o ConnectTimeout=15)
if [[ -n "${SSH_PASSWORD}" && -z "${SERVER_PRIVATE_KEY_PATH}" && -z "${CLIENT_PRIVATE_KEY_PATH}" ]]; then
  if ! command -v "${SSHPASS_BIN}" >/dev/null 2>&1; then
    echo "AEGIS_SSH_PASSWORD is set but sshpass is unavailable (${SSHPASS_BIN})" >&2
    exit 1
  fi
  export SSHPASS="${SSH_PASSWORD}"
  SSH_PREFIX=("${SSHPASS_BIN}" -e)
  SSH_OPTS+=(-o PreferredAuthentications=password -o PubkeyAuthentication=no)
  SCP_OPTS+=(-o PreferredAuthentications=password -o PubkeyAuthentication=no)
else
  SSH_OPTS+=(-o BatchMode=yes)
  SCP_OPTS+=(-o BatchMode=yes)
fi

LOCAL_WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/aegis-two-vps.XXXXXX")"
BUNDLE_LOCAL_PATH="${LOCAL_WORK_DIR}/client-bundle.tar.gz"
trap 'rm -rf "${LOCAL_WORK_DIR}"' EXIT

step() {
  printf '\n==> %s\n' "$*"
}

quote_remote_args() {
  local quoted=""
  local arg=""
  for arg in "$@"; do
    if [[ -n "${quoted}" ]]; then
      quoted+=" "
    fi
    quoted+="$(printf '%q' "${arg}")"
  done
  printf '%s\n' "${quoted}"
}

remote_spec() {
  local host="$1"
  printf '%s@%s\n' "${SSH_USER}" "${host}"
}

private_key_for_host() {
  local host="$1"
  if [[ "${host}" == "${SERVER_HOST}" && -n "${SERVER_PRIVATE_KEY_PATH}" ]]; then
    printf '%s\n' "${SERVER_PRIVATE_KEY_PATH}"
    return 0
  fi
  if [[ "${host}" == "${CLIENT_HOST}" && -n "${CLIENT_PRIVATE_KEY_PATH}" ]]; then
    printf '%s\n' "${CLIENT_PRIVATE_KEY_PATH}"
    return 0
  fi
  printf '%s\n' ""
}

run_ssh() {
  local host="$1"
  local port="$2"
  shift 2
  local private_key=""
  local host_ssh_opts=("${SSH_OPTS[@]}")
  private_key="$(private_key_for_host "${host}")"
  if [[ -n "${private_key}" ]]; then
    host_ssh_opts+=(-i "${private_key}")
  fi
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    if [[ -n "${private_key}" ]]; then
      printf '[dry-run] ssh -i %s -p %s %s %s\n' "${private_key}" "${port}" "$(remote_spec "${host}")" "$(quote_remote_args "$@")"
    else
      printf '[dry-run] ssh -p %s %s %s\n' "${port}" "$(remote_spec "${host}")" "$(quote_remote_args "$@")"
    fi
    return 0
  fi
  if (( ${#SSH_PREFIX[@]} != 0 )); then
    "${SSH_PREFIX[@]}" "${SSH_BIN}" "${host_ssh_opts[@]}" -p "${port}" "$(remote_spec "${host}")" "$@"
  else
    "${SSH_BIN}" "${host_ssh_opts[@]}" -p "${port}" "$(remote_spec "${host}")" "$@"
  fi
}

run_ssh_script() {
  local host="$1"
  local port="$2"
  shift 2
  local remote_args=""
  local private_key=""
  local host_ssh_opts=("${SSH_OPTS[@]}")
  remote_args="$(quote_remote_args "$@")"
  private_key="$(private_key_for_host "${host}")"
  if [[ -n "${private_key}" ]]; then
    host_ssh_opts+=(-i "${private_key}")
  fi
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    if [[ -n "${private_key}" ]]; then
      printf '[dry-run] ssh -i %s -p %s %s bash -s -- %s <...>\n' "${private_key}" "${port}" "$(remote_spec "${host}")" "${remote_args}"
    else
      printf '[dry-run] ssh -p %s %s bash -s -- %s <...>\n' "${port}" "$(remote_spec "${host}")" "${remote_args}"
    fi
    return 0
  fi
  if (( ${#SSH_PREFIX[@]} != 0 )); then
    "${SSH_PREFIX[@]}" "${SSH_BIN}" "${host_ssh_opts[@]}" -p "${port}" "$(remote_spec "${host}")" "bash -s -- ${remote_args}"
  else
    "${SSH_BIN}" "${host_ssh_opts[@]}" -p "${port}" "$(remote_spec "${host}")" "bash -s -- ${remote_args}"
  fi
}

run_scp_from_remote() {
  local host="$1"
  local port="$2"
  local remote_path="$3"
  local local_path="$4"
  local private_key=""
  local host_scp_opts=("${SCP_OPTS[@]}")
  private_key="$(private_key_for_host "${host}")"
  if [[ -n "${private_key}" ]]; then
    host_scp_opts+=(-i "${private_key}")
  fi
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    if [[ -n "${private_key}" ]]; then
      printf '[dry-run] scp -i %s -P %s %s:%s %s\n' "${private_key}" "${port}" "$(remote_spec "${host}")" "${remote_path}" "${local_path}"
    else
      printf '[dry-run] scp -P %s %s:%s %s\n' "${port}" "$(remote_spec "${host}")" "${remote_path}" "${local_path}"
    fi
    return 0
  fi
  if (( ${#SSH_PREFIX[@]} != 0 )); then
    "${SSH_PREFIX[@]}" "${SCP_BIN}" "${host_scp_opts[@]}" -P "${port}" "$(remote_spec "${host}"):${remote_path}" "${local_path}"
  else
    "${SCP_BIN}" "${host_scp_opts[@]}" -P "${port}" "$(remote_spec "${host}"):${remote_path}" "${local_path}"
  fi
}

run_scp_to_remote() {
  local local_path="$1"
  local host="$2"
  local port="$3"
  local remote_path="$4"
  local private_key=""
  local host_scp_opts=("${SCP_OPTS[@]}")
  private_key="$(private_key_for_host "${host}")"
  if [[ -n "${private_key}" ]]; then
    host_scp_opts+=(-i "${private_key}")
  fi
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    if [[ -n "${private_key}" ]]; then
      printf '[dry-run] scp -i %s -P %s %s %s:%s\n' "${private_key}" "${port}" "${local_path}" "$(remote_spec "${host}")" "${remote_path}"
    else
      printf '[dry-run] scp -P %s %s %s:%s\n' "${port}" "${local_path}" "$(remote_spec "${host}")" "${remote_path}"
    fi
    return 0
  fi
  if (( ${#SSH_PREFIX[@]} != 0 )); then
    "${SSH_PREFIX[@]}" "${SCP_BIN}" "${host_scp_opts[@]}" -P "${port}" "${local_path}" "$(remote_spec "${host}"):${remote_path}"
  else
    "${SCP_BIN}" "${host_scp_opts[@]}" -P "${port}" "${local_path}" "$(remote_spec "${host}"):${remote_path}"
  fi
}

require_local_tool() {
  local tool="$1"
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "Required local tool is missing: ${tool}" >&2
    exit 1
  fi
}

verify_remote_debian_family() {
  local host="$1"
  local port="$2"
  local label="$3"
  local remote_cmd='set -euo pipefail; . /etc/os-release; printf "%s|%s\n" "${ID:-unknown}" "${ID_LIKE:-}"'

  if [[ "${DRY_RUN}" -eq 1 ]]; then
    printf '[dry-run] verify %s host family via /etc/os-release\n' "${label}"
    return 0
  fi

  local result=""
  result="$(run_ssh "${host}" "${port}" "${remote_cmd}")"
  local remote_id="${result%%|*}"
  local remote_like="${result#*|}"
  case " ${remote_id} ${remote_like} " in
    *" debian "*|*" ubuntu "*)
      printf '%s host family: %s\n' "${label}" "${remote_id}"
      ;;
    *)
      echo "${label} host must be debian/ubuntu-like, got id=${remote_id} like=${remote_like}" >&2
      exit 1
      ;;
  esac
}

install_remote_bootstrap_role() {
  local host="$1"
  local port="$2"
  local role="$3"
  local server_name="$4"
  local relay_address="$5"
  local bundle_path="$6"

  run_ssh_script "${host}" "${port}" "${role}" "${server_name}" "${relay_address}" "${bundle_path}" "${MANIFEST_URL}" "${BOOTSTRAP_URL}" <<'EOF'
set -euo pipefail

ROLE="$1"
SERVER_NAME="$2"
RELAY_ADDRESS="$3"
BUNDLE_PATH="$4"
MANIFEST_URL="$5"
BOOTSTRAP_URL="$6"

tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/aegis-bootstrap.XXXXXX")"
trap 'rm -rf "${tmp_dir}"' EXIT
bootstrap_path="${tmp_dir}/bootstrap-install.sh"

if command -v curl >/dev/null 2>&1; then
  curl -fsSL "${BOOTSTRAP_URL}" -o "${bootstrap_path}"
elif command -v wget >/dev/null 2>&1; then
  wget -qO "${bootstrap_path}" "${BOOTSTRAP_URL}"
else
  echo "curl or wget is required to fetch ${BOOTSTRAP_URL}" >&2
  exit 1
fi

chmod +x "${bootstrap_path}"
args=("${ROLE}" "--force")
if [[ -n "${MANIFEST_URL}" ]]; then
  args+=("--manifest-url" "${MANIFEST_URL}")
fi
if [[ "${ROLE}" == "server" ]]; then
  args+=("--relay-address" "${RELAY_ADDRESS}" "--server-name" "${SERVER_NAME}")
else
  args+=("--bundle" "${BUNDLE_PATH}")
fi

"${bootstrap_path}" "${args[@]}"
EOF
}

run_remote_post_checks() {
  local host="$1"
  local port="$2"
  local role="$3"
  local relay_address="$4"
  local bundle_path="$5"

  run_ssh_script "${host}" "${port}" "${role}" "${relay_address}" "${bundle_path}" <<'EOF'
set -euo pipefail

ROLE="$1"
RELAY_ADDRESS="$2"
BUNDLE_PATH="$3"

wait_for_active_unit() {
  local unit_name="$1"
  local attempts="${2:-20}"
  local delay_secs="${3:-1}"
  local index=0
  while (( index < attempts )); do
    if systemctl is-active --quiet "${unit_name}"; then
      return 0
    fi
    sleep "${delay_secs}"
    index=$((index + 1))
  done
  systemctl status "${unit_name}" --no-pager || true
  return 1
}

ensure_active_unit() {
  local unit_name="$1"
  systemctl daemon-reload
  systemctl enable --now "${unit_name}"
  wait_for_active_unit "${unit_name}"
}

if [[ "${ROLE}" == "server" ]]; then
  ensure_active_unit aegis-server.service
  test -f /etc/aegis/server/aegis-server.toml
  test -f "${BUNDLE_PATH}"
  ss -ltn | awk '$4 ~ /:8443$/ {found=1} END {exit found ? 0 : 1}'
  journalctl -u aegis-server.service -n 10 --no-pager || true
else
  ensure_active_unit aegis-client.service
  test -f /etc/aegis/client/aegis.toml
  test -f /var/log/aegis-client/runtime-events.jsonl
  client_listen="$(awk '
    function trim(value) {
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
      return value
    }
    function quoted_value(line) {
      value = line
      sub(/^[^=]*=[[:space:]]*"/, "", value)
      sub(/".*$/, "", value)
      return value
    }
    /^[[:space:]]*\[/ {
      section = trim($0)
      next
    }
    section == "[ingress]" && /^[[:space:]]*primary[[:space:]]*=/ {
      primary = quoted_value($0)
      next
    }
    section == "[ingress.wide]" && /^[[:space:]]*listen[[:space:]]*=/ {
      wide_listen = quoted_value($0)
      next
    }
    section == "[socks]" && /^[[:space:]]*listen[[:space:]]*=/ {
      socks_listen = quoted_value($0)
      next
    }
    END {
      if (primary == "") {
        primary = "socks5"
      }
      if (primary == "wide") {
        print wide_listen != "" ? wide_listen : "0.0.0.0:15080"
      } else {
        print socks_listen != "" ? socks_listen : "127.0.0.1:1080"
      }
    }
  ' /etc/aegis/client/aegis.toml)"
  client_port="${client_listen##*:}"
  printf 'client expected listener from config: %s\n' "${client_listen}"
  ss -ltn | awk -v port=":${client_port}" '$4 ~ port "$" {found=1} END {exit found ? 0 : 1}'
  grep -F "server = \"${RELAY_ADDRESS}\"" /etc/aegis/client/aegis.toml >/dev/null
  journalctl -u aegis-client.service -n 10 --no-pager || true
fi
EOF
}

if [[ "${DRY_RUN}" -eq 0 ]]; then
  require_local_tool "${SSH_BIN}"
  require_local_tool "${SCP_BIN}"
fi

step "Verify remote host families"
verify_remote_debian_family "${SERVER_HOST}" "${SERVER_PORT}" "server"
verify_remote_debian_family "${CLIENT_HOST}" "${CLIENT_PORT}" "client"

step "Purge server host"
run_ssh_script "${SERVER_HOST}" "${SERVER_PORT}" all --force < "${PURGE_SCRIPT}"

step "Purge client host"
run_ssh_script "${CLIENT_HOST}" "${CLIENT_PORT}" all --force < "${PURGE_SCRIPT}"

step "Install aegis-server from public release path"
install_remote_bootstrap_role "${SERVER_HOST}" "${SERVER_PORT}" server "${SERVER_NAME}" "${RELAY_ADDRESS}" ""

step "Download generated client bundle from server host"
run_scp_from_remote "${SERVER_HOST}" "${SERVER_PORT}" "${SERVER_BUNDLE_PATH}" "${BUNDLE_LOCAL_PATH}"

step "Upload client bundle to client host"
run_scp_to_remote "${BUNDLE_LOCAL_PATH}" "${CLIENT_HOST}" "${CLIENT_PORT}" "${CLIENT_REMOTE_BUNDLE}"

step "Install aegis-client from server-generated bundle"
install_remote_bootstrap_role "${CLIENT_HOST}" "${CLIENT_PORT}" client "${SERVER_NAME}" "${RELAY_ADDRESS}" "${CLIENT_REMOTE_BUNDLE}"

step "Verify server post-install contract"
run_remote_post_checks "${SERVER_HOST}" "${SERVER_PORT}" server "${RELAY_ADDRESS}" "${SERVER_BUNDLE_PATH}"

step "Verify client post-install contract"
run_remote_post_checks "${CLIENT_HOST}" "${CLIENT_PORT}" client "${RELAY_ADDRESS}" "${SERVER_BUNDLE_PATH}"

step "Two-VPS redeploy flow completed"
