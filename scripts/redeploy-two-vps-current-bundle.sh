#!/usr/bin/env bash
# Orchestrate a clean two-VPS redeploy from a locally built release bundle.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PURGE_SCRIPT="${ROOT}/scripts/purge-installed-aegis.sh"

usage() {
  cat <<'EOF'
Usage:
  scripts/redeploy-two-vps-current-bundle.sh \
    --server-host <host> \
    --client-host <host> \
    --ssh-user <user> \
    --bundle-archive <aegis-...linux-...tar.gz> \
    [--server-port <port>] \
    [--client-port <port>] \
    [--server-private-key-path <path>] \
    [--client-private-key-path <path>] \
    [--server-name <tls-name>] \
    [--relay-address <host:port>] \
    [--relay-endpoint <server,server_name[,masque_server]>] \
    [--relay-transport-priority <comma-list>] \
    [--set-client-wire-caps] \
    [--dry-run]

Flow:
  1. Stream the local purge helper to both hosts and execute it with --force.
  2. Upload and install the local current-build bundle on the server host.
  3. Download the generated client bundle from the server host.
  4. Upload the same current-build bundle plus client bundle to the client host.
  5. Install the client from the current-build binary bundle and server bundle.
EOF
}

SERVER_HOST=""
CLIENT_HOST=""
SSH_USER=""
BUNDLE_ARCHIVE=""
SERVER_PORT=22
CLIENT_PORT=22
SERVER_PRIVATE_KEY_PATH=""
CLIENT_PRIVATE_KEY_PATH=""
SERVER_NAME=""
RELAY_ADDRESS=""
RELAY_ENDPOINT_ARGS=()
RELAY_TRANSPORT_PRIORITY=""
SET_CLIENT_WIRE_CAPS=0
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
    --bundle-archive)
      BUNDLE_ARCHIVE="$2"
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
    --relay-endpoint)
      RELAY_ENDPOINT_ARGS+=("$2")
      shift 2
      ;;
    --relay-transport-priority)
      RELAY_TRANSPORT_PRIORITY="$2"
      shift 2
      ;;
    --set-client-wire-caps)
      SET_CLIENT_WIRE_CAPS=1
      shift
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

if [[ -z "${SERVER_HOST}" || -z "${CLIENT_HOST}" || -z "${SSH_USER}" || -z "${BUNDLE_ARCHIVE}" ]]; then
  usage >&2
  exit 1
fi
if [[ ! "${SERVER_PORT}" =~ ^[0-9]+$ || ! "${CLIENT_PORT}" =~ ^[0-9]+$ ]]; then
  echo "SSH ports must be numeric" >&2
  exit 1
fi
if [[ ! -f "${BUNDLE_ARCHIVE}" ]]; then
  echo "Bundle archive not found: ${BUNDLE_ARCHIVE}" >&2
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
if [[ ! -f "${PURGE_SCRIPT}" ]]; then
  echo "Local purge helper not found: ${PURGE_SCRIPT}" >&2
  exit 1
fi
if [[ -z "${SERVER_NAME}" ]]; then
  SERVER_NAME="${SERVER_HOST}"
fi
if [[ -z "${RELAY_ADDRESS}" ]]; then
  RELAY_ADDRESS="${SERVER_HOST}:8443"
fi

SSH_BIN="${AEGIS_REDEPLOY_SSH_BIN:-ssh}"
SCP_BIN="${AEGIS_REDEPLOY_SCP_BIN:-scp}"
SSH_OPTS=(-o StrictHostKeyChecking=accept-new -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o ConnectTimeout=15 -o BatchMode=yes)
SCP_OPTS=(-o StrictHostKeyChecking=accept-new -o ConnectTimeout=15 -o BatchMode=yes)
SERVER_CLIENT_BUNDLE_PATH="${AEGIS_SERVER_CLIENT_BUNDLE_PATH:-/etc/aegis/server/client-bundle.tar.gz}"
REMOTE_ARCHIVE="${AEGIS_CURRENT_BUNDLE_REMOTE_ARCHIVE:-/tmp/aegis-current-bundle.tar.gz}"
REMOTE_EXTRACT_ROOT="${AEGIS_CURRENT_BUNDLE_REMOTE_EXTRACT_ROOT:-/tmp/aegis-current-bundle}"
REMOTE_CLIENT_BUNDLE="${AEGIS_CLIENT_REMOTE_BUNDLE_PATH:-/tmp/aegis-client-bundle.tar.gz}"
LOCAL_WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/aegis-current-two-vps.XXXXXX")"
LOCAL_CLIENT_BUNDLE="${LOCAL_WORK_DIR}/client-bundle.tar.gz"
trap 'rm -rf "${LOCAL_WORK_DIR}"' EXIT

step() {
  printf '\n==> %s\n' "$*"
}

quote_args() {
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
      printf '[dry-run] ssh -i %s -p %s %s %s\n' "${private_key}" "${port}" "$(remote_spec "${host}")" "$(quote_args "$@")"
    else
      printf '[dry-run] ssh -p %s %s %s\n' "${port}" "$(remote_spec "${host}")" "$(quote_args "$@")"
    fi
    return 0
  fi
  "${SSH_BIN}" "${host_ssh_opts[@]}" -p "${port}" "$(remote_spec "${host}")" "$@"
}

run_ssh_file() {
  local host="$1"
  local port="$2"
  local script_path="$3"
  shift 3
  local private_key=""
  local host_ssh_opts=("${SSH_OPTS[@]}")
  local remote_args=""
  private_key="$(private_key_for_host "${host}")"
  remote_args="$(quote_args "$@")"
  if [[ -n "${private_key}" ]]; then
    host_ssh_opts+=(-i "${private_key}")
  fi
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    if [[ -n "${private_key}" ]]; then
      printf '[dry-run] ssh -i %s -p %s %s bash -s -- %s < %s\n' "${private_key}" "${port}" "$(remote_spec "${host}")" "${remote_args}" "${script_path}"
    else
      printf '[dry-run] ssh -p %s %s bash -s -- %s < %s\n' "${port}" "$(remote_spec "${host}")" "${remote_args}" "${script_path}"
    fi
    return 0
  fi
  "${SSH_BIN}" "${host_ssh_opts[@]}" -p "${port}" "$(remote_spec "${host}")" "bash -s -- ${remote_args}" < "${script_path}"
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
  "${SCP_BIN}" "${host_scp_opts[@]}" -P "${port}" "${local_path}" "$(remote_spec "${host}"):${remote_path}"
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
  "${SCP_BIN}" "${host_scp_opts[@]}" -P "${port}" "$(remote_spec "${host}"):${remote_path}" "${local_path}"
}

install_remote_server_bundle() {
  local endpoint_args=""
  local transport_priority_arg=""
  local endpoint=""
  for endpoint in "${RELAY_ENDPOINT_ARGS[@]:-}"; do
    endpoint_args+=" --relay-endpoint '${endpoint}'"
  done
  if [[ -n "${RELAY_TRANSPORT_PRIORITY}" ]]; then
    transport_priority_arg=" --relay-transport-priority '${RELAY_TRANSPORT_PRIORITY}'"
  fi
  run_ssh "${SERVER_HOST}" "${SERVER_PORT}" "set -euo pipefail; rm -rf '${REMOTE_EXTRACT_ROOT}'; mkdir -p '${REMOTE_EXTRACT_ROOT}'; tar -xzf '${REMOTE_ARCHIVE}' -C '${REMOTE_EXTRACT_ROOT}'; bundle_dir=\"\$(find '${REMOTE_EXTRACT_ROOT}' -mindepth 1 -maxdepth 1 -type d | sed -n '1p')\"; cd \"\${bundle_dir}\"; transport_priority_arg=\"${transport_priority_arg}\"; if [[ -n \"\${transport_priority_arg}\" ]] && ! grep -q -- '--relay-transport-priority' ./install.sh; then transport_priority_arg=\"\"; fi; ./install.sh server --force --relay-address '${RELAY_ADDRESS}' --server-name '${SERVER_NAME}'${endpoint_args}\${transport_priority_arg}"
}

install_remote_client_bundle() {
  local cap_cmd=""
  if [[ "${SET_CLIENT_WIRE_CAPS}" -eq 1 ]]; then
    cap_cmd="if command -v setcap >/dev/null 2>&1; then setcap cap_net_admin,cap_net_raw+ep /usr/local/bin/aegis-client || true; getcap /usr/local/bin/aegis-client || true; fi;"
  fi
  run_ssh "${CLIENT_HOST}" "${CLIENT_PORT}" "set -euo pipefail; rm -rf '${REMOTE_EXTRACT_ROOT}'; mkdir -p '${REMOTE_EXTRACT_ROOT}'; tar -xzf '${REMOTE_ARCHIVE}' -C '${REMOTE_EXTRACT_ROOT}'; bundle_dir=\"\$(find '${REMOTE_EXTRACT_ROOT}' -mindepth 1 -maxdepth 1 -type d | sed -n '1p')\"; cd \"\${bundle_dir}\"; ./install.sh client --force --bundle '${REMOTE_CLIENT_BUNDLE}'; ${cap_cmd} systemctl daemon-reload; systemctl restart aegis-client.service"
}

if [[ "${DRY_RUN}" -eq 0 ]]; then
  command -v "${SSH_BIN}" >/dev/null 2>&1 || { echo "Required local tool is missing: ${SSH_BIN}" >&2; exit 1; }
  command -v "${SCP_BIN}" >/dev/null 2>&1 || { echo "Required local tool is missing: ${SCP_BIN}" >&2; exit 1; }
fi

step "Verify remote host families"
run_ssh "${SERVER_HOST}" "${SERVER_PORT}" '. /etc/os-release; printf "server host family: %s\n" "${ID:-unknown}"'
run_ssh "${CLIENT_HOST}" "${CLIENT_PORT}" '. /etc/os-release; printf "client host family: %s\n" "${ID:-unknown}"'

step "Purge server host"
run_ssh_file "${SERVER_HOST}" "${SERVER_PORT}" "${PURGE_SCRIPT}" all --force

step "Purge client host"
run_ssh_file "${CLIENT_HOST}" "${CLIENT_PORT}" "${PURGE_SCRIPT}" all --force

step "Upload current-build bundle to server host"
run_scp_to_remote "${BUNDLE_ARCHIVE}" "${SERVER_HOST}" "${SERVER_PORT}" "${REMOTE_ARCHIVE}"

step "Install current-build aegis-server bundle"
install_remote_server_bundle

step "Download generated client bundle from server host"
run_scp_from_remote "${SERVER_HOST}" "${SERVER_PORT}" "${SERVER_CLIENT_BUNDLE_PATH}" "${LOCAL_CLIENT_BUNDLE}"

step "Upload current-build bundle and client bundle to client host"
run_scp_to_remote "${BUNDLE_ARCHIVE}" "${CLIENT_HOST}" "${CLIENT_PORT}" "${REMOTE_ARCHIVE}"
run_scp_to_remote "${LOCAL_CLIENT_BUNDLE}" "${CLIENT_HOST}" "${CLIENT_PORT}" "${REMOTE_CLIENT_BUNDLE}"

step "Install current-build aegis-client bundle"
install_remote_client_bundle

step "Verify current-build services"
run_ssh "${SERVER_HOST}" "${SERVER_PORT}" "systemctl is-active aegis-server.service; /usr/local/bin/aegis-server --version || true"
run_ssh "${CLIENT_HOST}" "${CLIENT_PORT}" "systemctl is-active aegis-client.service; /usr/local/bin/aegis-client --version || true; test -f /var/log/aegis-client/runtime-events.jsonl"

step "Two-VPS current-build redeploy flow completed"
