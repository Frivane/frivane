#!/usr/bin/env bash
# Dry-run contract for the two-VPS release redeploy helper.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="${ROOT}/scripts/redeploy-two-vps-release.sh"
tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/aegis-redeploy-contract.XXXXXX")"
trap 'rm -rf "${tmpdir}"' EXIT

output_path="${tmpdir}/stdout.txt"
server_key="${tmpdir}/server.key"
client_key="${tmpdir}/client.key"

: > "${server_key}"
: > "${client_key}"

/bin/bash "${SCRIPT}" \
  --server-host 203.0.113.212 \
  --client-host 203.0.113.220 \
  --ssh-user root \
  --server-private-key-path "${server_key}" \
  --client-private-key-path "${client_key}" \
  --server-name 203.0.113.212 \
  --relay-address 203.0.113.212:8443 \
  --dry-run > "${output_path}"

require_output() {
  local snippet="$1"
  if ! grep -Fq -- "${snippet}" "${output_path}"; then
    echo "missing redeploy dry-run output: ${snippet}" >&2
    exit 1
  fi
}

reject_output() {
  local snippet="$1"
  if grep -Fq -- "${snippet}" "${output_path}"; then
    echo "unexpected redeploy dry-run output: ${snippet}" >&2
    exit 1
  fi
}

require_script() {
  local snippet="$1"
  if ! grep -Fq -- "${snippet}" "${SCRIPT}"; then
    echo "missing redeploy script snippet: ${snippet}" >&2
    exit 1
  fi
}

reject_script() {
  local snippet="$1"
  if grep -Fq -- "${snippet}" "${SCRIPT}"; then
    echo "unexpected redeploy script snippet: ${snippet}" >&2
    exit 1
  fi
}

require_output "Verify remote host families"
require_output "Purge server host"
require_output "Purge client host"
require_output "Install aegis-server from public release path"
require_output "Download generated client bundle from server host"
require_output "Install aegis-client from server-generated bundle"
require_output "Verify client post-install contract"
require_output "ssh -i "
reject_output "ssh -p 22 root@203.0.113.212 bash -s -- all --force <...>"
reject_output "scp -P 22 root@203.0.113.212:/etc/aegis/server/client-bundle.tar.gz"
require_output "root@203.0.113.212:/etc/aegis/server/client-bundle.tar.gz"
require_output "scp -i "
require_output "/tmp/aegis-client-bundle.tar.gz"
require_script "client expected listener from config"
require_script "127.0.0.1:1080"
require_script "0.0.0.0:15080"
reject_script 'ss -ltn | awk '\''$4 ~ /:15080$/'

echo "PASS: two-VPS redeploy helper contract"
