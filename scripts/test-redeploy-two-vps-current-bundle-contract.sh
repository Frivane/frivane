#!/usr/bin/env bash
# Dry-run contract for current-build two-VPS redeploy helper.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="${ROOT}/scripts/redeploy-two-vps-current-bundle.sh"
tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/aegis-current-redeploy-contract.XXXXXX")"
trap 'rm -rf "${tmpdir}"' EXIT

output_path="${tmpdir}/stdout.txt"
server_key="${tmpdir}/server.key"
client_key="${tmpdir}/client.key"
bundle_archive="${tmpdir}/aegis-current-linux-x86_64.tar.gz"

: > "${server_key}"
: > "${client_key}"
: > "${bundle_archive}"

/bin/bash "${SCRIPT}" \
  --server-host 203.0.113.212 \
  --client-host 203.0.113.214 \
  --ssh-user root \
  --server-private-key-path "${server_key}" \
  --client-private-key-path "${client_key}" \
  --server-name 203.0.113.212 \
  --relay-address 203.0.113.212:8443 \
  --relay-endpoint 203.0.113.212:8443,relay-a.example.org \
  --relay-endpoint 203.0.113.212:9443,relay-b.example.org,203.0.113.212:9443 \
  --relay-transport-priority https_ws,grpc_stream \
  --bundle-archive "${bundle_archive}" \
  --set-client-wire-caps \
  --dry-run > "${output_path}"

require_output() {
  local snippet="$1"
  if ! grep -Fq -- "${snippet}" "${output_path}"; then
    echo "missing current redeploy dry-run output: ${snippet}" >&2
    exit 1
  fi
}

reject_output() {
  local snippet="$1"
  if grep -Fq -- "${snippet}" "${output_path}"; then
    echo "unexpected current redeploy dry-run output: ${snippet}" >&2
    exit 1
  fi
}

require_script() {
  local snippet="$1"
  if ! grep -Fq -- "${snippet}" "${SCRIPT}"; then
    echo "missing current redeploy script snippet: ${snippet}" >&2
    exit 1
  fi
}

require_output "Verify remote host families"
require_output "Purge server host"
require_output "Purge client host"
require_output "Upload current-build bundle to server host"
require_output "Install current-build aegis-server bundle"
require_output "Download generated client bundle from server host"
require_output "Upload current-build bundle and client bundle to client host"
require_output "Install current-build aegis-client bundle"
require_output "Verify current-build services"
require_output "Two-VPS current-build redeploy flow completed"
require_output "ssh -i "
require_output "scp -i "
require_output "${bundle_archive}"
require_output "./install.sh\\ server\\ --force"
if [[ "$(grep -Fo -- "--relay-endpoint" "${output_path}" | wc -l | tr -d ' ')" -lt 2 ]]; then
  echo "expected at least two relay endpoint dry-run args" >&2
  exit 1
fi
require_output "--relay-transport-priority"
require_output "https_ws\\,grpc_stream"
require_output "203.0.113.212:8443\\,relay-a.example.org"
require_output "203.0.113.212:9443\\,relay-b.example.org\\,203.0.113.212:9443"
require_output "./install.sh\\ client\\ --force\\ --bundle"
require_output "/tmp/aegis-client-bundle.tar.gz"
reject_output "file:///tmp/aegis-client-bundle.tar.gz"
reject_output "--bundle-url"
require_output "setcap\\ cap_net_admin\\,cap_net_raw+ep\\ /usr/local/bin/aegis-client"
reject_output "public release path"
reject_output "https://github.com/example-org/aegis-release"
reject_output "https://github.com/Frivane/frivane"
require_script "purge-installed-aegis.sh"
require_script "--set-client-wire-caps"
require_script "--relay-endpoint"
require_script "--relay-transport-priority"

echo "PASS: two-VPS current-build redeploy helper contract"
