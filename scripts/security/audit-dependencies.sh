#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
POLICY="${ROOT}/scripts/security/cargo-audit.toml"
LOCKFILES=(
  Cargo.lock
  tools/macos/aegis-network-extension/Cargo.lock
  third_party/h2/Cargo.lock
  third_party/quinn-proto/Cargo.lock
)
python3 -I -B "${ROOT}/scripts/security/check-audit-lock-coverage.py" \
  --root "${ROOT}" "${LOCKFILES[@]}"
AUDIT_WORKDIR="$(mktemp -d)"
trap 'rm -rf "${AUDIT_WORKDIR}"' EXIT
mkdir "${AUDIT_WORKDIR}/.cargo"
cp "${POLICY}" "${AUDIT_WORKDIR}/.cargo/audit.toml"
# cargo-audit 0.22.2 discovers policy by working directory. Isolate it from
# ignored editor/local Cargo configuration without weakening the audit.
cd "${AUDIT_WORKDIR}"
for lockfile in "${LOCKFILES[@]}"; do
  cargo audit --deny warnings --file "${ROOT}/${lockfile}" "$@"
done
