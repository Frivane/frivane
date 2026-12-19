#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="${HOME}/.cargo/bin:${PATH}"

python3 -I -B "${ROOT}/scripts/test-verify-deb-archive-ownership.py"

if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "dpkg-deb is required" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/aegis-deb-contract.XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT

# This package is built and inspected only on the current contract host.
# shellcheck source=scripts/lib/test-host-release-abi.sh
. "${ROOT}/scripts/lib/test-host-release-abi.sh"
aegis_test_use_host_release_abi "deb-package contract"
"${ROOT}/scripts/build-deb-package.sh" "${TMP_DIR}" >/dev/null

# shellcheck source=scripts/lib/host-arch.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib/host-arch.sh"
ARCH="$(host_arch)"
DEB_ARCH="$(map_deb_arch "${ARCH}")"
VERSION="$(cargo run -q -p aegis-measure -- print-cargo-package-version --root "${ROOT}" --package-name aegis-server)"

DEB_PATH="${TMP_DIR}/frivane_${VERSION}_${DEB_ARCH}.deb"
DEB_SHA256_PATH="${DEB_PATH}.sha256"
MANIFEST_PATH="${TMP_DIR}/deb-package.manifest.json"
EXTRACT_DIR="${TMP_DIR}/extract"
CTRL_DIR="${TMP_DIR}/control"

bash "${ROOT}/scripts/verify-deb-archive-ownership" "${DEB_PATH}"

# dpkg removes a listed directory no other package lists once it is empty
# (r1203/r1205: apt purge removed a stock /usr/local/bin). Every directory the
# combined DEB lists must be AEGIS-named.
dpkg-deb --contents "${DEB_PATH}" | python3 -I -B -c '
import os, sys
shared = []
for line in sys.stdin:
    if not line.startswith("d"):
        continue
    name = os.path.normpath(line.split()[-1])
    if not any(part == "aegis" or part.startswith("aegis-") for part in name.split("/")):
        shared.append(name)
if shared:
    raise SystemExit("combined DEB lists shared directories: " + " ".join(shared))
'

dpkg-deb -x "${DEB_PATH}" "${EXTRACT_DIR}"
dpkg-deb -e "${DEB_PATH}" "${CTRL_DIR}"
[[ "$(dpkg-deb -f "$DEB_PATH" Package)" == frivane ]]
for role in client server debian13; do
  [[ "$(readlink "$EXTRACT_DIR/usr/local/bin/frivane-$role")" == "aegis-$role" ]]
done
for field in Breaks Replaces; do
  [[ "$(dpkg-deb -f "$DEB_PATH" "$field")" == "aegis (<< $VERSION)" ]]
done
[[ "$(dpkg-deb -f "$DEB_PATH" Provides)" == "aegis (= $VERSION)" ]]

python3 -I -B "${ROOT}/scripts/deb-shlibdeps.py" --stage "${EXTRACT_DIR}" \
  --arch "${DEB_ARCH}" --check-control "${CTRL_DIR}/control"
python3 -I -B - "${CTRL_DIR}/control" <<'PY'
from pathlib import Path
import re
import sys
control = Path(sys.argv[1]).read_text()
for library in ('libc6', 'libgcc-s1'):
    assert re.search(r'\b' + library + r' \(>= [0-9][^)]*\)', control), library
PY

cargo run -q -p aegis-measure -- check-deb-package-contract-artifacts \
  --deb-path "${DEB_PATH}" \
  --deb-sha256-path "${DEB_SHA256_PATH}" \
  --manifest-path "${MANIFEST_PATH}" \
  --extract-dir "${EXTRACT_DIR}" \
  --control-dir "${CTRL_DIR}" \
  --version "${VERSION}" \
  --deb-arch "${DEB_ARCH}"

# The manifest ships with the delivery: the temporary package root of one build
# must not reach it, or two builds of one source differ and name the builder.
python3 -I -B - "${MANIFEST_PATH}" <<'PY'
import json
import sys
from pathlib import Path


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


manifest = json.loads(Path(sys.argv[1]).read_text())
builder = sorted(text for text in strings(manifest)
                 if text.startswith('/') and not text.startswith('/usr/'))
if builder:
    raise SystemExit('combined DEB manifest names builder paths: ' + ' '.join(builder))
PY

if command -v systemd-analyze >/dev/null 2>&1; then
  VERIFY_ROOT="${TMP_DIR}/verify-root"
  cp -R "${EXTRACT_DIR}/." "${VERIFY_ROOT}"
  mkdir -p "${VERIFY_ROOT}/usr/lib/systemd/system"
  cat > "${VERIFY_ROOT}/usr/lib/systemd/system/sysinit.target" <<'EOF'
[Unit]
Description=Stub sysinit target for deb verification
EOF
  cat > "${VERIFY_ROOT}/usr/lib/systemd/system/network.target" <<'EOF'
[Unit]
Description=Stub network target for deb verification
EOF
  cat > "${VERIFY_ROOT}/usr/lib/systemd/system/network-online.target" <<'EOF'
[Unit]
Description=Stub network-online target for deb verification
After=network.target
Wants=network.target
EOF
  cat > "${VERIFY_ROOT}/usr/lib/systemd/system/multi-user.target" <<'EOF'
[Unit]
Description=Stub multi-user target for deb verification
After=sysinit.target
EOF

  systemd-analyze verify --root="${VERIFY_ROOT}" \
    "${VERIFY_ROOT}/usr/lib/systemd/system/aegis-server.service" \
    "${VERIFY_ROOT}/usr/lib/systemd/system/aegis-client.service" >/dev/null
fi

echo "PASS: deb package contract"
