#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="${HOME}/.cargo/bin:${PATH}"

usage() {
  cat <<'EOF'
Usage:
  scripts/build-deb-package.sh <output-dir>

Builds a Debian package baseline on top of the canonical package-root layout:
  <output-dir>/frivane_<version>_<arch>.deb
  <output-dir>/frivane_<version>_<arch>.deb.sha256

This is the first package-manager deliverable over the existing release bundle
and package-root layers.
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

if [[ $# -ne 1 ]]; then
  usage >&2
  exit 1
fi

if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "dpkg-deb is required" >&2
  exit 1
fi
if ! command -v dpkg-shlibdeps >/dev/null 2>&1; then
  echo "dpkg-shlibdeps is required (dpkg-dev; provision offline on the build host)" >&2
  exit 1
fi

OUTPUT_DIR="$1"
# shellcheck source=scripts/lib/host-arch.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib/host-arch.sh"
# shellcheck source=scripts/lib/release-path-remap.sh
. "${ROOT}/scripts/lib/release-path-remap.sh"
ARCH="$(host_arch)"

# dpkg removes a directory a package lists once it is empty and no other
# package lists it (r1203/r1205: apt purge removed a stock /usr/local/bin).
# Like the split packages, this DEB lists only AEGIS-named directories: its
# preinst creates an absent shared parent for the unpack and records it, and
# purge removes a recorded parent again only while it is empty. The tools are
# the split builder's own definitions, loaded without its build steps.
SPLIT_DEB_BUILDER="${ROOT}/scripts/build-split-deb-packages.sh"
load_split_shared_parent_tools() {
  local roster tools name
  roster="$(sed -n '/^PACKAGE_SHARED_PARENT_DIRS=($/,/^)$/p' "${SPLIT_DEB_BUILDER}")"
  tools="$(sed -n '/^write_md5sums() {$/,/^build_package() {$/p' "${SPLIT_DEB_BUILDER}" | sed '$d')"
  if [[ -z "${roster}" || -z "${tools}" ]]; then
    echo "split DEB shared-parent tools missing" >&2
    return 1
  fi
  eval "${roster}"
  eval "${tools}"
  for name in package_shared_parents write_shared_parents drop_shared_parent_entries \
              write_server_preinst write_created_parents_remover; do
    if ! declare -F "${name}" >/dev/null; then
      echo "split DEB shared-parent tool missing: ${name}" >&2
      return 1
    fi
  done
  # The combined root also carries the origin guard in /usr/local/sbin and
  # the AEGIS state directories below /var.
  PACKAGE_SHARED_PARENT_DIRS+=("usr/local/sbin" "var" "var/lib" "var/log")
}

# Bind the hooks and drop the shared parents from data.tar. STAGE_DIR and
# DEBIAN_DIR hold the staged tree and its finished control files.
assemble_combined_deb() {
  local unverified_deb="$1" shared_parents
  shared_parents="$(package_shared_parents "${STAGE_DIR}")"
  write_shared_parents "${DEBIAN_DIR}" "${shared_parents}"
  cargo run --locked -q -p aegis-measure -- write-deb-md5-sums \
    --stage-dir "${STAGE_DIR}" \
    --debian-dir "${DEBIAN_DIR}"
  release_dpkg_deb --root-owner-group --build -Zxz "${STAGE_DIR}" "${unverified_deb}" >/dev/null
  drop_shared_parent_entries "${unverified_deb}" "${shared_parents}"
  bash "${ROOT}/scripts/verify-deb-archive-ownership" "${unverified_deb}" >/dev/null
}

DEB_ARCH="$(map_deb_arch "${ARCH}")"
load_split_shared_parent_tools
META="$(cargo run --locked -q -p aegis-measure -- release-package-metadata --root "${ROOT}")"
VERSION="$(printf '%s\n' "${META}" | sed -n '2p')"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/aegis-deb-build.XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT

"${ROOT}/scripts/build-package-root.sh" "${TMP_DIR}" >/dev/null

PACKAGE_ROOT_DIR="${TMP_DIR}/frivane-package-root-${VERSION}-linux-${ARCH}"
ROOTFS_DIR="${PACKAGE_ROOT_DIR}/rootfs"
STAGE_DIR="${TMP_DIR}/deb-stage"
DEBIAN_DIR="${STAGE_DIR}/DEBIAN"
DEB_NAME="frivane_${VERSION}_${DEB_ARCH}.deb"
DEB_PATH="${OUTPUT_DIR}/${DEB_NAME}"
DEB_SHA256_PATH="${DEB_PATH}.sha256"

mkdir -p "${OUTPUT_DIR}"
UNVERIFIED_DIR="$(mktemp -d "${OUTPUT_DIR}/.aegis-deb-unverified.XXXXXX")"
trap 'rm -rf -- "${TMP_DIR}" "${UNVERIFIED_DIR}"' EXIT
mkdir -p "${DEBIAN_DIR}"

cp -R "${ROOTFS_DIR}/." "${STAGE_DIR}/"

for role in client server debian13; do
  ln -s "aegis-$role" "${STAGE_DIR}/usr/local/bin/frivane-$role"
done
DEPENDENCIES="$(python3 -I -B "${ROOT}/scripts/deb-shlibdeps.py" \
  --stage "${STAGE_DIR}" --arch "${DEB_ARCH}" \
  --base 'systemd, ca-certificates, bash, openssl, python3 (>= 3.10), iproute2, nftables, iptables, util-linux, coreutils, xz-utils')"

cat > "${DEBIAN_DIR}/control" <<EOF
Package: frivane
Provides: aegis (= ${VERSION})
Replaces: aegis (<< ${VERSION})
Breaks: aegis (<< ${VERSION})
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: degree team <degree-team@users.noreply.github.com>
Depends: ${DEPENDENCIES}
Description: Frivane relay and Linux-first client runtime
 Frivane packages both relay-server and client runtime roles together as a
 first Debian baseline. This package installs binaries, systemd units,
 env files, helper scripts and examples on top of the canonical package-root
 layout already used by the release bundle pipeline.
EOF

write_server_preinst "${DEBIAN_DIR}/preinst" aegis

cat > "${DEBIAN_DIR}/postinst" <<'EOF'
#!/bin/sh
set -e

command -v systemd-sysusers >/dev/null 2>&1
command -v systemd-tmpfiles >/dev/null 2>&1
systemd-sysusers /usr/lib/sysusers.d/aegis-server.conf
systemd-tmpfiles --create /usr/lib/tmpfiles.d/aegis-server.conf
systemd-tmpfiles --create /usr/lib/tmpfiles.d/aegis-client.conf

# Only contact the booted system manager in the same root. A chroot with a
# bind-mounted /run must not reconfigure host units.
aegis_live_systemd() {
  [ -d /run/systemd/system ] || return 1
  [ -e /proc/1/root ] || return 1
  current_root=$(stat -Lc %d:%i /) || return 1
  init_root=$(stat -Lc %d:%i /proc/1/root) || return 1
  [ "$current_root" = "$init_root" ]
}

if aegis_live_systemd; then
  command -v systemctl >/dev/null 2>&1
  systemctl daemon-reload
  # A package upgrade must preserve an administrator's disabled state.
  if [ "${1:-}" = configure ] && [ -z "${2:-}" ]; then
    systemctl preset --preset-mode=enable-only aegis-server.service
    systemctl preset --preset-mode=enable-only aegis-client.service
  fi
  # F20: an upgraded relay keeps its running sandbox until its next restart;
  # configure never restarts it. Name the new filter and the separate rollback.
  if [ "${1:-}" = configure ] && [ -n "${2:-}" ] &&
     systemctl is-active --quiet aegis-server.service; then
    echo 'aegis-server: the packaged unit now applies a syscall allowlist (SystemCallFilter=@system-service) from the next restart; independent rollback: /usr/share/doc/aegis/README.server.Debian' >&2
  fi
fi

exit 0
EOF

cat > "${DEBIAN_DIR}/prerm" <<'EOF'
#!/bin/sh
set -e

case "${1:-}" in
  remove|deconfigure)
    if command -v systemctl >/dev/null 2>&1; then
      systemctl --no-reload disable --now aegis-server.service >/dev/null 2>&1 || true
      systemctl --no-reload disable --now aegis-client.service >/dev/null 2>&1 || true
      # F20: the capture owner removes aegis-tun0 and its IPv6 routes when it
      # stops; stop it only after its worker.
      systemctl stop aegis-client-capture.service >/dev/null 2>&1 || true
    fi
    ;;
esac

exit 0
EOF

cat > "${DEBIAN_DIR}/postrm" <<'EOF'
#!/bin/sh
set -e

EOF
write_created_parents_remover "${DEBIAN_DIR}/postrm" aegis
cat >> "${DEBIAN_DIR}/postrm" <<'EOF'

case "${1:-}" in
  abort-install)
    aegis_remove_created_parents
    ;;
  purge)
    if command -v systemd-tmpfiles >/dev/null 2>&1; then
      systemd-tmpfiles --remove /usr/lib/tmpfiles.d/aegis-server.conf >/dev/null 2>&1 || true
      systemd-tmpfiles --remove /usr/lib/tmpfiles.d/aegis-client.conf >/dev/null 2>&1 || true
    fi
    aegis_remove_created_parents
    ;;
esac

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi

exit 0
EOF

cat > "${DEBIAN_DIR}/conffiles" <<'EOF'
/etc/default/aegis-server
/etc/default/aegis-client
EOF

chmod 0755 "${DEBIAN_DIR}/preinst" "${DEBIAN_DIR}/postinst" "${DEBIAN_DIR}/prerm" \
  "${DEBIAN_DIR}/postrm"

UNVERIFIED_DEB="${UNVERIFIED_DIR}/${DEB_NAME}"
assemble_combined_deb "${UNVERIFIED_DEB}"

cargo run --locked -q -p aegis-measure -- write-archive-sha256 \
  --archive "${UNVERIFIED_DEB}" \
  --sha256-path "${UNVERIFIED_DIR}/${DEB_NAME}.sha256"

cargo run --locked -q -p aegis-measure -- build-deb-package-manifest \
  --output-dir "${UNVERIFIED_DIR}" \
  --deb-name "${DEB_NAME}" \
  --version "${VERSION}" \
  --deb-arch "${DEB_ARCH}"

verify_release_host_paths "${UNVERIFIED_DEB}"

# The manifest is the completion marker. Previous output stays complete if
# build/ownership/sidecar/manifest validation fails before publication.
rm -f "${OUTPUT_DIR}/deb-package.manifest.json"
mv "${UNVERIFIED_DEB}" "${DEB_PATH}"
mv "${UNVERIFIED_DIR}/${DEB_NAME}.sha256" "${DEB_SHA256_PATH}"
mv "${UNVERIFIED_DIR}/deb-package.manifest.json" "${OUTPUT_DIR}/deb-package.manifest.json"

cat <<EOF
Debian package created
----------------------
Package:
  ${DEB_PATH}

Checksum:
  ${DEB_SHA256_PATH}

Manifest:
  ${OUTPUT_DIR}/deb-package.manifest.json
EOF
