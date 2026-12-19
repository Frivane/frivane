#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="${HOME}/.cargo/bin:${PATH}"
. "${ROOT}/scripts/lib/release-toolchain.sh"

usage() {
  cat <<'EOF'
Usage:
  scripts/build-release-delivery.sh <output-dir> [--channel <name>] [--prerelease true|false] [--debian-revision <positive-integer>]

Builds the Linux release deliverables and writes an external release manifest:
  - release bundle (.tar.gz + .sha256)
  - package-root baseline
  - combined .deb baseline
  - split .deb packages
  - split .rpm packages; a builder with rpmbuild/rpm refuses to finish without them

Outputs:
  <output-dir>/release.manifest.json
EOF
}

if [[ $# -lt 1 ]]; then
  usage >&2
  exit 1
fi

OUTPUT_DIR="$1"
verify_release_toolchain
shift
CHANNEL="stable"
PRERELEASE="false"
DEBIAN_REVISION=""
GIT_SHA="${AEGIS_BUILD_GIT_SHA:-$(git -C "${ROOT}" rev-parse HEAD 2>/dev/null || printf 'unknown')}"
BUILD_TIMESTAMP="${AEGIS_BUILD_TIMESTAMP:-$(release_source_timestamp)}"
if [[ -z "${GIT_SHA}" || "${GIT_SHA}" == "unknown" ]]; then
  echo "release delivery requires exact source provenance; set AEGIS_BUILD_GIT_SHA" >&2
  exit 1
fi
export AEGIS_BUILD_GIT_SHA="${GIT_SHA}"
export AEGIS_BUILD_TIMESTAMP="${BUILD_TIMESTAMP}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --channel)
      CHANNEL="$2"
      shift 2
      ;;
    --prerelease)
      PRERELEASE="$2"
      case "${PRERELEASE}" in
        true|false) ;;
        *)
          echo "--prerelease must be true or false" >&2
          exit 1
          ;;
      esac
      shift 2
      ;;
    --debian-revision)
      DEBIAN_REVISION="${2:-}"
      if [[ ! "${DEBIAN_REVISION}" =~ ^[1-9][0-9]{0,17}$ ]]; then
        echo "Debian revision must be a canonical positive integer" >&2
        exit 1
      fi
      shift 2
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

# The administrative manifest refuses bundle inputs below a group/other
# writable ancestor.  Enforce that same destination precondition before the
# long Cargo build so an invalid handoff cannot consume the release-builder
# window and fail only while sealing the final bundle manifest.  This is an
# early operational gate; the strict Rust admission remains the authoritative
# check at manifest creation.
(umask 077; mkdir -p "${OUTPUT_DIR}")
python3 -I -B - "${OUTPUT_DIR}" <<'PY_RELEASE_OUTPUT_ANCESTRY'
import os
import stat
import sys


def refuse(message: str) -> None:
    raise SystemExit(message)


output = os.path.abspath(sys.argv[1])
resolved = os.path.realpath(output)
effective_uid = os.geteuid()

try:
    output_lstat = os.lstat(output)
except OSError as error:
    refuse(f"release output ancestry check failed: {error}")
if stat.S_ISLNK(output_lstat.st_mode):
    refuse("release output must be a real directory, not a symlink")

for leaf in (output, resolved):
    current = leaf
    while True:
        try:
            metadata = os.lstat(current)
        except OSError as error:
            refuse(f"release output ancestry check failed: {error}")
        mode = stat.S_IMODE(metadata.st_mode)
        if metadata.st_uid not in (0, effective_uid):
            refuse("release output ancestry has an untrusted owner")
        sticky_root = (
            stat.S_ISDIR(metadata.st_mode)
            and metadata.st_uid == 0
            and bool(mode & stat.S_ISVTX)
        )
        if (
            not stat.S_ISLNK(metadata.st_mode)
            and mode & 0o022
            and not sticky_root
        ):
            refuse("release output ancestry permits untrusted writes")
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent

try:
    output_stat = os.stat(resolved)
except OSError as error:
    refuse(f"release output ancestry check failed: {error}")
if not stat.S_ISDIR(output_stat.st_mode):
    refuse("release output must be a directory")
if output_stat.st_uid != effective_uid or stat.S_IMODE(output_stat.st_mode) & 0o022:
    refuse("release output directory must belong to the operator and deny group/other writes")
PY_RELEASE_OUTPUT_ANCESTRY
# Nested builders derive this same provenance. Keep it in their caller too,
# so the host tool is not rebuilt when the lock digest switches between an
# unset value in packaging commands and the source digest in their builders.
if command -v sha256sum >/dev/null 2>&1; then
  AEGIS_CARGO_LOCK_SHA256="$(sha256sum "${ROOT}/Cargo.lock" | awk '{print $1}')"
else
  AEGIS_CARGO_LOCK_SHA256="$(shasum -a 256 "${ROOT}/Cargo.lock" | awk '{print $1}')"
fi
export AEGIS_CARGO_LOCK_SHA256
cp "${ROOT}/bootstrap-install.sh" "${OUTPUT_DIR}/bootstrap-install.sh"
cp "${ROOT}/install-server.sh" "${OUTPUT_DIR}/install-server.sh"
if [[ "${AEGIS_BUILD_DESKTOP:-0}" == 1 ]]; then
  python3 -I -B "${ROOT}/scripts/render-get-frivane.py" --check
  cp "${ROOT}/get-frivane.sh" "${OUTPUT_DIR}/get-frivane.sh"
fi

"${ROOT}/scripts/build-package-root.sh" "${OUTPUT_DIR}" >/dev/null
split_args=()
if [[ -n "${DEBIAN_REVISION}" ]]; then
  split_args=(--debian-revision "${DEBIAN_REVISION}")
fi

# After the canonical build the two DEB packagers use independent staging
# trees and publish disjoint names. Join both before consuming either set.
build_delivery_debs() {
  local combined_pid="" combined_rc=0 split_rc=0
  if [[ "${AEGIS_PARALLEL_DEB_PACKAGING:-0}" == 1 ]]; then
    "${ROOT}/scripts/build-deb-package.sh" "${OUTPUT_DIR}" >/dev/null &
    combined_pid=$!
  else
    "${ROOT}/scripts/build-deb-package.sh" "${OUTPUT_DIR}" >/dev/null
  fi
  "${ROOT}/scripts/build-split-deb-packages.sh" "${OUTPUT_DIR}" ${split_args[@]+"${split_args[@]}"} >/dev/null || split_rc=$?
  if [[ -n "${combined_pid}" ]]; then
    wait "${combined_pid}" || combined_rc=$?
  fi
  (( combined_rc == 0 )) || return "${combined_rc}"
  return "${split_rc}"
}
build_delivery_debs

# The final administrative bundle must seal the exact client package before
# it can authorize a stopped V2 generation to enter dpkg preinst. The split
# package set is built and verified first; its archive bytes then become
# ordinary SHA256SUMS/manifest members of the administrative bundle.
. "${ROOT}/scripts/lib/host-arch.sh"
# shellcheck source=scripts/lib/release-path-remap.sh
. "${ROOT}/scripts/lib/release-path-remap.sh"
ARCH="$(host_arch)"
case "${ARCH}" in
  x86_64) DEB_ARCH=amd64 ;;
  aarch64|arm64) DEB_ARCH=arm64 ;;
  armv7l) DEB_ARCH=armhf ;;
  *) echo "unsupported release DEB architecture: ${ARCH}" >&2; exit 1 ;;
esac
META="$(cargo run --locked -q -p aegis-measure -- release-package-metadata --root "${ROOT}")"
VERSION="$(printf '%s\n' "${META}" | sed -n '2p')"
SPLIT_VERSION="${VERSION}"
if [[ -n "${DEBIAN_REVISION}" ]]; then
  SPLIT_VERSION="${VERSION}-${DEBIAN_REVISION}"
fi
"${ROOT}/scripts/verify-split-deb-package-set" "${OUTPUT_DIR}" \
  --arch "${DEB_ARCH}" --version "${SPLIT_VERSION}" >/dev/null
bundle_revision_args=()
if [[ -n "${DEBIAN_REVISION}" ]]; then
  bundle_revision_args=(--debian-revision "${DEBIAN_REVISION}")
fi
"${ROOT}/scripts/build-release-bundle.sh" "${OUTPUT_DIR}" \
  --client-deb "${OUTPUT_DIR}/frivane-client_${SPLIT_VERSION}_${DEB_ARCH}.deb" \
  --split-deb-manifest "${OUTPUT_DIR}/split-deb-packages.manifest.json" \
  ${bundle_revision_args[@]+"${bundle_revision_args[@]}"} >/dev/null

# Every packaging format must carry the exact same server/client executables as
# the canonical tar bundle. Rebuilding package roots used to omit the
# Cargo.lock provenance environment, producing different binaries that
# reported `cargo-lock unknown` even though all files came from one source
# checkout. Fail closed before writing/publishing the external manifest.
# shellcheck source=scripts/lib/host-arch.sh
BUNDLE_BIN_DIR="${OUTPUT_DIR}/frivane-${VERSION}-linux-${ARCH}/bin"
PACKAGE_ROOT_BIN_DIR="${OUTPUT_DIR}/frivane-package-root-${VERSION}-linux-${ARCH}/rootfs/usr/local/bin"
for binary_name in aegis-server aegis-client; do
  if ! cmp -s \
    "${BUNDLE_BIN_DIR}/${binary_name}" \
    "${PACKAGE_ROOT_BIN_DIR}/${binary_name}"; then
    echo "release binary parity failure: bundle and package-root ${binary_name} differ" >&2
    exit 1
  fi
done

RPM_STATUS="unavailable"
RPM_REASON="rpmbuild_or_rpm_missing"
if command -v rpmbuild >/dev/null 2>&1 && command -v rpm >/dev/null 2>&1; then
  # A builder with the RPM tools owes the RPM set: a delivery that reports
  # success without it would leave the RPM systems out of the release unnoticed.
  # The RPM Release carries the DEB build revision, so dnf orders rebuilds.
  rpm_revision_args=()
  if [[ -n "${DEBIAN_REVISION}" ]]; then
    rpm_revision_args=(--build-revision "${DEBIAN_REVISION}")
  fi
  if ! AEGIS_DESKTOP_ADMIN_RELEASE_DIR="${AEGIS_DESKTOP_ADMIN_RELEASE_DIR:-${OUTPUT_DIR}/frivane-${VERSION}-linux-${ARCH}}" \
      "${ROOT}/scripts/build-rpm-packages.sh" "${OUTPUT_DIR}" \
      ${rpm_revision_args[@]+"${rpm_revision_args[@]}"} >/dev/null; then
    echo "release delivery refused: the RPM packages were not built" >&2
    exit 1
  fi
  python3 -I -B "${ROOT}/scripts/verify-rpm-package-set.py" "${OUTPUT_DIR}" \
    --arch "${ARCH}" --version "${VERSION}" --rpm-release "${DEBIAN_REVISION:-1}"
  RPM_STATUS="ready"
  RPM_REASON=""
fi
# A builder without the RPM tools must not leak an incomplete or stale RPM set through
# release upload globs. A reusable output with RPM bytes, sidecars or an
# orphan completion marker is refused until repaired or replaced by a fresh
# output directory. Upload globs include JSON even when RPM status is unavailable.
if [[ "${RPM_STATUS}" != "ready" ]]; then
  for residual in "${OUTPUT_DIR}"/*.rpm "${OUTPUT_DIR}"/*.rpm.sha256 \
                  "${OUTPUT_DIR}"/rpm-packages*.manifest.json; do
    [[ -e "${residual}" || -L "${residual}" ]] || continue
    echo "unready RPM artifact in release output: ${residual}" >&2
    exit 1
  done
fi

# The public client is a separate artifact; operator tarballs and package roots
# stay available to authenticated builders/operators, outside public mirrors.
# The canonical bundle already contains this source's optimized build tool.
# Reuse it for compression and complete archive validation on the build host.
"${BUNDLE_BIN_DIR}/aegis-measure" build-public-client-delivery \
  --root "${ROOT}" \
  --operator-bundle "${OUTPUT_DIR}/frivane-${VERSION}-linux-${ARCH}" \
  --output-dir "${OUTPUT_DIR}" \
  --channel "${CHANNEL}" --prerelease "${PRERELEASE}"
# A new archive with files the operator bundle does not carry. Everything that
# leaves this directory is read before the manifest completes the delivery.
if ! verify_release_host_paths "${OUTPUT_DIR}/frivane-client-${VERSION}-linux-${ARCH}.tar.gz" \
    "${OUTPUT_DIR}/bootstrap-install.sh" "${OUTPUT_DIR}/install-server.sh" \
    "${OUTPUT_DIR}"/*.manifest*.json "${OUTPUT_DIR}"/*.sha256; then
  rm -f -- "${OUTPUT_DIR}"/client-release.manifest*.json
  exit 1
fi

"${BUNDLE_BIN_DIR}/aegis-measure" build-release-delivery-manifest \
  --root "${ROOT}" \
  --output-dir "${OUTPUT_DIR}" \
  --channel "${CHANNEL}" \
  --prerelease "${PRERELEASE}" \
  --rpm-status "${RPM_STATUS}" \
  --rpm-reason "${RPM_REASON}" \
  --git-sha "${GIT_SHA}" \
  --build-timestamp "${BUILD_TIMESTAMP}" \
  ${bundle_revision_args[@]+"${bundle_revision_args[@]}"}
if ! verify_release_host_paths "${OUTPUT_DIR}/release.manifest.json"; then
  rm -f -- "${OUTPUT_DIR}/release.manifest.json"
  exit 1
fi

cat <<EOF
Linux release delivery created
-----------------------------
Output directory:
  ${OUTPUT_DIR}

External manifest:
  ${OUTPUT_DIR}/release.manifest.json
EOF
