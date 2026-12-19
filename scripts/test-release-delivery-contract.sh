#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="${HOME}/.cargo/bin:${PATH}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/aegis-release-delivery.XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT

# Keep diagnostics visible even when a refusal fixture captures stderr.
exec 3>&2
deadline_tool="$(command -v timeout || command -v gtimeout)" || {
  echo "release delivery contract requires GNU timeout or gtimeout" >&2
  exit 1
}
bounded() {
  local seconds="$1" step="$2" rc=0 start=$SECONDS
  shift 2
  echo "release delivery: starting ${step} (limit ${seconds}s)" >&3
  "${deadline_tool}" --kill-after=5s "${seconds}s" "$@" 3>&- || rc=$?
  if (( rc == 124 || rc == 137 )); then
    echo "release delivery: ${step} timed out or was killed after $((SECONDS - start))s (exit ${rc})" >&3
    exit "${rc}"
  fi
  echo "release delivery: ${step} finished in $((SECONDS - start))s (exit ${rc})" >&3
  return "${rc}"
}

# Refuse an output below an operator-owned but group-writable ancestor before
# copying release inputs or entering Cargo.  The administrative manifest later
# applies the same fail-closed ancestry rule; exercising it here prevents an
# expensive build from discovering the invalid destination at the final bundle
# manifest step.
PREFLIGHT_HOME="${TMP_DIR}/preflight-home"
PREFLIGHT_BIN="${PREFLIGHT_HOME}/.cargo/bin"
PREFLIGHT_BAD_PARENT="${TMP_DIR}/preflight-untrusted"
PREFLIGHT_GOOD_PARENT="${TMP_DIR}/preflight-private"
PREFLIGHT_SENTINEL="${TMP_DIR}/cargo-entered"
mkdir -p "${PREFLIGHT_BIN}" "${PREFLIGHT_BAD_PARENT}" "${PREFLIGHT_GOOD_PARENT}"
chmod 0775 "${PREFLIGHT_BAD_PARENT}"
chmod 0700 "${PREFLIGHT_GOOD_PARENT}"
cat >"${PREFLIGHT_BIN}/rustc" <<'RUSTC_STUB'
#!/usr/bin/env bash
printf 'rustc %s (fixture)\n' "${AEGIS_FAKE_RUSTC_VERSION:?}"
RUSTC_STUB
cat >"${PREFLIGHT_BIN}/cargo" <<'CARGO_STUB'
#!/usr/bin/env bash
: >"${AEGIS_CARGO_SENTINEL:?}"
exit 73
CARGO_STUB
chmod 0755 "${PREFLIGHT_BIN}/rustc" "${PREFLIGHT_BIN}/cargo"

set +e
HOME="${PREFLIGHT_HOME}" \
AEGIS_FAKE_RUSTC_VERSION="$(sed -n 's/^channel = "\([0-9][0-9.]*\)"$/\1/p' "${ROOT}/rust-toolchain.toml")" \
AEGIS_BUILD_GIT_SHA="$(git -C "${ROOT}" rev-parse HEAD)" \
AEGIS_BUILD_TIMESTAMP="2026-11-11T00:00:00Z" \
AEGIS_CARGO_SENTINEL="${PREFLIGHT_SENTINEL}" \
  bounded 15 untrusted-output "${ROOT}/scripts/build-release-delivery.sh" \
  "${PREFLIGHT_BAD_PARENT}/delivery" \
  >"${TMP_DIR}/preflight-bad.stdout" 2>"${TMP_DIR}/preflight-bad.stderr"
preflight_bad_status=$?
set -e
if (( preflight_bad_status == 0 )); then
  echo "release delivery accepted a group-writable output ancestor" >&2
  exit 1
fi
grep -Fq "release output ancestry permits untrusted writes" \
  "${TMP_DIR}/preflight-bad.stderr"
if [[ -e "${PREFLIGHT_SENTINEL}" || \
      -e "${PREFLIGHT_BAD_PARENT}/delivery/bootstrap-install.sh" ]]; then
  echo "release delivery reached build effects below an untrusted ancestor" >&2
  exit 1
fi

set +e
HOME="${PREFLIGHT_HOME}" \
AEGIS_FAKE_RUSTC_VERSION="$(sed -n 's/^channel = "\([0-9][0-9.]*\)"$/\1/p' "${ROOT}/rust-toolchain.toml")" \
AEGIS_BUILD_GIT_SHA="$(git -C "${ROOT}" rev-parse HEAD)" \
AEGIS_BUILD_TIMESTAMP="2026-11-11T00:00:00Z" \
AEGIS_CARGO_SENTINEL="${PREFLIGHT_SENTINEL}" \
  bounded 15 private-output "${ROOT}/scripts/build-release-delivery.sh" \
  "${PREFLIGHT_GOOD_PARENT}/delivery" \
  >"${TMP_DIR}/preflight-good.stdout" 2>"${TMP_DIR}/preflight-good.stderr"
preflight_good_status=$?
set -e
if (( preflight_good_status != 73 )) || [[ ! -e "${PREFLIGHT_SENTINEL}" ]]; then
  echo "release delivery did not admit the private output ancestor fixture" >&2
  exit 1
fi
if grep -Fq "release output ancestry permits untrusted writes" \
  "${TMP_DIR}/preflight-good.stderr"; then
  echo "release delivery rejected a private output ancestor" >&2
  exit 1
fi

if [[ "${AEGIS_TEST_RELEASE_OUTPUT_PREFLIGHT_ONLY:-false}" == "true" ]]; then
  echo "PASS: release output ancestry preflight"
  exit 0
fi

if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "SKIP: full release delivery contract requires dpkg-deb on the builder host" >&2
  exit 0
fi

if AEGIS_BUILD_GIT_SHA=unknown \
  bounded 15 unknown-provenance "${ROOT}/scripts/build-release-delivery.sh" "${TMP_DIR}/unknown" \
  >"${TMP_DIR}/unknown.stdout" 2>"${TMP_DIR}/unknown.stderr"; then
  echo "release delivery accepted unknown source provenance" >&2
  exit 1
fi
grep -Fq "release delivery requires exact source provenance" "${TMP_DIR}/unknown.stderr"

# This contract validates delivery layout on the current CI host. Production
# portable artifacts remain ABI-gated on the AlmaLinux release builder.
# shellcheck source=scripts/lib/test-host-release-abi.sh
. "${ROOT}/scripts/lib/test-host-release-abi.sh"
aegis_test_use_host_release_abi "release-delivery contract"
# The temporary DEBs are unpacked for validation. Keep xz, but spend less
# time compressing the intermediate data.tar that the packager rewrites.
AEGIS_PARALLEL_DEB_PACKAGING=1 DPKG_DEB_COMPRESSOR_LEVEL=1 \
  bounded 780 build-release-delivery "${ROOT}/scripts/build-release-delivery.sh" "${TMP_DIR}" >/dev/null

# CI already builds a real release client with the production feature set.
# Its host-ABI compiler/linker layout differs from the pinned portable builder,
# so check every credential hit/error with the exact production scanner and
# reviewed places. The portable container separately requires every class PASS.
CRED_ARCH="$(jq -er '.arch' "${TMP_DIR}/release.manifest.json")"
CRED_VERSION="$(jq -er '.version' "${TMP_DIR}/release.manifest.json")"
CRED_TOOL="${TMP_DIR}/frivane-${CRED_VERSION}-linux-${CRED_ARCH}/bin/aegis-measure"
case "${CRED_ARCH}" in
  x86_64) CRED_MANIFEST="${TMP_DIR}/client-release.manifest.json" ;;
  aarch64) CRED_MANIFEST="${TMP_DIR}/client-release.manifest-aarch64.json" ;;
  *) exit 1 ;;
esac
CRED_ARCHIVE="$(jq -er '.artifacts.bundle.archive.path' "${CRED_MANIFEST}")"
MANIFEST_JSON="${TMP_DIR}/release.manifest.json"
BOOTSTRAP_SH="${TMP_DIR}/bootstrap-install.sh"
EXPECTED_GIT_SHA="$(git -C "${ROOT}" rev-parse HEAD)"

jq -e --arg git_sha "${EXPECTED_GIT_SHA}" '
  .schema == "aegis_linux_release_manifest_v1"
  and .platform == "linux"
  and (.version | length > 0)
  and .git_sha == $git_sha
  and (.build_timestamp | length > 0)
  and (.channel | length > 0)
  and (.prerelease == true or .prerelease == false)
  and (.target_triple | length > 0)
  and .delivery_contract.role_config_install_requires_bundle == true
  and .delivery_contract.server_installer_entrypoint == "./install-server.sh"
  and .delivery_contract.bootstrap_installer_entrypoint == "./bootstrap-install.sh"
  and .artifacts.bundle.status == "ready"
  and .artifacts.deb.status == "ready"
  and .install_matrix.bootstrap_default.artifact == "bundle"
  and (.artifacts.bundle.archive.sha256 | length == 64)
  and (.artifacts.package_root.archive.sha256 | length == 64)
  and (.artifacts.deb.combined.sha256 | length == 64)
  and (.artifacts.deb.split.server.sha256 | length == 64)
  and (.artifacts.deb.split.client.sha256 | length == 64)
  and (.artifacts.rpm.status == "ready" or .artifacts.rpm.status == "unavailable")
  and (
    if .artifacts.rpm.status == "ready"
    then true
    else (.artifacts.rpm.reason | length > 0)
    end
  )
' "${MANIFEST_JSON}" >/dev/null

for path in \
  "${TMP_DIR}/install-server.sh" \
  "${TMP_DIR}/bootstrap-install.sh" \
  "${TMP_DIR}/$(jq -r '.artifacts.bundle.archive.path' "${MANIFEST_JSON}")" \
  "${TMP_DIR}/$(jq -r '.artifacts.bundle.archive.sha256_path' "${MANIFEST_JSON}")" \
  "${TMP_DIR}/$(jq -r '.artifacts.package_root.archive.path' "${MANIFEST_JSON}")" \
  "${TMP_DIR}/$(jq -r '.artifacts.deb.combined.path' "${MANIFEST_JSON}")" \
  "${TMP_DIR}/$(jq -r '.artifacts.deb.split.server.path' "${MANIFEST_JSON}")" \
  "${TMP_DIR}/$(jq -r '.artifacts.deb.split.client.path' "${MANIFEST_JSON}")"; do
  if [[ ! -f "${path}" ]]; then
    echo "missing release delivery artifact: ${path}" >&2
    exit 1
  fi
done

if [[ "$(jq -r '.artifacts.rpm.status' "${MANIFEST_JSON}")" == "ready" ]]; then
  for path in \
    "${TMP_DIR}/$(jq -r '.artifacts.rpm.split.server.path' "${MANIFEST_JSON}")" \
    "${TMP_DIR}/$(jq -r '.artifacts.rpm.split.client.path' "${MANIFEST_JSON}")"; do
    if [[ ! -f "${path}" ]]; then
      echo "missing rpm release delivery artifact: ${path}" >&2
      exit 1
    fi
  done
fi

# The administrative bundle keeps host helpers. Research tools have a separate
# private archive bound into this same signed parent, never a public client leaf.
jq -e '.distribution == "private_administrative_operator" and
    .artifacts.private_research.distribution == "private_research_only" and
    .artifacts.private_research.automatic_service_activation == false and
    .artifacts.private_research.installed_fullwide_owner == false' "${MANIFEST_JSON}" >/dev/null
for field in archive.path archive.sha256_path manifest_path; do
  relative="$(jq -er --arg field "$field" '.artifacts.private_research | getpath($field | split("."))' "${MANIFEST_JSON}")"
  [[ -f "${TMP_DIR}/${relative}" ]] || { echo 'missing private research delivery asset' >&2; exit 1; }
done

# The generic bundle and every native package are one release, not merely
# builds from similar source. The delivery gate must reject provenance/hash
# drift between the canonical bundle and package-root used by deb/rpm.
ARCH="$(jq -r '.arch' "${MANIFEST_JSON}")"
VERSION="$(jq -r '.version' "${MANIFEST_JSON}")"
BUNDLE_BIN_DIR="${TMP_DIR}/frivane-${VERSION}-linux-${ARCH}/bin"

# Add a second credential label to the real release executable under compression.
# Require an actual credential-class refusal even if a host-specific byte pin
# already made the full report fail for another class.
REFUSAL_DIR="${TMP_DIR}/opsec-refusal"
mkdir "${REFUSAL_DIR}"
bounded 30 repack-refusal python3 -I -B - "${ROOT}" "${TMP_DIR}" "${REFUSAL_DIR}" "${ARCH}" <<'PY_OPSEC_REFUSAL'
import io, json, sys, tarfile
from pathlib import Path
root, output, refusal = map(Path, sys.argv[1:4])
arch = sys.argv[4]
manifest = 'client-release.manifest' + ('-aarch64' if arch == 'aarch64' else '') + '.json'
raw = (output / manifest).read_bytes()
(refusal / manifest).write_bytes(raw)
archive = json.loads(raw)['artifacts']['bundle']['archive']['path']
changed = 0
with tarfile.open(output / archive, 'r:gz') as source, tarfile.open(refusal / archive, 'w:gz', compresslevel=1) as target:
    for entry in source:
        body = source.extractfile(entry).read() if entry.isfile() else None
        if entry.name.endswith('/bin/aegis-client'):
            body += b'\0password: extra-unreviewed-label\0'
            entry.size = len(body)
            changed += 1
        target.addfile(entry, io.BytesIO(body) if body is not None else None)
assert changed == 1
PY_OPSEC_REFUSAL
# These immutable archives have separate reports. Wait for both scanners
# before checking either verdict or letting the EXIT trap remove their inputs.
bounded 150 release-opsec-gate-client "${CRED_TOOL}" release-opsec-gate --input "${TMP_DIR}/${CRED_ARCHIVE}" \
  --architecture "${CRED_ARCH}" --output-json "${TMP_DIR}/client-credential-opsec.json" &
client_scan=$!
bounded 150 release-opsec-gate-refusal "${CRED_TOOL}" release-opsec-gate --input "${REFUSAL_DIR}/${CRED_ARCHIVE}" \
  --architecture "${CRED_ARCH}" --output-json "${REFUSAL_DIR}/client-opsec.json" &
refusal_scan=$!
credential_status=0
refusal_status=0
wait "${client_scan}" || credential_status=$?
wait "${refusal_scan}" || refusal_status=$?
(( credential_status <= 1 )) || exit "${credential_status}"
(( refusal_status <= 1 )) || exit "${refusal_status}"
jq -e --argjson rc "${credential_status}" '
  .event == "release_opsec_gate" and .schema_version == 1 and .files_scanned == 1 and
  (.hits | type) == "array" and (.reviewed_place_errors | type) == "array" and
  all(.hits[]; .pattern != "disclosure_credential") and
  all(.reviewed_place_errors[]; .class != "disclosure_credential") and
  (($rc == 0 and .status == "PASS") or ($rc == 1 and .status == "FAIL"))
' "${TMP_DIR}/client-credential-opsec.json" >/dev/null
echo 'PASS: release client credential surface; full portable opsec remains mandatory'

[[ "${refusal_status}" == 1 ]]
jq -e '.event == "release_opsec_gate" and .status == "FAIL" and
  any(.hits[]; .pattern == "disclosure_credential")' \
  "${REFUSAL_DIR}/client-opsec.json" >/dev/null

BUNDLE_BIN_DIR="${TMP_DIR}/frivane-${VERSION}-linux-${ARCH}/bin"
PACKAGE_ROOT_BIN_DIR="${TMP_DIR}/frivane-package-root-${VERSION}-linux-${ARCH}/rootfs/usr/local/bin"
for binary_name in aegis-server aegis-client; do
  cmp "${BUNDLE_BIN_DIR}/${binary_name}" "${PACKAGE_ROOT_BIN_DIR}/${binary_name}"
  version="$(bounded 10 "${binary_name} --version" "${BUNDLE_BIN_DIR}/${binary_name}" --version)"
  grep -Fq 'cargo-lock ' <<<"${version}"
  if grep -Fq 'cargo-lock unknown' <<<"${version}"; then
    echo "release ${binary_name} has unknown Cargo.lock provenance" >&2
    exit 1
  fi
done

# The manifest URL is assembled from a base plus an arch-aware file name
# (AEGIS_MANIFEST_NAME), so asserting one literal URL string breaks the moment
# per-architecture manifests are introduced — which is exactly what happened:
# this check has failed since the aarch64 release work landed, and it took CI
# down with it. Assert the two things that actually matter instead.
grep -Fq -- "Frivane/frivane/releases/latest/download" "${BOOTSTRAP_SH}"
grep -Fq -- 'AEGIS_MANIFEST_NAME="release.manifest.json"' "${BOOTSTRAP_SH}"
grep -Fq -- '${AEGIS_MANIFEST_NAME}' "${BOOTSTRAP_SH}"
grep -Fq -- "Installing Ubuntu prerequisites via apt-get" "${BOOTSTRAP_SH}"
grep -Fq -- "install -y \${packages}" "${BOOTSTRAP_SH}"
grep -Fq -- "Unsupported host family for auto-install" "${BOOTSTRAP_SH}"

echo "PASS: release delivery contract"
