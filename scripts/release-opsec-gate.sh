#!/usr/bin/env bash
set -euo pipefail

# The portable builder supplies its fresh, protected output mount. Derive the
# public archive and architecture from its manifests, and reuse its release
# scanner. This path has no policy/class switches and needs no jq installation.
if [[ "${1:-}" == --delivery-dir ]]; then
  [[ $# == 2 ]] || exit 2
  output="$2"
  arch="$(python3 -I -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["arch"])' "${output}/release.manifest.json")"
  version="$(python3 -I -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "${output}/release.manifest.json")"
  [[ "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
  case "${arch}" in
    x86_64) client_manifest="${output}/client-release.manifest.json" ;;
    aarch64) client_manifest="${output}/client-release.manifest-aarch64.json" ;;
    *) exit 1 ;;
  esac
  client_arch="$(python3 -I -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["arch"])' "${client_manifest}")"
  [[ "${client_arch}" == "${arch}" ]] || exit 1
  archive="$(python3 -I -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["artifacts"]["bundle"]["archive"]["path"])' "${client_manifest}")"
  [[ "${archive}" =~ ^frivane-client-[0-9]+\.[0-9]+\.[0-9]+-linux-(x86_64|aarch64)\.tar\.gz$ ]] || exit 1
  exec "${output}/frivane-${version}-linux-${arch}/bin/aegis-measure" \
    release-opsec-gate --input "${output}/${archive}" --architecture "${arch}" \
    --output-json "${output}/client-opsec.json"
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if [[ -n "${AEGIS_MEASURE_BIN:-}" ]]; then
  exec "${AEGIS_MEASURE_BIN}" release-opsec-gate "$@"
fi
exec cargo run --locked --manifest-path "${ROOT}/Cargo.toml" -q -p aegis-measure -- release-opsec-gate "$@"
