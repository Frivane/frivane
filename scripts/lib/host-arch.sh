#!/usr/bin/env bash
# Canonical host architecture name, shared by every packaging script.
#
# `uname -m` is not portable enough to name artifacts with: Apple Silicon
# reports `arm64` while Linux reports `aarch64` for the same architecture, and
# the Rust side (tools/measure) names artifacts from `std::env::consts::ARCH`,
# which is always `aarch64`. Mixing the two produced files called
# `...-linux-arm64.tar.gz` that the manifest builder then looked for under
# `...-linux-aarch64.tar.gz`, so the whole release delivery died with a bare
# `Error: Os { code: 2, kind: NotFound }` on any Apple Silicon builder.
#
# Normalise to the Rust spelling, since that is what ends up in the manifest.
#
# The portable arm64 cross build names its artifacts after the target.
host_arch() {
  local raw
  raw="${AEGIS_RELEASE_CROSS_TARGET:+${AEGIS_RELEASE_CROSS_TARGET%%-*}}"
  raw="${raw:-$(uname -m)}"
  case "${raw}" in
    arm64) printf 'aarch64\n' ;;
    amd64) printf 'x86_64\n' ;;
    *) printf '%s\n' "${raw}" ;;
  esac
}

# Debian name of the same architecture, in package names and control fields.
map_deb_arch() {
  case "$1" in
    x86_64) printf 'amd64\n' ;;
    aarch64|arm64) printf 'arm64\n' ;;
    armv7l) printf 'armhf\n' ;;
    *) printf '%s\n' "$1" ;;
  esac
}
