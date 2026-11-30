#!/usr/bin/env bash
# Portable release DEB: link against an Ubuntu 22.04 (glibc 2.35) sysroot.
#
# Noble headers redirect strtol/sscanf to __isoc23_* (GLIBC_2.38). libstd's
# weak pidfd_getpid and pidfd_spawnp become GLIBC_2.39 once the host libc
# provides them. Either requirement refuses to start on Ubuntu 22.04 (2.35)
# and Debian 12 (2.36). This profile keeps the ABI gate at 2.35 and refuses
# a caller that tries to raise it.
#
# AEGIS_GLIBC_SYSROOT is produced by scripts/fetch-portable-glibc-sysroot.py.
# The compiler and linker are the system gcc already on the build host. The
# arm64 package is native on an arm64 host and a cross build on x86_64 Linux
# (scripts/lib/portable-cross-arm64.sh).
set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

usage() {
  echo "Usage: AEGIS_GLIBC_SYSROOT=<sysroot> $0 [--print-env] <output-dir> [--debian-revision N]" >&2
}

print_env=0
if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi
if [[ "${1:-}" == "--print-env" ]]; then
  print_env=1
  shift
fi
if [[ "$print_env" -eq 1 && $# -ne 0 ]]; then
  usage
  exit 1
fi
if [[ "$print_env" -eq 0 && $# -lt 1 ]]; then
  usage
  exit 1
fi

if [[ -n "${AEGIS_RELEASE_MAX_GLIBC:-}" && "${AEGIS_RELEASE_MAX_GLIBC}" != "2.35" ]]; then
  echo "portable DEB refuses AEGIS_RELEASE_MAX_GLIBC=${AEGIS_RELEASE_MAX_GLIBC}; the gate stays 2.35" >&2
  exit 1
fi

sysroot="${AEGIS_GLIBC_SYSROOT:-}"
if [[ -z "$sysroot" || ! -d "$sysroot" ]]; then
  echo "AEGIS_GLIBC_SYSROOT must be the prepared Ubuntu 22.04 sysroot" >&2
  exit 1
fi
sysroot="$(cd "$sysroot" && pwd)"
case "$sysroot" in
  *[!A-Za-z0-9._/=+-]*)
    echo "sysroot path has characters the portable compiler wrapper will not quote" >&2
    exit 1
    ;;
esac

marker="${sysroot}/aegis-portable-glibc.txt"
if [[ ! -f "$marker" ]]; then
  echo "missing ${marker}" >&2
  exit 1
fi
baseline="$(sed -n 's/^baseline=//p' "$marker" | sed -n '1p')"
arch="$(sed -n 's/^arch=//p' "$marker" | sed -n '1p')"
if [[ "$baseline" != "2.35" ]]; then
  echo "sysroot baseline is ${baseline:-missing}; portable DEB requires 2.35" >&2
  exit 1
fi

# The marker alone is not the composition. Re-read the lock, the manifest
# beside the sysroot, the deb bytes, and the rewritten tree actually linked.
if ! python3 -I -B - "$ROOT" "$sysroot" <<'PY'
import sys
from pathlib import Path
root = Path(sys.argv[1])
sys.path.insert(0, str(root / "scripts"))
from lib.portable_glibc_sysroot import verify_prepared_sysroot
try:
    verify_prepared_sysroot(Path(sys.argv[2]))
except (OSError, ValueError) as exc:
    print(f"portable sysroot: {exc}", file=sys.stderr)
    raise SystemExit(1)
PY
then
  exit 1
fi

case "$arch" in
  amd64)
    compiler="/usr/bin/gcc"
    cxx="/usr/bin/g++"
    multiarch="x86_64-linux-gnu"
    interpreter="/lib64/ld-linux-x86-64.so.2"
    triple="x86_64-unknown-linux-gnu"
    ;;
  arm64)
    compiler="/usr/bin/aarch64-linux-gnu-gcc"
    cxx="/usr/bin/aarch64-linux-gnu-g++"
    multiarch="aarch64-linux-gnu"
    interpreter="/lib/ld-linux-aarch64.so.1"
    triple="aarch64-unknown-linux-gnu"
    ;;
  *)
    echo "unsupported portable arch: ${arch:-missing}" >&2
    exit 1
    ;;
esac

unset AEGIS_RELEASE_CROSS_TARGET
# shellcheck source=scripts/lib/portable-cross-arm64.sh
. "${ROOT}/scripts/lib/portable-cross-arm64.sh"
if portable_cross_wanted; then
  portable_cross_refuse_environment || exit 1
fi

libc_so="${sysroot}/usr/lib/${multiarch}/libc.so"
if [[ ! -f "$libc_so" || -L "$libc_so" ]]; then
  echo "missing jammy linker script ${libc_so}" >&2
  exit 1
fi

# Keep generated files outside the inventoried, immutable sysroot.
wrapper_dir="$(dirname "$sysroot")/portable-bin"
mkdir -p "$wrapper_dir"
cc_wrapper="${wrapper_dir}/aegis-portable-gcc"
cxx_wrapper="${wrapper_dir}/aegis-portable-g++"
{
  printf '%s\n' '#!/bin/sh'
  printf 'exec %s --sysroot=%s -L%s -L%s "$@"\n' \
    "$compiler" "$sysroot" \
    "${sysroot}/lib/${multiarch}" \
    "${sysroot}/usr/lib/${multiarch}"
} > "$cc_wrapper"
{
  printf '%s\n' '#!/bin/sh'
  printf 'exec %s --sysroot=%s -L%s -L%s "$@"\n' \
    "$cxx" "$sysroot" \
    "${sysroot}/lib/${multiarch}" \
    "${sysroot}/usr/lib/${multiarch}"
} > "$cxx_wrapper"
chmod 755 "$cc_wrapper" "$cxx_wrapper"

under="$(printf '%s' "$triple" | tr '-' '_')"
upper="$(printf '%s' "$under" | tr '[:lower:]' '[:upper:]')"
# gcc is the linker. --sysroot is a driver flag. The jammy libc.so script
# already names /lib64/ld-linux-x86-64.so.2, so the interpreter does not need
# a second ld-only --dynamic-linker argument (gcc rejects that spelling).
link_flags="-C link-arg=--sysroot=${sysroot}"

export AEGIS_RELEASE_MAX_GLIBC="2.35"
export AEGIS_PORTABLE_GLIBC="1"
export AEGIS_GLIBC_SYSROOT="$sysroot"
export CC="$cc_wrapper"
export CXX="$cxx_wrapper"
export CFLAGS="--sysroot=${sysroot}"
export CXXFLAGS="--sysroot=${sysroot}"
export HOST_CFLAGS="$CFLAGS"
export TARGET_CFLAGS="$CFLAGS"
export "CC_${under}=${cc_wrapper}"
export "CXX_${under}=${cxx_wrapper}"
export "CFLAGS_${under}=${CFLAGS}"
export "CARGO_TARGET_${upper}_LINKER=${cc_wrapper}"
if [[ -n "${RUSTFLAGS:-}" ]]; then
  export RUSTFLAGS="${RUSTFLAGS} ${link_flags}"
else
  export RUSTFLAGS="${link_flags}"
fi
export CMAKE_SYSROOT="$sysroot"
export CMAKE_C_COMPILER="$cc_wrapper"
export CMAKE_CXX_COMPILER="$cxx_wrapper"
export CMAKE_C_FLAGS="--sysroot=${sysroot}"
export CMAKE_CXX_FLAGS="--sysroot=${sysroot}"
export PKG_CONFIG_SYSROOT_DIR="$sysroot"
export PKG_CONFIG_LIBDIR="${sysroot}/usr/lib/${multiarch}/pkgconfig"
export PKG_CONFIG_ALLOW_CROSS="1"
portable_source_date_epoch || exit 1
export CARGO_NET_OFFLINE="true"
export CARGO_INCREMENTAL="0"
export RUSTUP_AUTO_INSTALL="0"
export RUSTUP_TOOLCHAIN="1.97.1"
export PATH="${HOME:-}/.cargo/bin:${PATH}"
if portable_cross_wanted; then
  portable_cross_environment
fi

if [[ "$print_env" -eq 1 ]]; then
  printf 'AEGIS_RELEASE_MAX_GLIBC=%s\n' "$AEGIS_RELEASE_MAX_GLIBC"
  printf 'CARGO_NET_OFFLINE=%s\n' "$CARGO_NET_OFFLINE"
  printf 'CC=%s\n' "$cc_wrapper"
  printf 'CROSS_TARGET=%s\n' "${AEGIS_RELEASE_CROSS_TARGET:-none}"
  printf 'SOURCE_DATE_EPOCH=%s\n' "${SOURCE_DATE_EPOCH:-none}"
  printf 'PORTABLE_GCC=%s\n' "$compiler"
  printf 'PORTABLE_INTERPRETER=%s\n' "$interpreter"
  printf 'RUSTFLAGS=%s\n' "${RUSTFLAGS:-}"
  printf 'CARGO_TARGET_%s_LINKER=%s\n' "$upper" "$cc_wrapper"
  exit 0
fi

if portable_cross_wanted; then
  portable_cross_admit || exit 1
fi

# -lm must become DT_NEEDED libm.so.6 of this sysroot. A dangling absolute
# libm.so made ld fall back to libm.a (arm64 r1178: static pow/log/log1p/expm1
# and errno@GLIBC_PRIVATE). Prove the link with the build's own wrapper first.
probe_dir="$(mktemp -d "${TMPDIR:-/tmp}/aegis-portable-libm-probe.XXXXXX")"
cat > "${probe_dir}/probe.c" <<'C'
double pow(double, double);
double log1p(double);
int main(int argc, char **argv) {
  (void)argv;
  return (int)(pow((double)argc, 0.5) + log1p((double)argc));
}
C
if ! "$cc_wrapper" -O0 -o "${probe_dir}/probe" "${probe_dir}/probe.c" -lm \
    || ! python3 -I -B "${ROOT}/scripts/check-linux-elf-imports.py" --arch "$arch" \
      --require-needed libm.so.6 --max-glibc 2.35 "${probe_dir}/probe" >&2; then
  rm -rf "${probe_dir}"
  echo "portable sysroot does not link -lm as DT_NEEDED libm.so.6" >&2
  exit 1
fi
rm -rf "${probe_dir}"

exec nice -n 19 "${ROOT}/scripts/build-split-deb-packages.sh" "$@"
