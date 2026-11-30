#!/usr/bin/env bash
# The portable arm64 DEB built on an x86_64 Linux host. Sourced by
# build-portable-split-deb.sh, which supplies sysroot, cc_wrapper, cxx_wrapper,
# ROOT and arch. Nothing here runs on an arm64 host: there the same driver is
# an ordinary native build against the same sysroot.
#
# Two rules make the cross build honest:
#   * only variables scoped to the target name the cross compiler, so build
#     scripts and `cargo run` of the packaging tools stay native;
#   * the cross compiler gets no header directory of the build host. Ubuntu
#     24.04 headers redirect strtol and sscanf to __isoc23_* (GLIBC_2.38).
portable_cross_wanted() {
  [[ "${arch}" == arm64 && "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]]
}

# The lock names the compiler and its search paths. A variable that selects
# another one, in any spelling the cc and cmake crates read, refuses the build.
portable_cross_refuse_environment() {
  local name names
  names="$(awk 'BEGIN { for (name in ENVIRON) print name }')" || return 1
  while IFS= read -r name; do
    if [[ "${name}" =~ ^(RUSTC|RUSTDOC|RUSTFLAGS|CARGO)$ \
        || "${name}" =~ ^(RUSTC|RUSTDOC|CARGO_ENCODED|CARGO_PROFILE_RELEASE_(LTO|OPT|PANIC|STRIP))_ \
        || "${name}" =~ ^CARGO_BUILD_(TARGET|RUSTC|RUSTFLAGS) \
        || "${name}" =~ ^CARGO_TARGET_.*_(LINKER|RUSTFLAGS|RUNNER|AR)$ \
        || "${name}" =~ ^((HOST|TARGET)_)?(CC|CXX|CXXSTDLIB|AR|AS|ASM|LD|NM|RANLIB|CFLAGS|CXXFLAGS|CPPFLAGS|ASMFLAGS|LDFLAGS|ARFLAGS|RANLIBFLAGS|CMAKE|PKG_CONFIG|MAKE)([_-].*)?$ \
        || "${name}" =~ ^(AWS_LC|BORING|BINDGEN|CRATE_CC|GCC|LD|COLLECT)_ \
        || "${name}" =~ ^(CPATH|C_INCLUDE_PATH|CPLUS_INCLUDE_PATH|OBJC_INCLUDE_PATH|LIBRARY_PATH|COMPILER_PATH|CROSS_COMPILE|MAKEFLAGS|GNUMAKEFLAGS|MFLAGS)$ ]]; then
      echo "portable arm64 cross build refuses ${name} from the environment" >&2
      return 1
    fi
  done <<< "${names}"
}

# One commit gives one archive: dpkg-deb takes its times from the source, not
# from the clock. A source tree without Git keeps the times of its build.
portable_source_date_epoch() {
  local epoch="${SOURCE_DATE_EPOCH:-}"
  if [[ -z "${epoch}" ]]; then
    epoch="$(git -C "${ROOT}" show -s --format=%ct HEAD 2>/dev/null)" || return 0
  fi
  if [[ ! "${epoch}" =~ ^[0-9]{1,12}$ ]]; then
    echo "SOURCE_DATE_EPOCH must be a number of seconds" >&2
    return 1
  fi
  export SOURCE_DATE_EPOCH="${epoch}"
}

portable_cross_environment() {
  local gcc=/usr/lib/gcc-cross/aarch64-linux-gnu/13
  local cxx=/usr/aarch64-linux-gnu/include/c++/13
  local headers="-nostdinc -isystem ${gcc}/include -isystem ${sysroot}/usr/include/aarch64-linux-gnu -isystem ${sysroot}/usr/include"
  local cxx_headers="-nostdinc++ -isystem ${cxx} -isystem ${cxx}/aarch64-linux-gnu -isystem ${cxx}/backward"
  unset CC CXX CFLAGS CXXFLAGS HOST_CFLAGS TARGET_CFLAGS RUSTFLAGS CARGO_BUILD_TARGET
  unset CMAKE_SYSROOT CMAKE_C_COMPILER CMAKE_CXX_COMPILER CMAKE_C_FLAGS CMAKE_CXX_FLAGS
  unset PKG_CONFIG_SYSROOT_DIR PKG_CONFIG_LIBDIR
  export CC_x86_64_unknown_linux_gnu=/usr/bin/gcc
  export CXX_x86_64_unknown_linux_gnu=/usr/bin/g++
  export CC_aarch64_unknown_linux_gnu="${cc_wrapper}"
  export CXX_aarch64_unknown_linux_gnu="${cxx_wrapper}"
  export AR_aarch64_unknown_linux_gnu=/usr/bin/aarch64-linux-gnu-ar
  export RANLIB_aarch64_unknown_linux_gnu=/usr/bin/aarch64-linux-gnu-ranlib
  export CFLAGS_aarch64_unknown_linux_gnu="--sysroot=${sysroot} ${headers}"
  export CXXFLAGS_aarch64_unknown_linux_gnu="--sysroot=${sysroot} ${cxx_headers} ${headers}"
  export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="${cc_wrapper}"
  export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C link-arg=--sysroot=${sysroot}"
  export PKG_CONFIG_ALLOW_CROSS=1
  export PKG_CONFIG_SYSROOT_DIR_aarch64_unknown_linux_gnu="${sysroot}"
  export PKG_CONFIG_LIBDIR_aarch64_unknown_linux_gnu="${sysroot}/usr/lib/aarch64-linux-gnu/pkgconfig"
  # Read by host-arch.sh, release-path-remap.sh and build-package-root.sh.
  export AEGIS_RELEASE_CROSS_TARGET=aarch64-unknown-linux-gnu
}

# A host whose compiler differs from the reviewed one, or whose headers still
# reach the object file, does not start the build.
portable_cross_admit() {
  local probe symbols
  python3 -I -B "${ROOT}/scripts/lib/portable_cross_toolchain.py" || return 1
  probe="$(mktemp -d "${TMPDIR:-/tmp}/aegis-portable-cross-probe.XXXXXX")"
  cat > "${probe}/probe.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
int probe(const char *text) {
  int value = 0;
  sscanf(text, "%d", &value);
  return value + (int)strtol(text, 0, 10);
}
C
  # shellcheck disable=SC2086 # the flags are words
  if ! "${cc_wrapper}" -std=gnu17 -O2 ${CFLAGS_aarch64_unknown_linux_gnu} \
      -c -o "${probe}/probe.o" "${probe}/probe.c" \
      || ! symbols="$(/usr/bin/aarch64-linux-gnu-nm -u "${probe}/probe.o")"; then
    rm -rf "${probe}"
    echo "portable arm64 cross compiler does not build against the sysroot headers" >&2
    return 1
  fi
  rm -rf "${probe}"
  if [[ "${symbols}" == *__isoc23* || "${symbols}" != *__isoc99_sscanf* ]]; then
    echo "portable arm64 cross compiler used the headers of the build host" >&2
    return 1
  fi
}
