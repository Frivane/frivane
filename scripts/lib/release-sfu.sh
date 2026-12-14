#!/usr/bin/env bash
# Build-only opt-in. This helper is never installed on a client or server.

configure_release_sfu() {
  SFU_CARGO_ARGS=()
  SFU_VERIFY_ARGS=()
  SFU_SERVER_FEATURES=none
  SFU_CLIENT_SUFFIX=""
  case "${AEGIS_BUILD_SFU_MEDIA-0}" in
    0) return 0 ;;
    1) ;;
    *) echo 'AEGIS_BUILD_SFU_MEDIA must be 0 or 1.' >&2; return 1 ;;
  esac
  if [[ -n "${AEGIS_RELEASE_CROSS_TARGET:-}" ]]; then
    echo 'SFU packages require a native, receipt-bound libvpx build.' >&2
    return 1
  fi
  : "${AEGIS_SFU_NATIVE_EXECUTION:?SFU native execution directory is required}"
  : "${AEGIS_SFU_NATIVE_RECEIPT:?SFU native receipt is required}"
  : "${AEGIS_SFU_NATIVE_RECEIPT_SHA256:?SFU native receipt digest is required}"
  : "${AEGIS_SFU_NOTICES:?SFU notice superset is required}"
  python3 -I -B "${ROOT}/scripts/lib/release-sfu.py" preflight --arch "${ARCH}" || return 1
  export PKG_CONFIG_LIBDIR="${AEGIS_SFU_NATIVE_EXECUTION}/prefix/lib/pkgconfig"
  export PKG_CONFIG_PATH=""
  export VPX_VERSION=1.17.0
  export VPX_STATIC=1
  SFU_CARGO_ARGS=(--features sfu-media-vp8)
  SFU_VERIFY_ARGS=(--sfu-media-vp8)
  SFU_SERVER_FEATURES=sfu-media-vp8
  SFU_CLIENT_SUFFIX=,sfu-media-vp8
}

stage_release_sfu() {
  [[ "${AEGIS_BUILD_SFU_MEDIA:-0}" == 1 ]] || return 0
  python3 -I -B "${ROOT}/scripts/lib/release-sfu.py" stage --arch "${ARCH}" \
    --doc-dir "$1" --client "$2" --server "$3"
}

# Role packages keep the exact documents already checked in package-root.
copy_release_sfu_documents() {
  [[ "${AEGIS_BUILD_SFU_MEDIA:-0}" == 1 ]] || return 0
  local rootfs="$1" stage="$2" package="$3" name source destination
  case "$package" in aegis-client|aegis-server) ;; *) return 1 ;; esac
  source="${rootfs}/usr/share/doc/aegis/third-party/libvpx"
  destination="${stage}/usr/share/doc/${package}/third-party/libvpx"
  [[ -d "$source" && ! -L "$source" && ! -e "$destination" && ! -L "$destination" ]] || return 1
  for name in LICENSE PATENTS SYMBOLS native-receipt.json inventory.json; do
    [[ -f "${source}/${name}" && ! -L "${source}/${name}" ]] || return 1
  done
  mkdir -p -m 0755 "$destination"
  for name in LICENSE PATENTS SYMBOLS native-receipt.json inventory.json; do
    cp "${source}/${name}" "${destination}/${name}" || return 1
    chmod 0644 "${destination}/${name}" || return 1
    cmp "${source}/${name}" "${destination}/${name}" || return 1
  done
}

release_sfu_rpm_entries() {
  [[ "${AEGIS_BUILD_SFU_MEDIA:-0}" == 1 ]] || return 0
  local package="$1" name
  case "$package" in aegis-client|aegis-server) ;; *) return 1 ;; esac
  printf '%%dir /usr/share/doc/%s/third-party/libvpx\n' "$package"
  for name in LICENSE PATENTS; do
    printf '%%license /usr/share/doc/%s/third-party/libvpx/%s\n' "$package" "$name"
  done
  for name in SYMBOLS native-receipt.json inventory.json; do
    printf '%%doc /usr/share/doc/%s/third-party/libvpx/%s\n' "$package" "$name"
  done
}
