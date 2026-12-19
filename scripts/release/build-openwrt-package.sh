#!/usr/bin/env bash
# Пакеты frivane и luci-app-frivane через официальный SDK: APK v3 для 25.12, ipk для 24.10.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
[[ $# == 4 ]] || {
  echo 'Использование: build-openwrt-package.sh aarch64|x86_64|armv7 SDK БИНАРНЫЕ_ФАЙЛЫ ВЫХОД' >&2; exit 64;
}
: "${AEGIS_OPENWRT_GATEWAY:?Укажите готовый статический aegis-openwrt-gateway}"
: "${AEGIS_OPENWRT_GATEWAY_LEGAL:?Укажите лицензии и NOTICE gateway}"
: "${AEGIS_OPENWRT_MUSL_COPYRIGHT:?Укажите COPYRIGHT musl из сверенного исходного архива SDK}"
: "${AEGIS_OPENWRT_MUSL_SHA256:?Укажите SHA256 COPYRIGHT musl}"
: "${AEGIS_OPENWRT_GCC_LEGAL:?Укажите COPYING3 и COPYING.RUNTIME GCC, которым собраны файлы}"
[[ $(uname -sm) == 'Linux x86_64' ]] || { echo 'Нужен Linux x86_64.' >&2; exit 78; }
# shellcheck source=scripts/lib/openwrt-pack.sh
source "$ROOT/scripts/lib/openwrt-pack.sh"
case "$1" in
  aarch64) package_arch=${AEGIS_OPENWRT_PACKAGE_ARCH:-aarch64_cortex-a53} ;;
  x86_64) package_arch=${AEGIS_OPENWRT_PACKAGE_ARCH:-x86_64} ;;
  armv7) package_arch=${AEGIS_OPENWRT_PACKAGE_ARCH:-arm_cortex-a7_neon-vfpv4} ;;
  *) exit 64 ;;
esac
SDK=$(cd "$2" && pwd)
BIN=$(cd "$3" && pwd)
mkdir -p "$4"
OUT=$(cd "$4" && pwd)
version=$(openwrt_version "$ROOT")
format=$(openwrt_sdk_format "$SDK")
umask 022
work=$(mktemp -d "$OUT/.stage.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
# Имя архитектуры проверяет stage.py по закрытому списку цели.
python3 -I -B "$ROOT/packaging/openwrt/stage.py" --arch "$1" \
  --format "$format" --version "$version" --package-arch "$package_arch" \
  --client "$BIN/aegis-client" --control "$BIN/aegis-openwrt-control" \
  --gateway "$AEGIS_OPENWRT_GATEWAY" --gateway-legal "$AEGIS_OPENWRT_GATEWAY_LEGAL" \
  --musl-copyright "$AEGIS_OPENWRT_MUSL_COPYRIGHT" --musl-sha256 "$AEGIS_OPENWRT_MUSL_SHA256" \
  --gcc-legal "$AEGIS_OPENWRT_GCC_LEGAL" --output "$work/aegis" > "$OUT/contents.json"
if [[ ${AEGIS_OPENWRT_TRANSITION:-0} == 1 ]]; then
  source "$ROOT/scripts/lib/openwrt-transition.sh"
  openwrt_transition
  exit 0
fi
python3 -I -B "$ROOT/packaging/openwrt/stage_luci.py" --format "$format" --version "$version" \
  --output "$work/luci" > "$OUT/contents-luci.json"

if [[ "$format" == ipk ]]; then
  # Одна дата на все файлы: повтор из того же коммита даёт те же байты.
  epoch=${SOURCE_DATE_EPOCH:?Укажите SOURCE_DATE_EPOCH исходного коммита}
  openwrt_pack_ipk "$SDK" "$work/aegis" "$OUT" "$epoch"
  openwrt_pack_ipk "$SDK" "$work/luci" "$OUT" "$epoch"
  for package in "$OUT"/*.ipk; do sha256sum "$package"; done
  echo 'Пакеты ipk не подписаны: opkg проверяет подпись списка пакетов, а не файла.'
  exit 0
fi

apk="$SDK/staging_dir/host/bin/apk"
common=(--info "version:$version" --info 'license:MIT OR Apache-2.0' --info 'maintainer:degree team')
hooks="$ROOT/packaging/openwrt/hooks"
depends=$(PYTHONPATH="$ROOT/packaging/openwrt" python3 -B -c 'import ipk; print(*ipk.DEPENDS)')
args=(mkpkg --info name:frivane --info "provides:aegis=$version" --info replaces:aegis --info "arch:$package_arch" "${common[@]}"
  --info 'description:Frivane client and protected LAN gateway' --info "depends:$depends"
  --files "$work/aegis" --output "$OUT/frivane-${version}.${package_arch}.apk"
  --script "post-install:$hooks/post-install" --script "post-upgrade:$hooks/post-install"
  --script "pre-upgrade:$hooks/pre-upgrade" --script "pre-deinstall:$hooks/pre-deinstall")
openwrt_fakeroot "$SDK" "$work/aegis" "$apk" "${args[@]}"
reload="$ROOT/packaging/openwrt/luci/reload"
depends=$(PYTHONPATH="$ROOT/packaging/openwrt" python3 -B -c 'import stage_luci; print(*stage_luci.DEPENDS)')
args=(mkpkg --info name:luci-app-frivane --info "provides:luci-app-aegis=$version" --info replaces:luci-app-aegis --info arch:noarch "${common[@]}"
  --info 'description:Frivane page for LuCI' --info "depends:$depends"
  --files "$work/luci" --output "$OUT/luci-app-frivane-${version}.apk")
for hook in post-install post-upgrade post-deinstall; do args+=(--script "$hook:$reload"); done
openwrt_fakeroot "$SDK" "$work/luci" "$apk" "${args[@]}"
"$apk" adbdump --format json "$OUT/frivane-${version}.${package_arch}.apk" > "$OUT/package.json"
"$apk" adbdump --format json "$OUT/luci-app-frivane-${version}.apk" > "$OUT/package-luci.json"
for package in "$OUT"/*.apk; do sha256sum "$package"; done
echo 'APK не подписаны. Подпись выпуска выполняется отдельно, закрытый ключ сборщику не нужен.'
