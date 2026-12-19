#!/usr/bin/env bash
# Список пакетов одного выпуска и одной архитектуры. Без подписи: ключ здесь не нужен.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
[[ $# == 3 ]] || {
  echo 'Использование: build-openwrt-feed.sh SDK КАТАЛОГ_ПАКЕТОВ НОВЫЙ_КАТАЛОГ' >&2; exit 64;
}
[[ $(uname -sm) == 'Linux x86_64' ]] || { echo 'Нужен Linux x86_64.' >&2; exit 78; }
# shellcheck source=scripts/lib/openwrt-pack.sh
source "$ROOT/scripts/lib/openwrt-pack.sh"
SDK=$(cd "$1" && pwd)
IN=$(cd "$2" && pwd)
[[ ! -e "$3" ]] || { echo 'Каталог результата уже существует.' >&2; exit 73; }
format=$(openwrt_sdk_format "$SDK")
umask 022
mkdir -p "$3"
OUT=$(cd "$3" && pwd)
shopt -s nullglob
packages=("$IN"/*."$format")
# Ровно программа и страница: лишний файл не должен попасть в источник незаметно.
[[ ${#packages[@]} == 2 && -n $(compgen -G "$IN/frivane[-_]*.$format") &&
  -n $(compgen -G "$IN/luci-app-frivane[-_]*.$format") ]] || {
  echo 'Нужны ровно два пакета: frivane и luci-app-frivane.' >&2; exit 65;
}
for package in "${packages[@]}"; do
  [[ -f "$package" && ! -L "$package" ]] || exit 65
  # apk скачивает файл строго по имени «пакет-версия.apk», без архитектуры.
  name=${package##*/}
  if [[ "$format" == apk && "$name" =~ ^(frivane-[0-9.]+-r[0-9]+)\.[a-z0-9_-]+\.apk$ ]]; then
    name="${BASH_REMATCH[1]}.apk"
  fi
  install -m 0644 "$package" "$OUT/$name"
done
cd "$OUT"
if [[ "$format" == apk ]]; then
  # --allow-untrusted относится к входным пакетам: подписывается только список.
  "$SDK/staging_dir/host/bin/apk" mkndx --root "$SDK" --keys-dir "$SDK" --allow-untrusted \
    --output packages.adb ./*.apk
else
  MKHASH="$SDK/staging_dir/host/bin/mkhash" bash "$SDK/scripts/ipkg-make-index.sh" . > Packages.manifest
  # Как в package/Makefile OpenWrt 24.10: служебные поля в список не входят.
  grep -vE '^(Maintainer|LicenseFiles|Source|SourceName|Require|SourceDateEpoch)' Packages.manifest > Packages
  rm Packages.manifest
  openwrt_usign_padding Packages
  gzip -9nc Packages > Packages.gz
fi
sha256sum -- * > SHA256SUMS
cat SHA256SUMS
echo 'Список не подписан. Следующий шаг: sign-openwrt-feed.sh.'
