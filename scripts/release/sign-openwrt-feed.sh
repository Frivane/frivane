#!/usr/bin/env bash
# Подпись списка пакетов. Настоящий ключ создаёт и хранит владелец; в Git его нет.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
[[ $# == 4 ]] || {
  echo 'Использование: sign-openwrt-feed.sh SDK КАТАЛОГ_ИСТОЧНИКА ЗАКРЫТЫЙ_КЛЮЧ ОТКРЫТЫЙ_КЛЮЧ' >&2; exit 64;
}
[[ $(uname -sm) == 'Linux x86_64' ]] || { echo 'Нужен Linux x86_64.' >&2; exit 78; }
# shellcheck source=scripts/lib/openwrt-pack.sh
source "$ROOT/scripts/lib/openwrt-pack.sh"
SDK=$(cd "$1" && pwd)
FEED=$(cd "$2" && pwd)
SECRET=$(realpath "$3")
PUBLIC=$(realpath "$4")
format=$(openwrt_sdk_format "$SDK")
bin="$SDK/staging_dir/host/bin"
[[ -f "$SECRET" && -f "$PUBLIC" ]] || { echo 'Нет ключа.' >&2; exit 66; }
case "$SECRET/" in "$FEED"/* | "$ROOT"/*)
  echo 'Закрытый ключ не должен лежать в источнике пакетов или в исходниках.' >&2; exit 65 ;;
esac
[[ $(stat -c %a "$SECRET") == 600 || $(stat -c %a "$SECRET") == 400 ]] || {
  echo 'Закрытый ключ должен быть доступен только владельцу: права 600 или 400.' >&2; exit 65;
}
cd "$FEED"
# Подписываем ровно то, что записал build-openwrt-feed.sh.
sha256sum --check --strict --quiet SHA256SUMS
umask 022
keys=$(mktemp -d)
trap 'rm -rf -- "$keys"' EXIT
if [[ "$format" == apk ]]; then
  [[ -f packages.adb ]] || { echo 'Нет packages.adb.' >&2; exit 66; }
  key=frivane.pem
  "$bin/apk" mkndx --root "$SDK" --keys-dir "$SDK" --allow-untrusted \
    --sign "$SECRET" --output signed.adb ./*.apk
  # Читаем список как роутер, с одним открытым ключом: чужая пара не пройдёт.
  mkdir "$keys/root" "$keys/trusted"
  install -m 0644 "$PUBLIC" "$keys/trusted/$key"
  arch=$("$bin/apk" adbdump --format json signed.adb |
    python3 -c 'import json,sys; print(next(p["arch"] for p in json.load(sys.stdin)["packages"] if p["name"] == "frivane"))')
  reader=("$bin/apk" --root "$keys/root" --keys-dir "$keys/trusted" --arch "$arch"
    --repositories-file /dev/null --repository "$FEED/signed.adb")
  "${reader[@]}" add --initdb --usermode
  "${reader[@]}" update
  "${reader[@]}" search --exact frivane | grep -F 'frivane-' >/dev/null ||
    { echo 'Подписанный список не читается открытым ключом.' >&2; exit 65; }
  mv signed.adb packages.adb
else
  [[ -f Packages && -f Packages.gz ]] || { echo 'Нет Packages.' >&2; exit 66; }
  # opkg ищет открытый ключ по имени файла, равному его отпечатку.
  key=$("$bin/usign" -F -p "$PUBLIC")
  [[ "$key" =~ ^[0-9a-f]{16}$ ]] || { echo 'Неверный открытый ключ.' >&2; exit 65; }
  "$bin/usign" -S -m Packages -s "$SECRET" -x Packages.sig
  "$bin/usign" -V -q -m Packages -p "$PUBLIC" -x Packages.sig
fi
install -m 0644 "$PUBLIC" "$FEED/$key"
rm -f TRAINING-KEY-DO-NOT-PUBLISH
if grep -qi 'training' "$PUBLIC" || [[ -e "$(dirname "$SECRET")/TRAINING" ]]; then
  echo 'Источник подписан учебным ключом и годится только для стенда.' | tee TRAINING-KEY-DO-NOT-PUBLISH
fi
rm SHA256SUMS
sha256sum -- * > SHA256SUMS
cat SHA256SUMS
printf 'Открытый ключ для роутера: %s\n' "$key"
