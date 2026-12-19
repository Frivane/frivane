#!/usr/bin/env bash
# Источник пакетов на настоящих инструментах SDK: сборка, подпись, чтение, подмены.
# Пакеты учебные, ключ учебный. Роутер и root не нужны.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SDK=$(cd "${AEGIS_OPENWRT_TEST_SDK:?Укажите каталог SDK}" && pwd)
# shellcheck source=scripts/lib/openwrt-pack.sh
source "$ROOT/scripts/lib/openwrt-pack.sh"
format=$(openwrt_sdk_format "$SDK")
bin="$SDK/staging_dir/host/bin"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
umask 022
version=$(openwrt_version "$ROOT")
refused() { if "$@" > "$work/out" 2>&1; then cat "$work/out"; echo "Принято то, что должно быть отвергнуто: $*" >&2; exit 1; fi; }

mkdir "$work/in" "$work/frivane"
echo fixture > "$work/frivane/fixture"
PYTHONDONTWRITEBYTECODE=1 python3 "$ROOT/packaging/openwrt/stage_luci.py" \
  --format "$format" --version "$version" --output "$work/luci" > /dev/null
if [[ "$format" == apk ]]; then
  for row in frivane:x86_64:frivane luci-app-frivane:noarch:luci; do
    IFS=: read -r name arch source <<< "$row"
    file="$name-$version.apk"
    [[ "$name" != frivane ]] || file="$name-$version.$arch.apk"
    openwrt_fakeroot "$SDK" "$work/$source" "$bin/apk" mkpkg --info "name:$name" --info "version:$version" \
      --info "arch:$arch" --info 'description:fixture' --files "$work/$source" --output "$work/in/$file"
  done
else
  PYTHONPATH="$ROOT/packaging/openwrt" python3 -B - "$work/frivane" "$version" <<'P'
import ipk, pathlib, sys
ipk.write(pathlib.Path(sys.argv[1]), ipk.control('frivane', sys.argv[2], 'x86_64', ipk.DEPENDS, 'fixture'), {})
P
  for source in frivane luci; do
    openwrt_pack_ipk "$SDK" "$work/$source" "$work/in" 1700000000 > /dev/null
  done
fi

"$ROOT/scripts/qa/openwrt/training-keys.sh" "$SDK" "$work/keys" > /dev/null
"$ROOT/scripts/qa/openwrt/training-keys.sh" "$SDK" "$work/other" > /dev/null
build() { "$ROOT/scripts/release/build-openwrt-feed.sh" "$SDK" "$work/in" "$1" > /dev/null; }
sign() { "$ROOT/scripts/release/sign-openwrt-feed.sh" "$SDK" "$1" "$2/feed.sec" "$3/feed.pub"; }

build "$work/feed"
sign "$work/feed" "$work/keys" "$work/keys"
test -f "$work/feed/TRAINING-KEY-DO-NOT-PUBLISH"
[[ -z $(grep -rlE 'PRIVATE KEY|^RWRC' "$work/feed" || true) ]]
echo 'ПРОШЛО: источник собран, подписан и прочитан открытым ключом'

build "$work/pair"
refused sign "$work/pair" "$work/keys" "$work/other"
echo 'ПРОШЛО: чужой открытый ключ отвергнут'

build "$work/changed"
echo x >> "$(compgen -G "$work/changed/frivane*.$format")"
refused sign "$work/changed" "$work/keys" "$work/keys"
echo 'ПРОШЛО: изменённый после сборки пакет не подписан'

build "$work/mode"
chmod 644 "$work/keys/feed.sec"
refused sign "$work/mode" "$work/keys" "$work/keys"
chmod 600 "$work/keys/feed.sec"
cp "$work/keys/feed.sec" "$work/mode/feed.sec"
refused "$ROOT/scripts/release/sign-openwrt-feed.sh" "$SDK" "$work/mode" "$work/mode/feed.sec" "$work/keys/feed.pub"
echo 'ПРОШЛО: открытый всем ключ и ключ внутри источника отвергнуты'

touch "$work/in/extra.$format"
refused build "$work/extra"
echo 'ПРОШЛО: лишний пакет не попал в источник'
echo "ИТОГ: источник $format проверен"
