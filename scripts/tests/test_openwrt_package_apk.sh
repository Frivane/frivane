#!/usr/bin/env bash
# Две реальные транзакции удаления apk в отдельной пользовательской базе.
set -euo pipefail
: "${AEGIS_OPENWRT_TEST_SDK:?Укажите официальный SDK OpenWrt 25.12.6}"
[[ $(id -u) != 0 ]] || { echo 'Этот тест не запускают под root.' >&2; exit 78; }
apk="$AEGIS_OPENWRT_TEST_SDK/staging_dir/host/bin/apk"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir -p fixture/usr/share/fixture root
printf 'Тестовый файл.\n' > fixture/usr/share/fixture/payload
printf '#!/bin/sh\nexit 78\n' > refuse
"$apk" mkpkg --info name:aegis-fixture --info version:1-r1 --info arch:x86_64 \
  --files fixture --script "pre-deinstall:$work/refuse" --output fixture.apk
options=(--root "$work/root" --repositories-file /dev/null --network=no
  --allow-untrusted --force-no-chroot)
"$apk" "${options[@]}" add --usermode --initdb "$work/fixture.apk"
"$apk" "${options[@]}" del aegis-fixture
[[ ! -e root/usr/share/fixture/payload ]]
echo 'Проверка 1: отказ pre-deinstall не остановил удаление.'
"$apk" "${options[@]}" add "$work/fixture.apk"
mkdir -p root/etc/apk/commit_hooks.d
cp refuse root/etc/apk/commit_hooks.d/guard
chmod 0755 root/etc/apk/commit_hooks.d/guard
if "$apk" "${options[@]}" del aegis-fixture; then
  echo 'Ошибка: pre-commit не остановил удаление.' >&2; exit 1
fi
test -f root/usr/share/fixture/payload
echo 'Проверка 2: отказ pre-commit остановил удаление; файл сохранён.'
