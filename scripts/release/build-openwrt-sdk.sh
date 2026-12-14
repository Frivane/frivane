#!/usr/bin/env bash
# Загрузка только на сборочной Linux-машине; архивы сверяются до распаковки.
set -euo pipefail
[[ $(uname -sm) == 'Linux x86_64' ]] || {
  echo 'Нужна сборочная Linux x86_64, не компьютер владельца.' >&2; exit 78;
}
[[ $# == 2 || $# == 3 ]] || {
  echo 'Использование: build-openwrt-sdk.sh aarch64|x86_64|armv7 КАТАЛОГ [25.12.6|24.10.8]' >&2; exit 64;
}
release=${3:-25.12.6}
# SDK 24.10.8 нужен только для упаковки ipk: программы собирает SDK 25.12.6.
case "$release/$1" in
  25.12.6/aarch64)
    target=mediatek/filogic
    name=openwrt-sdk-25.12.6-mediatek-filogic_gcc-14.3.0_musl.Linux-x86_64
    digest=1c04ac47bdfc361d6aab299eb520d570e368013dedcb8d29cf39dc7168ae642e ;;
  25.12.6/x86_64)
    target=x86/64
    name=openwrt-sdk-25.12.6-x86-64_gcc-14.3.0_musl.Linux-x86_64
    digest=1864152619092e781fa36a401960c8e9ae42d6a364c44ee5f0b197ca5f3c0fcc ;;
  25.12.6/armv7)
    # Cortex-A9 без NEON и аппаратного деления: такой libstdc++ подходит и A7, и A15.
    target=mvebu/cortexa9
    name=openwrt-sdk-25.12.6-mvebu-cortexa9_gcc-14.3.0_musl_eabi.Linux-x86_64
    digest=fc59dddc696b88e32662f4b1611c880bed24a88115ae423b640c81d071bec8ab ;;
  24.10.8/x86_64)
    target=x86/64
    name=openwrt-sdk-24.10.8-x86-64_gcc-13.3.0_musl.Linux-x86_64
    digest=ac4a0405d2eea821b06f93c14ba13ffa90ad0457648903df7dde02570027ab21 ;;
  24.10.8/aarch64)
    target=mediatek/filogic
    name=openwrt-sdk-24.10.8-mediatek-filogic_gcc-13.3.0_musl.Linux-x86_64
    digest=d9fd074f281823a3023e8f6a73aaac598018c898ec9ac4d1c507b596930d7482 ;;
  *) echo 'Неизвестная архитектура или выпуск.' >&2; exit 64 ;;
esac
umask 022
mkdir -p "$2"
cd "$2"
[[ ! -e "$name" ]] || { echo 'SDK уже существует; используйте новый каталог.' >&2; exit 73; }
base="https://downloads.openwrt.org/releases/$release/targets/$target"
archive="$name.tar.zst"
curl --fail --proto '=https' "$base/sha256sums" -o "$archive.sha256sums"
grep -Fx "$digest *$archive" "$archive.sha256sums" >/dev/null
curl --fail --proto '=https' "$base/$archive" -o "$archive"
printf '%s  %s\n' "$digest" "$archive" | sha256sum -c -
{
  date -u '+%Y-%m-%dT%H:%M:%SZ'
  printf 'URL %s/%s\n' "$base" "$archive"
  wc -c "$archive"
  sha256sum "$archive"
} | tee "$archive.receipt"
tar --zstd -xf "$archive"
printf 'SDK=%s/%s\n' "$PWD" "$name"
