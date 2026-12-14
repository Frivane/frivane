#!/usr/bin/env bash
# Лицензии C runtime из официального зеркала; извлекаем только три файла.
set -euo pipefail
[[ $# == 1 && $(uname -sm) == 'Linux x86_64' ]] || {
  echo 'Использование на Linux x86_64: build-openwrt-legal.sh КАТАЛОГ' >&2; exit 64;
}
[[ ! -e "$1" ]] || { echo 'Каталог результата уже существует.' >&2; exit 73; }
umask 022
mkdir -p "$1"
OUT=$(cd "$1" && pwd)
download() {
  local archive=$1 digest=$2
  local url="https://downloads.openwrt.org/sources/$archive"
  # downloads.openwrt.org перенаправляет исходники на sources.openwrt.org.
  curl --fail --location --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --output "$OUT/$archive" "$url"
  printf '%s  %s\n' "$digest" "$OUT/$archive" | sha256sum -c -
  {
    date -u '+%Y-%m-%dT%H:%M:%SZ'
    printf 'URL %s\n' "$url"
    wc -c "$OUT/$archive"
    sha256sum "$OUT/$archive"
  } | tee -a "$OUT/download-receipt.txt"
}
# Суммы опубликованы в OpenWrt v25.12.6, toolchain/{musl,gcc}/common.mk.
download musl-1.2.5.tar.gz a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4
download gcc-14.3.0.tar.xz e0dc77297625631ac8e50fa92fffefe899a4eb702592da5c32ef04e2293aca3a
mkdir "$OUT/musl" "$OUT/gcc"
tar -xOf "$OUT/musl-1.2.5.tar.gz" musl-1.2.5/COPYRIGHT > "$OUT/musl/COPYRIGHT"
for name in COPYING3 COPYING.RUNTIME; do
  tar -xOf "$OUT/gcc-14.3.0.tar.xz" "gcc-14.3.0/$name" > "$OUT/gcc/$name"
done
sha256sum "$OUT/musl/COPYRIGHT" "$OUT/gcc/COPYING3" "$OUT/gcc/COPYING.RUNTIME" \
  | tee -a "$OUT/download-receipt.txt"
rm -- "$OUT/musl-1.2.5.tar.gz" "$OUT/gcc-14.3.0.tar.xz"
