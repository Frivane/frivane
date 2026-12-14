#!/usr/bin/env bash
# Аналог build-musl-release.sh с компилятором из SDK OpenWrt 25.12.6.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
[[ $# == 3 ]] || {
  echo 'Использование: build-openwrt-client.sh aarch64|x86_64|armv7 SDK ВЫХОД' >&2; exit 64;
}
[[ $(uname -sm) == 'Linux x86_64' ]] || { echo 'Нужен Linux x86_64.' >&2; exit 78; }
arch=$1
SDK=$(cd "$2" && pwd)
mkdir -p "$3"
OUT=$(cd "$3" && pwd)
case "$arch" in
  aarch64) target=aarch64-unknown-linux-musl; prefix=aarch64-openwrt-linux-musl ;;
  x86_64) target=x86_64-unknown-linux-musl; prefix=x86_64-openwrt-linux-musl ;;
  armv7) target=armv7-unknown-linux-musleabihf; prefix=arm-openwrt-linux-muslgnueabi ;;
  *) echo 'Неизвестная архитектура.' >&2; exit 64 ;;
esac
shopt -s nullglob
compilers=("$SDK"/staging_dir/toolchain-*/bin/"$prefix-gcc")
[[ ${#compilers[@]} == 1 ]] || { echo 'Не найден единственный компилятор SDK.' >&2; exit 66; }
cc=${compilers[0]}
toolchain=${cc%/bin/*}
grep -Fx 'GCC_VERSION=14.3.0' "$toolchain/info.mk" >/dev/null
grep -Fx 'LIBC_VERSION=1.2.5' "$toolchain/info.mk" >/dev/null
for tool in cmake perl file python3; do command -v "$tool" >/dev/null; done
[[ -x "$HOME/.cargo/bin/cargo" ]] || { echo 'Нет cargo в ~/.cargo/bin.' >&2; exit 69; }
export PATH="$toolchain/bin:$HOME/.cargo/bin:$PATH"
export STAGING_DIR="$SDK/staging_dir"
key=${target//-/_}
upper=$(printf '%s' "$key" | tr '[:lower:]' '[:upper:]')
export "CC_${key}=$cc"
export "CXX_${key}=$toolchain/bin/$prefix-g++"
export "AR_${key}=$toolchain/bin/$prefix-ar"
export "CARGO_TARGET_${upper}_LINKER=$cc"
if [[ "$arch" == armv7 ]]; then
  # bindgen обязан читать заголовки цели: у 64-битной машины другие размеры типов.
  export "BINDGEN_EXTRA_CLANG_ARGS_${key}=--sysroot=$toolchain -isystem $toolchain/include"
fi
# При явном --target Cargo применяет RUSTFLAGS только к целевым объектам.
# Общий remap-модуль поддерживает этот режим без списка cross-target.
unset AEGIS_RELEASE_CROSS_TARGET
export RUSTFLAGS='-C target-feature=+crt-static -C link-arg=-static-libstdc++'
export CARGO_TARGET_DIR="${AEGIS_OPENWRT_TARGET_DIR:-$ROOT/target/openwrt-$arch}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
# Сначала измеряем полный ELF, затем strip выполняется явно и фиксируется.
export CARGO_PROFILE_RELEASE_STRIP=none
export AEGIS_BUILD_GIT_SHA="${AEGIS_BUILD_GIT_SHA:-$(git -C "$ROOT" rev-parse HEAD)}"
export AEGIS_BUILD_TIMESTAMP="${AEGIS_BUILD_TIMESTAMP:-$(git -C "$ROOT" show -s --format=%cI HEAD)}"
export AEGIS_BUILD_TARGET="$target"
export AEGIS_CARGO_LOCK_SHA256="$(sha256sum "$ROOT/Cargo.lock" | cut -d ' ' -f 1)"
. "$ROOT/scripts/lib/release-path-remap.sh"
cd "$ROOT"
# speed — обычный профиль выпуска. small уменьшает собственный код, а шифры и
# BoringSSL оставляет на opt-level 3: иначе aws-lc собирает другой набор кода.
profile=()
case "${AEGIS_OPENWRT_PROFILE:-speed}" in
  speed) ;;
  small)
    profile=(--config 'profile.release.opt-level="s"')
    mapfile -t fast < <(python3 "$ROOT/scripts/lib/openwrt_fast_crates.py" "$ROOT/Cargo.lock")
    [[ ${#fast[@]} -gt 0 ]]
    for crate in "${fast[@]}"; do
      profile+=(--config "profile.release.package.\"$crate\".opt-level=3")
    done ;;
  *) echo 'Неизвестный профиль: нужен speed или small.' >&2; exit 64 ;;
esac
check_resources() {
  local memory disk
  memory=$(awk '/MemAvailable:/ {print $2}' /proc/meminfo)
  disk=$(df --output=avail -B1 / | tail -1 | tr -d ' ')
  printf 'Ресурсы: MemAvailable=%s KiB, свободно /=%s байт\n' "$memory" "$disk"
  [[ "$memory" -ge 5242880 && "$disk" -ge 32212254720 ]] || return 75
}
read -r -a names <<< "${AEGIS_OPENWRT_COMPONENTS:-aegis-client aegis-openwrt-control} ${AEGIS_OPENWRT_EXTRA_PACKAGES:-}"
for name in "${names[@]}"; do
  args=(-p "$name")
  tuning=(${profile[@]+"${profile[@]}"})
  export AEGIS_BUILD_FEATURES=none
  case "$name" in
    aegis-client)
      # Точный набор build-package-root.sh и build-release-bundle.sh.
      export AEGIS_BUILD_FEATURES=raw-socket,chrome-like-tls,chrome-like-quic
      args+=(--features "$AEGIS_BUILD_FEATURES") ;;
    aegis-openwrt-control) args=(--manifest-path packaging/openwrt/control/Cargo.toml); tuning=() ;;
    aegis-server|aegis-openwrt-gateway) ;;
    *) exit 64 ;;
  esac
  check_resources
  release_remapped "$HOME/.cargo/bin/cargo" build --offline --locked --release \
    "${args[@]}" ${tuning[@]+"${tuning[@]}"} --target "$target"
done
: > "$OUT/elf-receipt.txt"
for name in "${names[@]}"; do
  src="$CARGO_TARGET_DIR/$target/release/$name"
  {
    printf 'До strip: %s\n' "$name"
    file "$src"
    wc -c "$src"
    sha256sum "$src"
    "$toolchain/bin/$prefix-readelf" -h -lW -dW "$src"
  } >> "$OUT/elf-receipt.txt"
  file "$src" | grep -Eq 'statically linked|static-pie linked'
  if "$toolchain/bin/$prefix-readelf" -lW "$src" | grep -q INTERP; then
    echo 'Найден динамический загрузчик.' >&2; exit 65
  fi
  if "$toolchain/bin/$prefix-readelf" -dW "$src" | grep -q NEEDED; then
    echo 'Найдена динамическая зависимость.' >&2; exit 65
  fi
  if [[ "$arch" == armv7 ]]; then
    # Общий файл для Cortex-A7, A9 и A15: вещественные числа через регистры VFP.
    "$toolchain/bin/$prefix-readelf" -hW "$src" | grep -F 'hard-float ABI' >/dev/null ||
      { echo 'Нужен ARM EABI с hard-float.' >&2; exit 65; }
  fi
  install -m 0755 "$src" "$OUT/$name"
  "$toolchain/bin/$prefix-strip" --strip-unneeded "$OUT/$name"
done
for name in "${names[@]}"; do verify_release_host_paths "$OUT/$name"; done
{
  date -u '+%Y-%m-%dT%H:%M:%SZ'
  printf 'Цель: %s\nFeatures клиента: raw-socket,chrome-like-tls,chrome-like-quic\n' "$target"
  "$cc" --version | head -1
  printf 'Профиль: %s\n' "${AEGIS_OPENWRT_PROFILE:-speed}"
  printf 'Исходный коммит: %s\n' "$AEGIS_BUILD_GIT_SHA"
  for name in "${names[@]}"; do
    printf 'После strip: %s\n' "$name"
    file "$OUT/$name"
    wc -c "$OUT/$name"
    sha256sum "$OUT/$name"
    # У gateway пока нет команды --version; версия берётся из той же головы.
    if [[ "$name" == aegis-openwrt-gateway ]]; then
      python3 -c 'import sys,tomllib; print("aegis-openwrt-gateway (Cargo.toml):", tomllib.load(open(sys.argv[1], "rb"))["package"]["version"])' \
        "$ROOT/aegis-openwrt-gateway/Cargo.toml"
      continue
    fi
    case "$arch" in
      aarch64) qemu-aarch64-static -cpu cortex-a53 "$OUT/$name" --version ;;
      # Самый слабый процессор цели: лишняя инструкция остановит запуск здесь.
      armv7) qemu-arm-static -cpu cortex-a9 "$OUT/$name" --version ;;
      *) "$OUT/$name" --version ;;
    esac
  done
} | tee "$OUT/build-receipt.txt"
