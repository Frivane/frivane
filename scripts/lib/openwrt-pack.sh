# Общая упаковка каталога средствами официального SDK OpenWrt.
# Подключается сценариями build-openwrt-*.sh; сама ничего не запускает.

# Статический файл один для обоих выпусков, формат пакета зависит от SDK.
openwrt_sdk_format() {
  local sdk=$1
  if [[ -x "$sdk/staging_dir/host/bin/apk" ]] &&
    "$sdk/staging_dir/host/bin/apk" --version | grep -F 'apk-tools 3.0.' >/dev/null; then
    echo apk
  elif [[ -f "$sdk/scripts/ipkg-build" ]]; then
    echo ipk
  else
    echo 'В SDK нет ни apk 3.0, ни ipkg-build.' >&2
    return 66
  fi
}

openwrt_version() {
  local root=$1 source version
  source=$(python3 -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["package"]["version"])' \
    "$root/aegis-client/Cargo.toml")
  version=${AEGIS_OPENWRT_VERSION:-${source}-r1}
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+$ ]] || {
    echo 'Неверная версия пакета.' >&2
    return 64
  }
  echo "$version"
}

# fakeroot меняет только метаданные архива, процесс не получает root.
openwrt_fakeroot() {
  local sdk=$1 stage=$2
  shift 2
  STAGING_DIR_HOST="$sdk/staging_dir/host" "$sdk/staging_dir/host/bin/fakeroot" -- \
    bash -c 'chown -R 0:0 "$1"; shift; exec "$@"' _ "$stage" "$@"
}

# openwrt_pack_ipk SDK КАТАЛОГ ВЫХОД ЭПОХА: каталог CONTROL уже подготовлен.
openwrt_pack_ipk() {
  local sdk=$1 stage=$2 out=$3 epoch=$4
  [[ "$epoch" =~ ^[0-9]+$ ]] || return 64
  # ipkg-build берёт дату файлов из SOURCE_DATE_EPOCH и сам считает размер.
  SOURCE_DATE_EPOCH=$epoch PATH="$sdk/staging_dir/host/bin:$PATH" TOPDIR="$sdk" \
    openwrt_fakeroot "$sdk" "$stage" bash "$sdk/scripts/ipkg-build" "$stage" "$out"
}

# usign ошибается в SHA-512 при двух длинах хвоста; OpenWrt дописывает две строки.
openwrt_usign_padding() {
  case "$(((64 + $(wc -c < "$1")) % 128))" in
    110 | 111) printf '\n\n' >> "$1" ;;
  esac
}
