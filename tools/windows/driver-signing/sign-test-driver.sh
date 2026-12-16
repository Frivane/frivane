#!/bin/bash
# Подпись своего драйвера aegis-tun для тестового режима Windows. Запускает только владелец,
# человек в окне Терминала, на своём Маке. Сеть не используется, ничего не публикуется.
#
#   sign-test-driver.sh init
#       Один раз: создаёт ключ и сертификат «Frivane test-mode driver» (RSA 3072, 2 года,
#       только подпись кода) в $KEYDIR. Ключ лежит только внутри PFX, зашифрованного
#       паролем (AES-256). Пароль вводит владелец; на экран, в журналы и в Git он не попадает.
#   sign-test-driver.sh sign <каталог сборки> <версия>
#       При каждом выпуске: подписывает aegis-tun.sys и aegis-tun.cat для x64 и arm64,
#       которые собрала тестовая машина (сборка драйвера и Inf2Cat). Пишет подписанные
#       файлы, публичный сертификат и SHA256SUMS в НОВУЮ папку signed-<версия>-<время>
#       рядом с каталогом сборки. Исходные файлы не меняются.
#
# Каталог сборки: x64/ и arm64/, в каждом aegis-tun.inf, aegis-tun.sys, aegis-tun.cat.
# Публикуется только сертификат (.cer). PFX никуда не копируется.
set -u
umask 077
unset OPENSSL_CONF OPENSSL_MODULES SSLKEYLOGFILE
KEYDIR=${FRIVANE_TEST_DRIVER_KEYDIR:-$HOME/.frivane-test-driver}
SUBJECT="/CN=Frivane test-mode driver/O=Frivane"
DAYS=730
export PATH=/opt/homebrew/opt/openssl@3/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
O=/opt/homebrew/opt/openssl@3/bin/openssl
S=/opt/homebrew/bin/osslsigncode
PASS=
stop() { PASS=; echo "СТОП: $1" >&2; exit 1; }
sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
[ -t 0 ] && [ -t 1 ] || stop "запускается только человеком в окне Терминала"
[ -x "$O" ] || stop "нет OpenSSL 3: brew install openssl@3"
[ -x "$S" ] || stop "нет osslsigncode: brew install osslsigncode"

ask() {
  IFS= read -r -s -p "$1" PASS; echo
  [ -n "$PASS" ] || stop "пустой пароль"
}
# Пароль идёт в openssl и osslsigncode только через неименованный канал, не через аргументы.
pass_fd() { printf '%s' "$PASS"; }

init() {
  [ ! -e "$KEYDIR" ] || stop "$KEYDIR уже есть — ключ создаётся один раз. Ничего не делаю."
  echo "Создаю ключ и сертификат «Frivane test-mode driver» в $KEYDIR."
  echo "Пароль хранится только у вас. Без него подписать драйвер нельзя; восстановить его нельзя."
  ask "Новый пароль PFX: "; local first=$PASS
  ask "Ещё раз: "; [ "$PASS" = "$first" ] || { first=; stop "пароли не совпали"; }; first=
  mkdir -m 700 "$KEYDIR" || stop "не создать $KEYDIR"
  local t; t=$(mktemp -d "$KEYDIR/.new.XXXXXX") || stop "временная папка"
  trap 'rm -rf -- "${t:?}"' EXIT
  # Ключ сразу шифруется: открытого ключа на диске нет ни на одном шаге.
  "$O" genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -aes-256-cbc -pass fd:3 -out "$t/key.pem" 3< <(pass_fd) \
    || stop "ключ не создан"
  "$O" req -x509 -new -key "$t/key.pem" -passin fd:3 -subj "$SUBJECT" -days $DAYS -sha256 \
    -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" \
    -addext "extendedKeyUsage=codeSigning" -addext "subjectKeyIdentifier=hash" -out "$t/cert.pem" 3< <(pass_fd) \
    || stop "сертификат не создан"
  # Один пароль на ключ внутри PFX и на сам PFX: openssl читает обе строки из канала.
  "$O" pkcs12 -export -inkey "$t/key.pem" -in "$t/cert.pem" -name "Frivane test-mode driver" \
    -keypbe AES-256-CBC -certpbe AES-256-CBC -macalg sha256 -passin fd:3 -passout fd:4 -out "$t/test-driver.pfx" \
    3< <(pass_fd) 4< <(pass_fd) || stop "PFX не создан"
  "$O" x509 -in "$t/cert.pem" -outform der -out "$t/frivane-test-mode-driver.cer" || stop "сертификат .cer"
  mv "$t/test-driver.pfx" "$KEYDIR/test-driver.pfx" && mv "$t/cert.pem" "$KEYDIR/frivane-test-mode-driver.pem" \
    && mv "$t/frivane-test-mode-driver.cer" "$KEYDIR/frivane-test-mode-driver.cer" || stop "файлы не перенесены"
  rm -rf -- "${t:?}"; trap - EXIT; PASS=
  chmod 600 "$KEYDIR/test-driver.pfx"; chmod 644 "$KEYDIR/frivane-test-mode-driver.cer" "$KEYDIR/frivane-test-mode-driver.pem"
  show
  echo "Готово. Публиковать можно только frivane-test-mode-driver.cer. PFX и пароль остаются у вас."
}

show() {
  local c=$KEYDIR/frivane-test-mode-driver.pem
  "$O" x509 -in "$c" -noout -subject -dates
  echo "SHA-1 отпечаток (его показывает Windows): $("$O" x509 -in "$c" -noout -fingerprint -sha1 | cut -d= -f2 | tr -d :)"
  echo "SHA-256 файла .cer: $(sha "$KEYDIR/frivane-test-mode-driver.cer")"
}

sign() {
  local src=${1:-} version=${2:-}
  [ -n "$src" ] && [ -d "$src" ] || stop "укажите каталог сборки драйвера"
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?$ ]] || stop "укажите версию выпуска, например 0.3.54"
  [ -f "$KEYDIR/test-driver.pfx" ] || stop "нет ключа: сначала sign-test-driver.sh init"
  src=$(cd "$src" && pwd)
  local a f
  for a in x64 arm64; do for f in aegis-tun.inf aegis-tun.sys aegis-tun.cat; do
    [ -f "$src/$a/$f" ] && [ ! -L "$src/$a/$f" ] || stop "нет $a/$f"
  done; done
  local out; out="$(dirname "$src")/signed-$version-$(date -u +%Y%m%dT%H%M%SZ)"
  mkdir -m 755 "$out" || stop "не создать $out"
  # Незаконченная папка не остаётся: при любом отказе она удаляется.
  trap 'rm -rf -- "${out:?}"' EXIT
  "$O" x509 -in "$KEYDIR/frivane-test-mode-driver.pem" -noout -checkend 2592000 >/dev/null \
    || echo "ВНИМАНИЕ: сертификат истекает меньше чем через 30 дней или уже истёк."
  ask "Пароль PFX: "
  for a in x64 arm64; do
    mkdir -m 755 "$out/$a"; cp "$src/$a/aegis-tun.inf" "$out/$a/"
    for f in aegis-tun.sys aegis-tun.cat; do
      "$S" sign -pkcs12 "$KEYDIR/test-driver.pfx" -readpass /dev/fd/3 -h sha256 \
        -n "Frivane aegis-tun (test mode)" -in "$src/$a/$f" -out "$out/$a/$f" >/dev/null 3< <(pass_fd) \
        || stop "$a/$f не подписан (неверный пароль?)"
      "$S" verify -CAfile "$KEYDIR/frivane-test-mode-driver.pem" -in "$out/$a/$f" >/dev/null \
        || stop "$a/$f: подпись не проверяется"
    done
  done
  PASS=
  cp "$KEYDIR/frivane-test-mode-driver.cer" "$out/"
  {
    echo "# входы (каталог сборки $src)"
    for a in x64 arm64; do for f in aegis-tun.inf aegis-tun.sys aegis-tun.cat; do echo "$(sha "$src/$a/$f")  input/$a/$f"; done; done
  } > "$out/INPUTS.sha256"
  (cd "$out" && find . -type f ! -name SHA256SUMS ! -name INPUTS.sha256 | sed 's#^\./##' | LC_ALL=C sort \
    | while read -r p; do echo "$(shasum -a 256 "$p" | cut -d' ' -f1)  $p"; done) > "$out/SHA256SUMS"
  chmod 644 "$out"/*.sha256 "$out/SHA256SUMS" "$out"/*/* "$out"/*.cer
  cat "$out/SHA256SUMS"
  trap - EXIT
  echo "Готово: $out"
}

case "${1:-}" in
  init) init ;;
  sign) shift; sign "$@" ;;
  show) show ;;
  *) echo "использование: $0 init | sign <каталог сборки> <версия> | show" >&2; exit 2 ;;
esac
