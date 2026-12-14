#!/usr/bin/env bash
# Только сборочная проверка. Ничего не устанавливается в системный префикс.
set -euo pipefail
umask 022

[[ $# -ge 2 ]] || { echo 'usage: verify-libvpx-pkg-config.sh work-dir prefix [prefix ...]' >&2; exit 64; }
work=$1
shift
[[ "$work" == /* && ! -e "$work" && ! -L "$work" ]] || exit 65
[[ "$(id -u)" != 0 ]] || exit 65
root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
pkgconf=$(command -v pkgconf)
mkdir -m 0755 "$work"
curl --fail --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --max-time 120 \
    https://pkg-config.freedesktop.org/releases/pkg-config-0.29.2.tar.gz \
    --output "$work/source.tar.gz"
printf '%s  %s\n' 6fc69c01688c9458a57eb9a1664c9aba372ccda420a02bf4429fe610e7e7d591 \
    "$work/source.tar.gz" | sha256sum --check --status
tar -xzf "$work/source.tar.gz" -C "$work"
(
    cd -- "$work/pkg-config-0.29.2"
    ./configure --with-internal-glib --disable-host-tool --prefix="$work/prefix" \
        > "$work/configure.log" 2>&1
    make -j2 > "$work/make.log" 2>&1
    make install > "$work/install.log" 2>&1
)
arguments=()
for prefix in "$@"; do
    [[ "$prefix" == /* ]] || exit 65
    arguments+=(--prefix "$prefix")
done
python3 -I -B "$root/scripts/qa/check-vpx-pkg-config.py" \
    --pkgconf "$pkgconf" --freedesktop "$work/prefix/bin/pkg-config" \
    "${arguments[@]}" | tee "$work/comparison.json"
