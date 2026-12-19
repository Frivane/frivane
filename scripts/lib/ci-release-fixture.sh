#!/usr/bin/env bash
# Linux CI only. Hash metadata and bytes, including names and modes, in stable order.
set -euo pipefail

fixture="${RUNNER_TEMP:?}/installer-source-prebuild-${GITHUB_RUN_ID:?}-${GITHUB_RUN_ATTEMPT:?}"
[[ -d "$fixture" && ! -L "$fixture" ]]
digest() {
  # The consumer owns its temporary root mode. Include all entries below it.
  (cd "$1" && find . -mindepth 1 -maxdepth 1 -print0 | LC_ALL=C sort -z |
    LC_ALL=C tar --sort=name --format=gnu --numeric-owner -cf - --null -T -) |
    sha256sum | cut -d' ' -f1
}

case "$1" in
  seal)
    hash="$(digest "$fixture")"
    printf 'sha256=%s\n' "$hash" >> "${GITHUB_OUTPUT:?}"
    ;;
  copy)
    # Installer negative controls corrupt the binaries. Never use hard links.
    [[ "$2" =~ ^[0-9a-f]{64}$ && ! -L "$3" ]]
    [[ -d "$3" ]] || mkdir -m 0700 "$3"
    shopt -s dotglob
    cp -a --reflink=auto "$fixture"/* "$3/"
    actual="$(digest "$3")"
    [[ "$actual" == "$2" ]] || { echo "installer fixture digest mismatch" >&2; exit 1; }
    ;;
  *) exit 2 ;;
esac
