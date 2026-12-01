#!/usr/bin/env bash
# Unpack registry archives fetched by `cargo fetch --locked` into registry/src,
# the way a build would, so the notice generator can read licence files offline.
# The generator still checks every archive against the Cargo.lock checksum and
# compares each file it uses with the bytes inside that archive.
set -euo pipefail
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
shopt -s nullglob
for archive in "$cargo_home"/registry/cache/*/*.crate; do
  index="$(basename "$(dirname "$archive")")"
  name="$(basename "$archive" .crate)"
  dest="$cargo_home/registry/src/$index"
  [[ -d "$dest/$name" ]] && continue
  # Refuse links and any member outside "<name>/".
  while IFS= read -r line; do
    case "${line:0:1}" in -|d) ;; *) echo "unsafe crate archive member type: $archive" >&2; exit 1 ;; esac
  done < <(tar -tvzf "$archive")
  while IFS= read -r member; do
    case "$member" in
      "$name"/*) ;;
      *) echo "unsafe crate archive path: $archive" >&2; exit 1 ;;
    esac
    case "/$member/" in */../*) echo "unsafe crate archive path: $archive" >&2; exit 1 ;; esac
  done < <(tar -tzf "$archive")
  mkdir -p "$dest"
  tar -xzf "$archive" -C "$dest" --no-same-owner --no-same-permissions
done
