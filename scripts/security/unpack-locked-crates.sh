#!/usr/bin/env bash
# Prepare registry sources for the offline notice check.
# 1. Unpack archives fetched by `cargo fetch --locked` into registry/src, the
#    way a build would.
# 2. Download any registry crate named in the notice inventory that no public
#    lockfile pulls in (for example the Android JNI scope), checking its
#    SHA-256 against the inventory before it is stored.
# The notice generator still verifies every archive against the recorded
# checksum and compares each file it uses with the bytes inside that archive.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
inventory="${root}/packaging/notices/scope-inventory.json"
shopt -s nullglob

unpack() {
  local archive="$1" index name dest line member
  index="$(basename "$(dirname "$archive")")"
  name="$(basename "$archive" .crate)"
  dest="$cargo_home/registry/src/$index"
  [[ -d "$dest/$name" ]] && return 0
  # Refuse links and any member outside "<name>/".
  while IFS= read -r line; do
    case "${line:0:1}" in -|d) ;; *) echo "unsafe crate archive member type: $archive" >&2; exit 1 ;; esac
  done < <(tar -tvzf "$archive")
  while IFS= read -r member; do
    case "$member" in "$name"/*) ;; *) echo "unsafe crate archive path: $archive" >&2; exit 1 ;; esac
    case "/$member/" in */../*) echo "unsafe crate archive path: $archive" >&2; exit 1 ;; esac
  done < <(tar -tzf "$archive")
  mkdir -p "$dest"
  tar -xzf "$archive" -C "$dest" --no-same-owner --no-same-permissions
}

for archive in "$cargo_home"/registry/cache/*/*.crate; do unpack "$archive"; done

indexes=("$cargo_home"/registry/cache/*/)
if [[ ${#indexes[@]} -ne 1 ]]; then
  echo "expected exactly one crates.io registry cache, found ${#indexes[@]}" >&2; exit 1
fi
cache_dir="${indexes[0]%/}"

python3 -I -B - "$inventory" <<'PY' |
import json, re, sys
doc = json.load(open(sys.argv[1]))
reg = 'registry+https://github.com/rust-lang/crates.io-index'
seen = set()
for row in doc['packages']:
    if row['source'] != reg:
        continue
    key = row['name'] + ' ' + row['version']
    if key in seen:
        continue
    seen.add(key)
    digest = doc['registry_checksums'][key]
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', row['name']) or not re.fullmatch(r'[0-9A-Za-z.+-]{1,80}', row['version']) or not re.fullmatch(r'[0-9a-f]{64}', digest):
        raise SystemExit('invalid inventory row: ' + key)
    print(row['name'], row['version'], digest)
PY
while read -r name version digest; do
  [[ -d "$cargo_home/registry/src/$(basename "$cache_dir")/$name-$version" ]] && continue
  archive="$cache_dir/$name-$version.crate"
  if [[ ! -f "$archive" ]]; then
    tmp="$(mktemp "$cache_dir/.download.XXXXXXXX")"
    curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --retry 5 \
      -o "$tmp" "https://static.crates.io/crates/$name/$name-$version.crate"
    got="$(sha256sum "$tmp" | cut -d' ' -f1)"
    if [[ "$got" != "$digest" ]]; then
      rm -f "$tmp"; echo "checksum mismatch for $name $version" >&2; exit 1
    fi
    mv "$tmp" "$archive"
    echo "fetched inventory-only crate $name $version"
  fi
  unpack "$archive"
done
