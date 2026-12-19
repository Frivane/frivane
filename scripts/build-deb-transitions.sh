#!/usr/bin/env bash
# Repository only. Each legacy package upgrades in place and pulls its successor.
# Keep these out of the signed split/combined inventories.
set -euo pipefail
[[ $# -ge 2 ]] || { echo "usage: $0 repository-dir package.deb ..." >&2; exit 64; }
dest=$1
shift
mkdir -p "$dest"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/DEBIAN"
for deb in "$@"; do
  name=$(dpkg-deb -f "$deb" Package)
  version=$(dpkg-deb -f "$deb" Version)
  arch=$(dpkg-deb -f "$deb" Architecture)
  case "$name" in
    frivane|frivane-client|frivane-server|frivane-desktop) ;;
    *) echo "Unexpected package $name" >&2; exit 65 ;;
  esac
  [[ "$arch" == amd64 || "$arch" == arm64 ]]
  dpkg --validate-version "$version"
  cat >"$work/DEBIAN/control" <<CONTROL
Package: aegis${name#frivane}
Version: $version
Architecture: $arch
Section: oldlibs
Priority: optional
Maintainer: degree team <degree-team@users.noreply.github.com>
Depends: $name (>= $version)
Description: Transitional package for $name
 Upgrades existing installations to Frivane.
CONTROL
  # Desktop dependencies differ by distro, but every bridge has the
  # same dependency and can be copied into each matching repository.
  file="$dest/${name}-transition_${version}_${arch}.deb"
  dpkg-deb --root-owner-group --build "$work" "$file"
done
