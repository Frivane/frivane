#!/usr/bin/env bash
# Test the real apt resolver with private lists, cache and dpkg status.
set -euo pipefail
export LC_ALL=C
builder="$(cd "$(dirname "$0")" && pwd)/build-deb-transitions.sh"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir -p repo pkg/DEBIAN lists/partial archives/partial empty
arch=$(dpkg --print-architecture)
old=0.3.54-16411
new=0.3.55-16411
for suffix in '' -client -server -desktop; do
  cat >>status <<STATUS
Package: aegis$suffix
Status: install ok installed
Architecture: $arch
Version: $old
Description: installed predecessor

STATUS
  breaks=$new
  case "$suffix" in -client|-server) breaks=0.3.54 ;; esac
  cat >pkg/DEBIAN/control <<CONTROL
Package: frivane$suffix
Version: $new
Architecture: $arch
Maintainer: degree team <degree-team@users.noreply.github.com>
Provides: aegis$suffix (= $new)
Replaces: aegis$suffix (<< $new)
Breaks: aegis$suffix (<< $breaks)
Description: replacement
CONTROL
  dpkg-deb --build --root-owner-group pkg repo >/dev/null
done
echo "deb [trusted=yes] file:$work/repo ./" >sources.list
opts=(-o Dir::Etc::sourcelist="$work/sources.list" -o Dir::Etc::sourceparts="$work/empty"
  -o Dir::State="$work" -o Dir::State::status="$work/status" -o Dir::Cache="$work"
  -o Dir::Log="$work" -o Acquire::Languages=none -o Debug::NoLocking=true)
resolve() {
  (cd repo && dpkg-scanpackages . /dev/null >Packages)
  apt "${opts[@]}" update >/dev/null
  apt "${opts[@]}" -s upgrade | tee plan
  ! grep -q '^Remv ' plan || exit 1
}
resolve
grep -q '^Inst ' plan && exit 1
"$builder" repo repo/*.deb
resolve
for suffix in '' -client -server -desktop; do
  grep -q "^Inst aegis$suffix " plan
  grep -q "^Inst frivane$suffix " plan
done
echo 'PASS: apt upgrade selects all four replacements only with transitions'
