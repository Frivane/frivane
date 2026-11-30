#!/usr/bin/env bash
# Build the landing diagram's Earth and star images from the NASA originals.
#
#   bash tools/landing-3d/scene-images.sh SOURCE_DIR [BLENDER]
#
# SOURCE_DIR holds the three unmodified NASA files named below (download them
# from the pages in landing/assets/README.md); their SHA-256 must match. The
# script writes landing/assets/earth/*.webp and prints each size and SHA-256;
# record both in landing/assets/README.md. Needs macOS sips, cwebp 1.6.0 and
# Blender 5.1 (only for the star map). Developer tool; ships nothing.
set -euo pipefail

SRC="${1:?usage: scene-images.sh SOURCE_DIR [BLENDER]}"
BLENDER="${2:-${HOME}/Applications/Blender.app/Contents/MacOS/Blender}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${ROOT}/landing/assets/earth"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

DAY="${SRC}/world.topo.2004-09.png"
LIGHTS="${SRC}/earthatnight2012.png"
STARS="${SRC}/starmap_2020_8k.exr"
check() {
  local got
  got="$(shasum -a 256 "$1" | cut -d' ' -f1)"
  [[ "${got}" == "$2" ]] || { echo "[landing-3d] $1: unexpected SHA-256 ${got}" >&2; exit 1; }
}
check "${DAY}" e102f766ae87e2f1846b40014c5af29358ffd90d6dbe4f13a3d03f074dda7637
check "${LIGHTS}" 67ead110ed96ac772b9970bd55b523933d317fc783067a7d307ed45798c1cef3
check "${STARS}" dc6c4f413e85707a29a25a9451148154554ecca2c996f84fa8f47b65ef9ff7c4

resize() { sips -z "$3" "$2" "$1" --out "$4" >/dev/null; }
mkdir -p "${OUT}"
cwebp -quiet -q 84 -m 6 -sharp_yuv "${DAY}" -o "${OUT}/earth-day-5400.webp"
resize "${DAY}" 2048 1024 "${WORK}/day-2048.png"
cwebp -quiet -q 82 -m 6 -sharp_yuv "${WORK}/day-2048.png" -o "${OUT}/earth-day-2048.webp"
resize "${LIGHTS}" 5400 2700 "${WORK}/lights-5400.png"
cwebp -quiet -q 80 -m 6 "${WORK}/lights-5400.png" -o "${OUT}/earth-lights-5400.webp"
resize "${LIGHTS}" 2048 1024 "${WORK}/lights-2048.png"
cwebp -quiet -q 80 -m 6 "${WORK}/lights-2048.png" -o "${OUT}/earth-lights-2048.webp"
nice -n 19 "${BLENDER}" --background --factory-startup \
  --python "${ROOT}/tools/landing-3d/stars_png.py" -- "${STARS}" "${WORK}/stars.png" | grep '^\[landing-3d\]'
resize "${WORK}/stars.png" 4096 2048 "${WORK}/stars-4096.png"
cwebp -quiet -q 75 -m 6 "${WORK}/stars-4096.png" -o "${OUT}/stars-4096.webp"
resize "${WORK}/stars.png" 2048 1024 "${WORK}/stars-2048.png"
cwebp -quiet -q 78 -m 6 "${WORK}/stars-2048.png" -o "${OUT}/stars-2048.webp"
for file in "${OUT}"/*.webp; do
  printf '[landing-3d] %s: %s bytes, sha256 %s\n' "${file#"${ROOT}/"}" "$(stat -f %z "${file}")" "$(shasum -a 256 "${file}" | cut -d' ' -f1)"
done
