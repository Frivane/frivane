# Landing diagram images

`scene-images.sh` builds the Earth and star images of the landing page's 3D
diagram from three unmodified NASA files:

    bash tools/landing-3d/scene-images.sh SOURCE_DIR

`SOURCE_DIR` holds `world.topo.2004-09.png` (Blue Marble Next Generation,
September), `earthatnight2012.png` (Earth at Night 2012) and
`starmap_2020_8k.exr` (Deep Star Maps 2020), downloaded from the NASA
Scientific Visualization Studio pages listed in
[landing/assets/README.md](../../landing/assets/README.md). The script checks
their SHA-256, then writes `landing/assets/earth/*.webp`: a full set for
desktops (Earth 5400 x 2700, stars 4096 x 2048) and a smaller set for phones
(2048 x 1024). It resizes with macOS `sips`, encodes with `cwebp` 1.6.0 and
converts the star map from linear light to an 8-bit image with
`stars_png.py` in Blender 5.1.2 in background mode. With the same tools the
output is byte-identical to the recorded files; record any change in
[landing/assets/README.md](../../landing/assets/README.md).

The diagram's nodes, paths and glow are drawn in code by the page itself
(`landing/js/scene-*.js`); there is no model file. Developer tool; it ships
nothing. Parent: [tools](../README.md).
