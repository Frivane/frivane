# Frivane mark

`frivane-mark.svg` and `favicon.svg` are taken from the supplied mark of the public
site. The outlines and the transparency of the second outline (55 %) are kept.
The colour `oklch(0.85 0.15 185)` was converted through OKLab to linear sRGB,
then to sRGB with channel clamping and rounding to 8 bits: `#00EDDB`.
Source SVG: SHA-256 `d23ef3e4dea1b440d9f937fb9c072a3d2938b65daf0863539fd3dc06b6246cb1`.

`frivane-mark.png` is a raster copy for the README. `aegis-mark.png` holds
the same bytes for the existing links of other platforms and the landing page. The generator is
`tools/generate-frivane-icons.py`; it uses only the Python standard library,
the system `sips` and, for Mac, `iconutil`. Run it on mac-builder:

```sh
python3 tools/generate-frivane-icons.py --platform mac
```

The script is not part of the delivery. No network access or package installation is needed.
The monochrome variants keep both outlines as one opaque silhouette.
