# three.js for the landing diagram

The landing page draws its 3D connection diagram with three.js. These files
are served from this directory, so the page makes no request to a CDN. They
are byte-identical copies from the official npm package and must not be
edited.

| Field | Value |
| --- | --- |
| Package | npm `three`, version `0.184.0` (published 2026-04-16) |
| Archive | `three-0.184.0.tgz` from the official npm registry |
| Archive integrity (npm metadata) | `sha512-wtTRjG92pM5eUg/KuUnHsqSAlPM296brTOcLgMRqEeylYTh/CdtvKUvCyyCQTzFuStieWxvZb8mVTMvdPyUpxg==` |
| Archive SHA-1 (npm `shasum`) | `5bca0a3851eea5345e4c205567b40dfa49b791b5` |
| Archive SHA-256 | `5c8c75278504ff31cedcd736e043b06c18f2cbf220ad7f85fbfaa1a08d3b3626` |
| Upstream project | [mrdoob/three.js](https://github.com/mrdoob/three.js) |
| License | MIT, copyright 2010-2026 three.js authors ([LICENSE](LICENSE)) |

The archive's SHA-512 and SHA-1 were recomputed after download and matched
the registry metadata before extraction. Nothing from the archive was run.

| File here | Path in the archive | Bytes | SHA-256 |
| --- | --- | --- | --- |
| `three.module.min.js` | `package/build/three.module.min.js` | 364998 | `36a60b0120335f89a80a0dab70292292b0ec414b3d05e83cd09a3ea428c6712a` |
| `three.core.min.js` | `package/build/three.core.min.js` | 384222 | `6486aa0d719cfa87ec88dc47223b59b1fb8417a1a407fc0e52467c943e2f8cc9` |
| `LICENSE` | `package/LICENSE` | 1081 | `8b378ebe60e2fe500158cb0ac71cb5e8b7d92953c2abcc63a0eb90499653b5bc` |

`three.module.min.js` imports `./three.core.min.js`; both are needed. Only
the page's scene modules import them, and only after the diagram section
approaches the viewport, so a visitor who never scrolls there downloads
neither file.

## Why 0.184.0

The latest release at download time (2026-11-16), `0.187.0`, ships no
minified build: its unminified `three.core.js` and `three.module.js` total
about 2.1 MB and carry dozens of reference links in comments. `0.184.0` is
used for its minified ES-module build (about 750 KB). The page uses only this
core build: geometry, materials and shader materials, lights, render
targets, the WebGL renderer, the core texture loader (for the NASA images in
the optional deployment image set described in [assets](../../assets/README.md)) and the generator of a reflection environment that the
page draws in code. It uses no addon: the glow pass is the page's own
(`../../js/scene-bloom.js`), written with these core parts.

## Updating

Replace these files only with unmodified files from another verified upstream
archive. Update this table, the import path in `../../js/scene-three.js`, the
`.gitattributes` entry that keeps the upstream bytes exact, and rerun the
public-tree verifier, which scans these files like any other page text.
