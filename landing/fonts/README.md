# Self-hosted landing fonts

The landing page serves its two font families from this directory, so
opening it makes no request to a third-party font service. The files are
byte-identical copies from the official
[google/fonts](https://github.com/google/fonts) repository at commit
`cc39c4c2c304bc368c9b7c311ea2bcc6013299fe` (`main`, 2026-11-14). Each
upstream Git blob ID was checked against that commit's tree.

| File | Upstream path | Bytes | SHA-256 |
| --- | --- | --- | --- |
| `orbitron/Orbitron-VariableFont_wght.ttf` | `ofl/orbitron/Orbitron[wght].ttf` | 38576 | `f42db2dd16e642258e35782916eceb1dcdbea06fb958d77ad71dc5963587e8fd` |
| `orbitron/OFL.txt` | `ofl/orbitron/OFL.txt` | 4426 | `ab609b0e110d622435ff337cdf233288556e011bbf9bd0550be98846c0630819` |
| `rajdhani/Rajdhani-Regular.ttf` | `ofl/rajdhani/Rajdhani-Regular.ttf` | 377860 | `6e1fc228a8318251a6e569502ec57bac1e4656c582f92f59ccecc4688e039b98` |
| `rajdhani/OFL.txt` | `ofl/rajdhani/OFL.txt` | 4373 | `f62ef357d3a1c3d27edd35a6e1ba350e8a8d13499797964eeadefbf0b3b15d1f` |

Only the file name of the Orbitron variable font differs from upstream: the
brackets are replaced by the `-VariableFont_wght` form so the URL needs no
escaping. Its contents are unchanged.

## License

Both families are licensed under the SIL Open Font License 1.1; the license
text with each family's copyright line is the `OFL.txt` next to its font.

- Orbitron, version 2.001, copyright 2018 The Orbitron Project Authors,
  declares the Reserved Font Name "Orbitron".
- Rajdhani Regular, version 1.201, copyright 2014 Indian Type Foundry,
  declares no Reserved Font Name.

The fonts are distributed unmodified: no subsetting and no format
conversion. A modified Orbitron would have to drop its reserved name. Replace
a file only with another unmodified upstream file, and update this table,
the `@font-face` rules in `../css/base.css` and the reviewed binary digests of
the public-export controls together.

## Weights and use

The `@font-face` rules live in `../css/base.css`. Orbitron upstream is a
single variable font (weight axis 400-900); its `@font-face` range of 500-900
clamps unweighted text to 500, as the former Google Fonts request did. Rajdhani
ships static files, so only `Rajdhani-Regular.ttf` is included.

Neither family covers Cyrillic, and the page is now English, Spanish and
Russian. Body text therefore uses the system font stack in every language;
Orbitron draws only the Latin `AEGIS` wordmarks (800-900) and Rajdhani only
short Latin-script labels such as kickers, table headings and the language
switcher. A label in another script falls back to the system font.
