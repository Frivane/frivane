# Landing page assets

## Optional deployment images

The image files described below are deployment inputs and are not included in this source export. Generate them with [tools/landing-3d](../../tools/landing-3d/README.md) before serving the diagram with imagery. The source page has a fallback when imagery is unavailable.

The 3D diagram floats in front of the Earth seen from orbit. The planet and
the sky are drawn from NASA imagery, converted for the web by
[tools/landing-3d](../../tools/landing-3d/README.md); everything else in the
scene (the nodes, the paths, the traffic, the glow) is drawn in code by the
page. Desktops load the full set, phones and small screens the smaller set;
a visitor who asked the browser to save data loads none and sees a dark
planet with its atmosphere.

| File | Bytes | SHA-256 | Source | License | From |
| --- | --- | --- | --- | --- | --- |
| `earth-day-5400.webp` | 867726 | `2148cf7c64f53f6838e29f76663c5025f5f6a277e12410b0c90de9d77899420b` | NASA Blue Marble Next Generation, September 2004 | public domain | `world.topo.2004-09.png` |
| `earth-day-2048.webp` | 132656 | `372100163dc254d12cec51b42e30a52bc7b09bae0c7b7d7e222875a9ef04d62c` | NASA Blue Marble Next Generation, September 2004 | public domain | `world.topo.2004-09.png` |
| `earth-lights-5400.webp` | 522582 | `1f835c253fc93c786c1808486fab86358fe51fd9d26302cec8e2789156c980b1` | NASA Earth at Night 2012 (Suomi NPP VIIRS) | public domain | `earthatnight2012.png` |
| `earth-lights-2048.webp` | 84376 | `55d8ecbc794c5788f01c6d24b106033656f0a4a4c18d8f1fb8efb6841d06df8c` | NASA Earth at Night 2012 (Suomi NPP VIIRS) | public domain | `earthatnight2012.png` |
| `stars-4096.webp` | 326162 | `eb31aa85589cedea77c5e63218e55cdd3de5f3a45c4ba48c92cccc6fcdb0e429` | NASA Deep Star Maps 2020 | public domain | `starmap_2020_8k.exr` |
| `stars-2048.webp` | 65082 | `6fcc0a71ebfcf091039ebb63f6ee92bc03e20d1e392aba2fd20d5a0b8c302c31` | NASA Deep Star Maps 2020 | public domain | `starmap_2020_8k.exr` |

### Originals

| Original | Bytes | SHA-256 | Page | Credit on the page |
| --- | --- | --- | --- | --- |
| `world.topo.2004-09.png` (5400 x 2700) | 9224185 | `e102f766ae87e2f1846b40014c5af29358ffd90d6dbe4f13a3d03f074dda7637` | <https://svs.gsfc.nasa.gov/12564/> | NASA Goddard Space Flight Center; Reto Stöckli (NASA/GSFC), Matthew R. Radcliff (USRA) |
| `earthatnight2012.png` (5760 x 2880) | 49779654 | `67ead110ed96ac772b9970bd55b523933d317fc783067a7d307ed45798c1cef3` | <https://svs.gsfc.nasa.gov/30028/> | NASA Earth Observatory / NASA Goddard Space Flight Center |
| `starmap_2020_8k.exr` (8192 x 4096) | 130530278 | `dc6c4f413e85707a29a25a9451148154554ecca2c996f84fa8f47b65ef9ff7c4` | <https://svs.gsfc.nasa.gov/4851/> | NASA Goddard Scientific Visualization Studio; Ernie Wright (STC) |

Downloaded on 16 November 2026 from the NASA Scientific Visualization Studio.

### Terms

The Scientific Visualization Studio help page (<https://svs.gsfc.nasa.gov/help/>)
states:

> All of our content is in the public domain (unless otherwise noted), meaning
> that it is free to download, use, and redistribute for whatever purposes you
> see fit. For more information, see NASA’s media usage guidelines.

None of the three pages notes an exception for these images. NASA's media
usage guidelines (<https://www.nasa.gov/nasa-brand-center/images-and-media/>)
ask that NASA be acknowledged as the source, that the material not be used to
imply NASA endorsement, and that the NASA insignia and logotype not be used
without permission. The page therefore credits NASA in its footer
(`footer.imagery` in every dictionary), states that the use implies no
endorsement, and uses no NASA insignia or logotype.
