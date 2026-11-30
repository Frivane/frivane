#!/usr/bin/env python3
"""Draw aegis-mark.png (512x512, 8-bit RGB): a hexagon and the letter A.

The mark is computed from the coordinates below, standard library only, so the
same source gives the same bytes and nothing is traced from another image.

    python3 assets/branding/make-mark.py
"""
import math
from pathlib import Path
import struct
import zlib

SIZE = 512
BACKGROUND = (5, 11, 22)
LINE = (63, 240, 255)
FILL = (9, 30, 48)
HEXAGON = [(256 + 224 * math.sin(math.radians(60 * k)), 256 - 224 * math.cos(math.radians(60 * k)))
           for k in range(6)]
# Letter A: two legs and a crossbar, in pixels.
STROKES = (((160, 376), (256, 132), 17.0), ((352, 376), (256, 132), 17.0), ((206, 304), (306, 304), 13.0))


def segment_distance(x, y, start, end):
    ax, ay = start
    bx, by = end
    t = ((x - ax) * (bx - ax) + (y - ay) * (by - ay)) / ((bx - ax) ** 2 + (by - ay) ** 2)
    t = max(0.0, min(1.0, t))
    return math.hypot(x - ax - t * (bx - ax), y - ay - t * (by - ay))


def inside(x, y):
    for (ax, ay), (bx, by) in zip(HEXAGON, HEXAGON[1:] + HEXAGON[:1]):
        if (bx - ax) * (y - ay) - (by - ay) * (x - ax) < 0:
            return False
    return True


def mix(a, b, amount):
    return tuple(round(p + (q - p) * amount) for p, q in zip(a, b))


def pixel(x, y):
    colour = FILL if inside(x, y) else BACKGROUND
    edge = min(segment_distance(x, y, a, b) for a, b in zip(HEXAGON, HEXAGON[1:] + HEXAGON[:1]))
    cover = max(0.0, min(1.0, 9.0 - edge + 0.5))
    for start, end, half in STROKES:
        cover = max(cover, max(0.0, min(1.0, half - segment_distance(x, y, start, end) + 0.5)))
    return mix(colour, LINE, cover)


def png(rows):
    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", SIZE, SIZE, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"".join(b"\x00" + row for row in rows), 9)) + chunk(b"IEND", b""))


def main():
    rows = [bytes(v for x in range(SIZE) for v in pixel(x + 0.5, y + 0.5)) for y in range(SIZE)]
    Path(__file__).with_name("aegis-mark.png").write_bytes(png(rows))


if __name__ == "__main__":
    main()
