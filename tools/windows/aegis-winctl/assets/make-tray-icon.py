#!/usr/bin/env python3
"""Build aegis-tray.ico from the Frivane mark, standard library only.

Input: assets/branding/frivane-mark.png (512x512, 8-bit RGB). The mark is
reduced by area averaging to 16 to 64 and 256 pixels, masked to a circle and
written as 32-bit BMP entries, the format CreateIconFromResourceEx and
aegis-tray's tint code read; the 256-pixel entry, for Explorer only, is a PNG.

    python3 tools/windows/aegis-winctl/assets/make-tray-icon.py [--preview DIR]
"""
from __future__ import annotations

import argparse
import struct
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
SOURCE = ROOT / "assets/branding/frivane-mark.png"
OUTPUT = Path(__file__).resolve().parent / "aegis-tray.ico"
SIZES = (16, 20, 24, 32, 48, 64, 256)
# The whole mark (source pixels).
CROP = (0, 0, 512, 512)


def decode_png(data: bytes) -> tuple[int, int, int, bytes]:
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise SystemExit("not a PNG")
    pos, idat, header = 8, b"", None
    while pos < len(data):
        length, kind = struct.unpack(">I4s", data[pos:pos + 8])
        body = data[pos + 8:pos + 8 + length]
        if kind == b"IHDR":
            header = struct.unpack(">IIBBBBB", body)
        elif kind == b"IDAT":
            idat += body
        pos += 12 + length
    width, height, depth, colour, _, _, interlace = header
    channels = {2: 3, 6: 4}.get(colour)
    if depth != 8 or channels is None or interlace:
        raise SystemExit("only 8-bit RGB/RGBA, non-interlaced")
    raw = zlib.decompress(idat)
    stride = width * channels
    out = bytearray(height * stride)
    prev = bytearray(stride)
    for y in range(height):
        kind = raw[y * (stride + 1)]
        line = bytearray(raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)])
        for x in range(stride):
            a = line[x - channels] if x >= channels else 0
            b = prev[x]
            c = prev[x - channels] if x >= channels else 0
            if kind == 1:
                line[x] = (line[x] + a) & 255
            elif kind == 2:
                line[x] = (line[x] + b) & 255
            elif kind == 3:
                line[x] = (line[x] + (a + b) // 2) & 255
            elif kind == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pred = a if pa <= pb and pa <= pc else (b if pb <= pc else c)
                line[x] = (line[x] + pred) & 255
        out[y * stride:(y + 1) * stride] = line
        prev = line
    return width, height, channels, bytes(out)


def reduce(src: bytes, width: int, channels: int, box, size: int) -> list[tuple[int, int, int, int]]:
    left, top, right, bottom = box
    scale = (right - left) / size
    pixels = []
    for y in range(size):
        for x in range(size):
            x0, x1 = left + x * scale, left + (x + 1) * scale
            y0, y1 = top + y * scale, top + (y + 1) * scale
            acc = [0.0, 0.0, 0.0]
            area = 0.0
            for sy in range(int(y0), int(y1 + 0.999)):
                wy = min(y1, sy + 1) - max(y0, sy)
                if wy <= 0:
                    continue
                for sx in range(int(x0), int(x1 + 0.999)):
                    wx = min(x1, sx + 1) - max(x0, sx)
                    if wx <= 0:
                        continue
                    at = (sy * width + sx) * channels
                    for c in range(3):
                        acc[c] += src[at + c] * wx * wy
                    area += wx * wy
            # Small sizes lose the thin cyan lines to averaging: brighten
            # them so the mark still reads on a 16-pixel tray.
            gain = 2.2 if size <= 24 else (1.5 if size <= 32 else 1.0)
            r, g, b = (min(255, round(gain * v / area)) for v in acc)
            # Circle mask with a one-pixel soft edge.
            cx = cy = size / 2
            dist = ((x + 0.5 - cx) ** 2 + (y + 0.5 - cy) ** 2) ** 0.5
            alpha = max(0.0, min(1.0, size / 2 - dist + 0.5))
            pixels.append((r, g, b, round(alpha * 255)))
    return pixels


def bmp_entry(pixels, size: int) -> bytes:
    header = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    xor = bytearray()
    for y in reversed(range(size)):
        for x in range(size):
            r, g, b, a = pixels[y * size + x]
            xor += bytes((b, g, r, a))
    mask_stride = ((size + 31) // 32) * 4
    mask = bytes(mask_stride * size)  # alpha decides; the AND mask stays clear
    return header + bytes(xor) + mask


def png_preview(pixels, size: int) -> bytes:
    raw = b"".join(
        b"\x00" + bytes(v for p in pixels[y * size:(y + 1) * size] for v in p) for y in range(size)
    )
    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--preview", type=Path)
    args = parser.parse_args()
    width, _, channels, src = decode_png(SOURCE.read_bytes())
    images = []
    for size in SIZES:
        pixels = reduce(src, width, channels, CROP, size)
        # Explorer's largest size is a PNG entry, as Windows expects.
        body = png_preview(pixels, size) if size == 256 else bmp_entry(pixels, size)
        images.append((size, body))
        if args.preview:
            args.preview.mkdir(parents=True, exist_ok=True)
            (args.preview / f"tray-{size}.png").write_bytes(png_preview(pixels, size))
    out = bytearray(struct.pack("<HHH", 0, 1, len(images)))
    offset = 6 + 16 * len(images)
    for size, body in images:
        out += struct.pack("<BBBBHHII", size & 255, size & 255, 0, 0, 1, 32, len(body), offset)
        offset += len(body)
    for _, body in images:
        out += body
    OUTPUT.write_bytes(bytes(out))
    print(f"{OUTPUT.name}: {len(out)} bytes, sizes {SIZES}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
