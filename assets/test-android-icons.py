#!/usr/bin/env python3
"""Offline structural checks; no SDK, emulator or third-party modules needed."""
import hashlib
import importlib.util
import math
from pathlib import Path
import struct
import unittest
import xml.etree.ElementTree as ET
import zlib

SPEC = importlib.util.spec_from_file_location("icons", Path(__file__).with_name("make-android-icons.py"))
icons = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(icons)
ANDROID = "{http://schemas.android.com/apk/res/android}"


def read_png(relative):
    data = (icons.ROOT / relative).read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    width, height, depth, color, *_ = struct.unpack_from(">IIBBBBB", data, 16)
    assert (depth, color) == (8, 6)
    pos, compressed = 8, bytearray()
    while pos < len(data):
        length = struct.unpack_from(">I", data, pos)[0]
        kind, payload = data[pos + 4:pos + 8], data[pos + 8:pos + 8 + length]
        crc = struct.unpack_from(">I", data, pos + 8 + length)[0]
        assert zlib.crc32(kind + payload) & 0xffffffff == crc
        if kind == b"IDAT":
            compressed.extend(payload)
        pos += length + 12
    raw = zlib.decompress(compressed)
    stride = width * 4 + 1
    assert len(raw) == stride * height
    assert all(raw[y * stride] == 0 for y in range(height))
    return width, height, b"".join(raw[y * stride + 1:(y + 1) * stride] for y in range(height))


class AndroidIcons(unittest.TestCase):
    def test_exact_macos_source(self):
        source = icons.ROOT / "assets/branding/aegis-owl-logo.png"
        self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(),
                         "97d2a0bed42cd99bd306b5c3548953a23a1e0d4b09eb47bf2eda51927d7613f6")

    def test_all_raster_sizes_and_adaptive_safe_circle(self):
        for density, scale in icons.DENSITIES.items():
            folder = icons.RES / f"mipmap-{density}"
            for name, dp in (("ic_launcher", 48), ("ic_launcher_round", 48),
                             ("ic_launcher_foreground", 108)):
                w, h, pixels = read_png(folder / (name + ".png"))
                self.assertEqual((w, h), (round(dp * scale),) * 2)
                self.assertTrue(any(pixels[3::4]))
                if dp == 108:
                    for y in range(h):
                        for x in range(w):
                            if pixels[(y * w + x) * 4 + 3]:
                                self.assertLessEqual(math.hypot(x + .5 - w / 2, y + .5 - h / 2), 33 * scale)

    def test_legacy_alpha_and_background(self):
        for density in icons.DENSITIES:
            folder = icons.RES / f"mipmap-{density}"
            _, _, regular = read_png(folder / "ic_launcher.png")
            _, _, circular = read_png(folder / "ic_launcher_round.png")
            self.assertEqual(set(regular[3::4]), {255})
            self.assertEqual(regular[:4], bytes((0, 10, 20, 255)))
            self.assertEqual(circular[3], 0)

    def test_adaptive_and_manifest_references(self):
        for name in ("ic_launcher", "ic_launcher_round"):
            xml = ET.parse(icons.ROOT / icons.RES / f"mipmap-anydpi-v26/{name}.xml").getroot()
            self.assertEqual(xml.find("foreground").get(ANDROID + "drawable"), "@mipmap/ic_launcher_foreground")
            self.assertEqual(xml.find("monochrome").get(ANDROID + "drawable"), "@drawable/ic_launcher_monochrome")
            self.assertEqual(xml.find("background").get(ANDROID + "drawable"), "@color/aegis_icon_background")
        application = ET.parse(icons.ROOT / "android/app/src/main/AndroidManifest.xml").find("application")
        self.assertEqual(application.get(ANDROID + "icon"), "@mipmap/ic_launcher")
        self.assertEqual(application.get(ANDROID + "roundIcon"), "@mipmap/ic_launcher_round")
        self.assertFalse((icons.ROOT / icons.RES / "drawable/ic_launcher_foreground.xml").exists())

    def test_single_color_vectors_and_safe_circle(self):
        for name, size in (("ic_stat_aegis", 24), ("ic_launcher_monochrome", 108)):
            xml = ET.parse(icons.ROOT / icons.RES / f"drawable/{name}.xml").getroot()
            self.assertEqual(xml.get(ANDROID + "width"), f"{size}dp")
            path = xml.find("group/path")
            self.assertEqual(path.get(ANDROID + "fillColor"), "#FFFFFF")
            self.assertEqual(path.get(ANDROID + "fillType"), "evenOdd")
            self.assertEqual(path.get(ANDROID + "pathData"), " ".join(
                icons.path_data(p) for p in [icons.SILHOUETTE] + icons.CUTOUTS))
        for x, y in icons.SILHOUETTE:
            self.assertLessEqual(math.hypot(x * 2.25 + 27 - 54, y * 2.25 + 28.125 - 54), 33)

    def test_all_density_previews(self):
        for density, scale in icons.DENSITIES.items():
            for kind in ("foreground", "launcher", "round", "themed", "notification", "sheet"):
                w, h, _ = read_png(icons.PREVIEW / f"{density}-{kind}.png")
                if kind == "notification":
                    self.assertEqual((w, h), (round(24 * scale),) * 2)

    def test_inapp_owl_density_size_clear_space_and_brand_ink(self):
        for density, scale in icons.DENSITIES.items():
            with self.subTest(density=density):
                w, h, pixels = read_png(icons.RES / f"drawable-{density}/aegis_owl.png")
                self.assertEqual((w, h), (round(96 * scale),) * 2)
                visible = [(x, y) for y in range(h) for x in range(w)
                           if pixels[(y * w + x) * 4 + 3] > 32]
                self.assertTrue(visible)
                xs, ys = zip(*visible)
                self.assertGreater(min(xs), 0)
                self.assertGreater(min(ys), 0)
                self.assertLess(max(xs), w - 1)
                self.assertLess(max(ys), h - 1)
                self.assertGreater(max(xs) - min(xs), w * .8)
                self.assertGreater(max(ys) - min(ys), h * .7)
                self.assertEqual(pixels[:4], bytes(4))
                # Preserve cyan/white artwork, not a tinted monochrome mask.
                self.assertTrue(any(pixels[i + 2] > pixels[i] + 40
                                    and pixels[i + 3] > 128
                                    for i in range(0, len(pixels), 4)))

    def test_inapp_compose_brand_and_state_contract(self):
        screens = (icons.ROOT / "android/shell/src/org/aegis/android/Screens.kt").read_text()
        home = (icons.ROOT / "android/shell/src/org/aegis/android/HomeScreen.kt").read_text()
        self.assertNotIn("ShieldMark", screens)
        self.assertNotIn("ShieldMark", home)
        self.assertEqual(screens.count("OwlMark(Modifier.size(") + home.count("OwlMark(Modifier.size("), 2)
        mark = home.split("fun OwlMark(", 1)[1].split("@Composable", 1)[0]
        self.assertIn('getIdentifier("aegis_owl", "drawable", context.packageName)', mark)
        self.assertIn('contentDescription = "Frivane"', mark)
        self.assertNotIn("colorFilter", mark)
        connect = home.split("private fun ConnectButton(", 1)[1].split("fun OwlMark(", 1)[0]
        for color in ("protectedFill", "connecting", "disconnected", "error"):
            self.assertIn(f"palette.{color}", connect)
        self.assertIn("contentDescription = description", connect)
        self.assertIn("onClick = onToggle", connect)
        keep = ET.parse(icons.ROOT / icons.RES / "raw/keep.xml").getroot()
        self.assertIn("@drawable/*", keep.get("{http://schemas.android.com/tools}keep"))

    def test_connection_hints_no_longer_refer_to_shield(self):
        for folder in ("values", "values-en"):
            strings = ET.parse(icons.ROOT / icons.RES / folder / "strings.xml").getroot()
            hints = {item.get("name"): item.text for item in strings}
            for name in ("hint_connect", "hint_already_enrolled"):
                self.assertIn("сову" if folder == "values" else "owl", hints[name])
                self.assertNotIn("на щит", hints[name])
                self.assertNotIn("shield", hints[name])


if __name__ == "__main__":
    unittest.main()
