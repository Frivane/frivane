#!/usr/bin/env python3
"""Проверки нового знака, набора ICNS и шаблонных значков состояний."""
import hashlib
from pathlib import Path
import struct
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[4]
PACKAGE = ROOT/'tools/macos/aegis-network-extension'


class BrandResources(unittest.TestCase):
    def test_original_geometry_and_srgb(self):
        source = ROOT/'assets/branding/frivane-mark.svg'
        mark = ET.parse(source).getroot()
        paths = mark.findall('{http://www.w3.org/2000/svg}path')
        self.assertEqual([p.get('d') for p in paths], [
            'M12 10h44L46 20H24v12h22L36 42H24v12H12V10Z',
            'm38 48 14-14v14L38 62V48Z'])
        self.assertEqual(paths[1].get('opacity'), '.55')
        self.assertIn('#00EDDB', source.read_text())
        self.assertEqual(source.read_bytes(), (source.parent/'favicon.svg').read_bytes())
        self.assertEqual((source.parent/'aegis-mark.png').read_bytes(),
                         (source.parent/'frivane-mark.png').read_bytes())

    def test_icns_has_every_standard_size(self):
        raw = (PACKAGE/'resources/AppIcon.icns').read_bytes()
        self.assertEqual(raw[:4], b'icns')
        self.assertEqual(struct.unpack_from('>I', raw, 4)[0], len(raw))
        entries, offset = set(), 8
        while offset < len(raw):
            kind, length = struct.unpack_from('>4sI', raw, offset)
            self.assertGreaterEqual(length, 8)
            entries.add(kind)
            offset += length
        self.assertEqual(offset, len(raw))
        self.assertTrue({b'ic07', b'ic08', b'ic09', b'ic10', b'ic11', b'ic12', b'ic13', b'ic14'} <= entries)
        # iconutil сохраняет 16/32 px как ARGB либо PNG в зависимости от macOS.
        self.assertTrue(entries & {b'ic04', b'icp4'})
        self.assertTrue(entries & {b'ic05', b'icp5'})
        assembly = (PACKAGE/'assemble-unsigned.py').read_text()
        self.assertIn(hashlib.sha256(raw).hexdigest(), assembly)

    def test_template_states_and_retina_sizes(self):
        variants = ('connected', 'disconnected', 'busy', 'setup', 'attention', 'blocked', 'expired', 'renewing')
        hashes = set()
        for variant in variants:
            for factor, suffix in ((1, ''), (2, '@2x')):
                raw = (PACKAGE/f'resources/frivane-{variant}{suffix}.png').read_bytes()
                self.assertEqual(raw[:8], b'\x89PNG\r\n\x1a\n')
                self.assertEqual(struct.unpack_from('>II', raw, 16), (18*factor,)*2)
                self.assertEqual(raw[25], 6)  # RGBA: фон прозрачен для AppKit.
                if factor == 2:
                    hashes.add(hashlib.sha256(raw).digest())
        self.assertEqual(len(hashes), len(variants))
        native = (PACKAGE/'src/bin/host/menu_brand.rs').read_text()
        self.assertIn('image.setTemplate(true)', native)
        self.assertIn('NSSize::new(18.0, 18.0)', native)
        for variant in variants:
            self.assertIn(f'frivane-{variant}@2x.png', native)
        menu = (PACKAGE/'src/bin/host/menu_app.rs').read_text()
        self.assertIn('crate::menu_brand::image(mtm, view.symbol)', menu)
        self.assertNotIn('imageWithSystemSymbolName', menu)


if __name__ == '__main__':
    unittest.main()
