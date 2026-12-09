"""Only synthetic identities; no private controls are needed by these tests."""
import importlib.util
import ctypes
import base64
import gzip
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest import mock


SCRIPT = Path(__file__).with_name('check-fleet-scrub.py')
spec = importlib.util.spec_from_file_location('fleet_scrub', SCRIPT)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class FleetScrubTests(unittest.TestCase):
    def test_every_ipv4_source_encoding_is_a_finding(self):
        # Synthetic documentation value; each entry is one reviewed form (R3).
        value = '192.0.2.73'
        import ipaddress
        from urllib.parse import quote
        packed = ipaddress.IPv4Address(value).packed
        forms = {
            'exact': value,
            'regex-escaped': r'192\.0\.2\.73',
            'double-escaped': r'192\\.0\\.2\\.73',
            'quadruple-escaped': r'192\\\\.0\\\\.2\\\\.73',
            'bracket-dot': '192[.]0[.]2[.]73',
            'bracket-escaped-dot': r'192[\.]0[\.]2[\.]73',
            'paren-dot': '192(.)0(.)2(.)73',
            'brace-dot': '192{.}0{.}2{.}73',
            'word-dot': '192[dot]0(dot)2 dot 73',
            'escaped-code-points': r'192\x2e0\u002e2\05673',
            'zero-padded': '192.000.002.073',
            'zero-padded-escaped': r'192\.0\.002\.073',
            'tuple': '192, 0, 2, 73',
            'tuple-compact': '(192,0,2,73)',
            'list-semicolon': '192; 0; 2; 73',
            'u32-network-order': str(int.from_bytes(packed, 'big')),
            'u32-little-endian': str(int.from_bytes(packed, 'little')),
            'hex-0x-network-order': '0x' + packed.hex(),
            'hex-0x-little-endian': '0x' + packed[::-1].hex(),
            'hex-0x-upper': '0X' + packed.hex().upper(),
            'hex-bare': 'addr=' + packed.hex() + ';',
            'hex-bare-little-endian': 'addr=' + packed[::-1].hex() + ';',
            'escaped-bytes': ''.join('\\x%02x' % b for b in packed),
            'escaped-bytes-little-endian': ''.join('\\x%02x' % b for b in packed[::-1]),
            'double-escaped-bytes': ''.join('\\\\x%02x' % b for b in packed),
            'ipv4-mapped-dotted': '::ffff:' + value,
            'ipv4-mapped-hex': '::ffff:c000:249',
            'ipv4-mapped-full': '0000:0000:0000:0000:0000:ffff:c000:0249',
            'percent-full': ''.join('%%%02X' % b for b in value.encode()),
            'percent-dots': '192%2e0%2E2%2e73',
            'percent-double-escaped': quote(quote(value.replace('.', '\\.'), safe=''), safe=''),
            # Every character escaped (R4): JSON, Python and HTML forms.
            'json-uchar': ''.join('\\u%04x' % ord(c) for c in value),
            'json-uchar-upper': ''.join('\\u%04X' % ord(c) for c in value),
            'json-uchar-double-escaped': ''.join('\\\\u%04x' % ord(c) for c in value),
            'python-long-uchar': ''.join('\\U%08x' % ord(c) for c in value),
            'python-xchar': ''.join('\\x%02x' % ord(c) for c in value),
            'html-decimal': ''.join('&#%d;' % ord(c) for c in value),
            'html-hex': ''.join('&#x%x;' % ord(c) for c in value),
            'json-uchar-percent': quote(''.join('\\u%04x' % ord(c) for c in value), safe=''),
        }
        for name, form in forms.items():
            for encoding in ('utf-8', 'utf-16-le', 'utf-16-be'):
                with self.subTest(form=name, encoding=encoding):
                    found = gate.classes(form.encode(encoding), [value])
                    self.assertTrue(found & {'private-fleet-value', 'private-address-literal'},
                                    (name, encoding))
            with self.subTest(form=name, container='gzip-in-zip'):
                stream = io.BytesIO()
                with zipfile.ZipFile(stream, 'w') as archive:
                    archive.writestr('member', gzip.compress(form.encode(), mtime=0))
                self.assertTrue(gate.classes(stream.getvalue(), [value]) &
                                {'private-fleet-value', 'private-address-literal'}, name)
        for octets in (packed, packed[::-1]):
            self.assertIn('private-binary-address', gate.classes(b'\x00arbitrary\x00' + octets, [value]))
        self.assertIn('private-pcap-address', gate.classes(b'\xd4\xc3\xb2\xa1\x00' + packed, [value]))

    def test_address_forms_do_not_match_neighbours(self):
        value = '192.0.2.73'
        # Exact substrings are findings by design (fail-closed); these are not.
        for body in ('192.0.2.7', '192.0.2.74', '1192.0.2.7', '192.0.20.73',
                     '0x' + 'c0000249' + 'ff', 'c0000249ab', '32212260570', '192, 0, 2, 7',
                     '198.51.100.73', 'version 192.0.2.73.1'.replace('192.0.2.73', '192.0.2.7'),
                     '::ffff:c000:248', 'text without addresses'):
            with self.subTest(body=body):
                self.assertFalse(gate.classes(body.encode(), [value]))
        # Text files are not scanned for raw packed octets (only binaries).
        self.assertFalse(gate.classes(bytes([192, 0, 2, 73]).decode('latin-1').encode('utf-8'), [value])
                         & {'private-binary-address'})

    def test_private_paths_in_escaped_and_encoded_forms(self):
        from urllib.parse import quote
        path = '/' + 'Users/synthetic-operator'
        for body in (path + '/project', quote(path, safe=''), path.replace('/', '\\/') + '\\/x',
                     quote(quote(path, safe=''), safe=''),
                     ''.join('\\u%04x' % ord(c) for c in path),
                     ''.join('&#%d;' % ord(c) for c in path)):
            for encoding in ('utf-8', 'utf-16-le'):
                with self.subTest(body=body, encoding=encoding):
                    self.assertIn('private-fleet-value', gate.classes(body.encode(encoding), [path]))
        self.assertIn('personal-home-path', gate.classes(path.replace('/', '\\/').encode()))

    def test_zip_members_names_nested_gzip_and_limits_are_checked(self):
        def zipped(name, body):
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr(name, body)
            return stream.getvalue()
        raw = zipped('source', gzip.compress(b'192.0.2.73', mtime=0))
        self.assertIn('private-fleet-value', gate.classes(raw, ['192.0.2.73']))
        self.assertIn('private-fleet-value', gate.classes(zipped('192.0.2.73', b'safe'), ['192.0.2.73']))
        self.assertIn('personal-home-path', gate.classes(zipped('source', b'/' + b'home/synthetic/source')))
        self.assertIn('zip-unreadable-or-oversized', gate.classes(raw[:-8]))
        with mock.patch.object(gate, 'MAX_ZIP_BYTES', 2):
            self.assertIn('zip-unreadable-or-oversized', gate.classes(raw))
        with mock.patch.object(gate.zipfile.ZipFile, 'open', side_effect=LookupError('synthetic decoder failure')):
            self.assertIn('zip-unreadable-or-oversized', gate.classes(raw))

    def test_packet_binary_network_order_address_is_checked(self):
        raw = b'\xd4\xc3\xb2\xa1' + bytes([192, 0, 2, 73])
        self.assertIn('private-pcap-address', gate.classes(raw, ['192.0.2.73']))
        self.assertFalse(gate.classes(raw, ['198.51.100.99']))

    def test_numeric_and_escaped_ipv4_literals_are_checked(self):
        for body in (b'bytes((192, 0, 2, 73))', b'192,0,2,73',
                     b'b"\\xc0\\x00\\x02\\x49"', b'0xC0000249', b'3221226057'):
            self.assertIn('private-address-literal', gate.classes(body, ['192.0.2.73']))

    def test_bounded_gzip_members_are_not_a_privacy_bypass(self):
        data = gzip.compress(b'safe', mtime=0) + gzip.compress(b'192.0.2.73', mtime=0)
        self.assertIn('private-fleet-value', gate.classes(data, ['192.0.2.73']))
        home = ('/' + 'Users/synthetic-fixture/source').encode()
        self.assertIn('personal-home-path', gate.classes(gzip.compress(home, mtime=0)))
        self.assertIn('gzip-unreadable-or-oversized', gate.classes(data[:-3]))
        with mock.patch.object(gate, 'MAX_GZIP_BYTES', 4):
            self.assertIn('gzip-unreadable-or-oversized', gate.classes(data))

    def test_private_values_binary_and_encodings(self):
        for encoding in ('utf-8', 'utf-16-le', 'utf-16-be'):
            self.assertIn('private-fleet-value', gate.classes(
                b'\x00' + '192.0.2.73'.encode(encoding), ['192.0.2.73']))

    def test_general_patterns_and_exact_fixture_exemption(self):
        for prefix in ('Users', 'home'):
            value = '/' + prefix + '/synthetic-fixture'
            self.assertIn('personal-home-path', gate.classes((value + '/work').encode()))
            self.assertFalse(gate.classes((value + '/work').encode(), allowed=[value]))
            self.assertIn('private-fleet-value', gate.classes(
                (value + '/work').encode(), [value], [value]))
            self.assertIn('personal-home-path', gate.classes(
                (value + '-other/work').encode(), allowed=[value]))
            for encoding in ('utf-16-le', 'utf-16-be'):
                self.assertIn('personal-home-path', gate.classes(
                    b'\x00' + (value + '/work').encode(encoding)))

    def test_octets_joined_by_other_separators_with_a_boundary(self):
        # R6: '_', '-', '/', spaces, commas and mixes; versions are not windows.
        value = '192.0.2.73'
        hits = {'private-fleet-value', 'private-address-literal'}
        positives = (
            '{"direct_origin_192_0_2_73": "decoy"}',
            'ip-192-0-2-73.eu-west-1.compute.internal',
            'capture/192/0/2/73/result.json',
            'peer 192 0 2 73 replied',
            'mixed 192_0-2/73 and 192[.]0_2-73',
            'zero padded 192_000_002_073',
            'relay_192_0_2_73_8443',
            'run_2026_192_0_2_73',
            'items 1, 192_0_2_73',
            '"192 , 0 ; 2 , 73"',
        )
        for body in positives:
            for encoding in ('utf-8', 'utf-16-le'):
                with self.subTest(body=body, encoding=encoding):
                    self.assertTrue(gate.classes(body.encode(encoding), [value]) & hits, body)
        negatives = (
            'version 1_192_0_2_73', 'build 192_0_2_73_1', 'v1_2_3_4', 'id 192_0_2_7',
            'id 192_0_2_74', 'seq 10_192_0_2_73_20', 'dashes 192-0-2-73-5',
            'table 192 0 2 73 9 9', 'date 2026-11-16', 'wide 192_0_2_730',
        )
        for body in negatives:
            with self.subTest(negative=body):
                self.assertFalse(gate.classes(body.encode(), [value]))

    def test_base64_and_base64url_strings_are_decoded(self):
        # R5: synthetic values inside base64/base64url strings, in every form.
        import base64
        value = '192.0.2.73'
        path = '/' + 'Users/synthetic-operator'
        hits = {'private-fleet-value', 'private-address-literal'}
        source = (b"REPO = Path('" + path.encode() + b"/Documents/Projects/Aegis')\n"
                  b"HOST = '" + value.encode() + b"'\n")
        record = json.dumps({'path': 'historical.py', 'bytes': len(source),
                             'source_b64': base64.b64encode(source).decode()}, indent=2)
        for encoding in ('utf-8', 'utf-16-le'):
            with self.subTest(container='json-field', encoding=encoding):
                found = gate.classes(record.encode(encoding), [value, path])
                self.assertIn('private-fleet-value', found)
                self.assertIn('personal-home-path', found)
        with tempfile.TemporaryDirectory() as tmp, self.subTest(container='tracked-file'):
            (Path(tmp) / 'custody.json').write_text(record)
            self.assertIn('private-fleet-value', {
                f['class'] for f in gate.scan(Path(tmp), ['custody.json'], [value, path])})
        bodies = {
            'exact': b'host=' + value.encode() + b'\n',
            'path': b'cd ' + path.encode() + b'/work\n',
            'regex-escaped': rb'pattern 192\.0\.2\.73 only',
            'u32': b'addr=3221226057;',
            'json-uchar': ''.join('\\u%04x' % ord(c) for c in value).encode(),
        }
        for name, raw in bodies.items():
            encoded = base64.b64encode(raw)
            lines = [encoded[i:i + 8] for i in range(0, len(encoded), 8)]
            zipped = io.BytesIO()
            with zipfile.ZipFile(zipped, 'w') as archive:
                archive.writestr('member', raw)
            forms = {
                'standard': encoded,
                'misaligned': base64.b64encode(b'\x00\xfe' + raw + b'\x01'),
                'urlsafe-unpadded': base64.urlsafe_b64encode(b'\xfb\xff' + raw).rstrip(b'='),
                'pem-lines': b'\n'.join(lines),
                'json-escaped-lines': json.dumps({'k': b'\n'.join(lines).decode()}).encode(),
                'nested': base64.b64encode(base64.b64encode(b'prefix ' + raw)),
                'gzip': base64.b64encode(gzip.compress(raw, mtime=0)),
                'zip': base64.b64encode(zipped.getvalue()),
            }
            for kind, body in forms.items():
                with self.subTest(body=name, form=kind):
                    self.assertTrue(gate.classes(b'"' + body + b'"', [value, path]) & hits,
                                    (name, kind))
        # A value inside a long encoding at every byte alignment (substring match).
        for offset in range(3):
            body = base64.b64encode(os.urandom(offset) + b'x' * 7 + value.encode() + b'y' * 5)
            with self.subTest(alignment=offset):
                self.assertIn('private-fleet-value', gate.classes(b'k=' + body[:-2], [value]))
        # Unrelated, invalid and non-base64 tokens are not findings.
        for body in (base64.b64encode(b'documentation 198.51.100.7 and plain text only'),
                     b'28c442509f1cd21362ec1fc33ceed6874993f03963df09b3d44d3c03990e3448',
                     b'HistoricalR43SourceEraTests recipe_changed_requires_independent_audit',
                     b'AEGIS_FLEET_INFRA_6_HOST abcdEFGH1234ijklMNOP=x',
                     base64.b64encode(b'192.0.2.7 and 192.0.2.74')):
            with self.subTest(negative=body[:24]):
                self.assertFalse(gate.classes(body, [value, path]))
        # Bounded depth and size fail closed instead of skipping.
        deep = b'host=' + value.encode()
        for _ in range(4):
            deep = base64.b64encode(b'layer ' + deep)
        with self.subTest(bound='depth'):
            self.assertIn('base64-unreadable-or-oversized', gate.classes(deep, [value]))
        with self.subTest(bound='size'), mock.patch.object(gate, 'MAX_BASE64_BYTES', 4, create=True):
            self.assertIn('base64-unreadable-or-oversized',
                          gate.classes(base64.b64encode(b'synthetic plain text'), [value]))

    def test_symlink_target_and_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'link').symlink_to('/' + 'home/synthetic-fixture/file')
            findings = gate.scan(root, ['link', 'missing'])
            self.assertEqual({f['class'] for f in findings},
                             {'personal-home-path', 'tracked-file-unreadable'})

    def test_cli_no_secret_and_unreadable_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(['git', 'init', '-q', str(root)], check=True)
            (root / 'source').write_text('192.0.2.73')
            subprocess.run(['git', '-C', str(root), 'add', 'source'], check=True)
            env = dict(os.environ)
            env.pop('AEGIS_FLEET_DENYLIST_FILE', None)
            def run(*args):
                return subprocess.run([sys.executable, '-I', '-B', str(SCRIPT),
                                       '--root', str(root), *args], env=env,
                                      capture_output=True, text=True)
            result = run()
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn('ONLY general', result.stdout)
            self.assertNotEqual(run('--denylist-file', str(root / 'absent')).returncode, 0)
            self.assertEqual(run('--denylist-file', '').returncode, 2)
            control = root / 'private-control'
            for content in ('# synthetic\n192.0.2.73\n', json.dumps(['192.0.2.73'])):
                (root / 'source').write_text('192.0.2.73')
                control.write_text(content)
                self.assertEqual(run('--denylist-file', str(control),
                                     '--minimum-denylist-values', '2').returncode, 2)
                result = run('--denylist-file', str(control))
                self.assertEqual(result.returncode, 1)
                self.assertNotIn('192.0.2.73', result.stdout + result.stderr)
                self.assertNotIn(str(control), result.stdout + result.stderr)
                (root / 'source').write_text('synthetic scrubbed source')
                clean = run('--denylist-file', str(control))
                self.assertEqual(clean.returncode, 0, clean.stdout)
                self.assertIn('private denylist enabled', clean.stdout)
            control.write_text('')
            self.assertEqual(run('--denylist-file', str(control)).returncode, 2)


class ZstdBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.codec = gate._nested._zstd.library()
        cls.codec.ZSTD_compressBound.argtypes = [ctypes.c_size_t]
        cls.codec.ZSTD_compressBound.restype = ctypes.c_size_t
        cls.codec.ZSTD_compress.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
                                          ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        cls.codec.ZSTD_compress.restype = ctypes.c_size_t

    def packed(self, body):
        capacity = self.codec.ZSTD_compressBound(len(body))
        destination = ctypes.create_string_buffer(capacity)
        size = self.codec.ZSTD_compress(destination, capacity, body, len(body), 1)
        self.assertFalse(self.codec.ZSTD_isError(size))
        return destination.raw[:size]

    def test_upstream_frames_are_decoded_without_fixture_exemptions(self):
        root = SCRIPT.parents[2] / 'third_party/ruzstd/test_fixtures'
        for name in ('abc.txt.zst', 'window_8mib.zst', 'window_128mib.zst', 'window_256mib.zst'):
            with self.subTest(frame=name):
                raw = (root / name).read_bytes()
                bodies = gate._nested._zstd.frames(raw, 64 * 1024**2, 64)
                self.assertEqual(len(bodies), 1)
                self.assertTrue(bodies[0])
                self.assertFalse(gate.classes(raw))

    def test_decoded_identities_survive_nested_and_encoded_views(self):
        value = '192.0.2.73'
        raw = self.packed(value.encode())
        for view in (raw, base64.b64encode(raw), raw.hex().encode(), gzip.compress(raw)):
            with self.subTest(size=len(view)):
                self.assertIn('private-fleet-value', gate.classes(view, [value]))
        home = self.packed(('/' + 'home/synthetic-zstd').encode())
        self.assertIn('personal-home-path', gate.classes(home))

    def test_concatenated_and_skippable_frames_are_all_inspected(self):
        value = '192.0.2.73'
        body = value.encode()
        skip = (0x184d2a50).to_bytes(4, 'little') + len(body).to_bytes(4, 'little') + body
        for raw in (self.packed(b'clean') + self.packed(body), skip,
                    self.packed(b'clean') + skip):
            self.assertIn('private-fleet-value', gate.classes(raw, [value]))

    def test_truncation_garbage_and_invalid_headers_refuse(self):
        raw = self.packed(b'clean fixture')
        for bad in (raw[:-1], raw + b'opaque tail', raw[:4], raw[:4] + b'\xff' * 32):
            with self.subTest(size=len(bad)):
                self.assertIn('nested-unreadable-or-oversized', gate.classes(bad))

    def test_output_member_and_depth_limits_refuse(self):
        raw = self.packed(b'123456789')
        with mock.patch.object(gate, 'MAX_NESTED_BYTES', 8):
            self.assertTrue(gate.classes(raw))
        with self.assertRaises(ValueError):
            gate._nested._zstd.frames(raw + raw, 17, 64)
        with self.assertRaises(ValueError):
            gate._nested._zstd.frames(raw + raw, 18, 1)
        with mock.patch.object(gate, 'MAX_DEPTH', 0):
            self.assertTrue(gate.classes(raw))

    def test_missing_native_decoder_refuses_without_skipping_other_codecs(self):
        raw = self.packed(b'clean fixture')
        with mock.patch.object(gate._nested._zstd, 'library', side_effect=ValueError):
            self.assertIn('nested-unreadable-or-oversized', gate.classes(raw))
            self.assertFalse(gate.classes(gzip.compress(b'clean fixture')))


if __name__ == '__main__':
    unittest.main()
