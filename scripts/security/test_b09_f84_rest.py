"""F84: synthetic nested formats; no private controls, extraction or network."""
import base64
import bz2
import gzip
import importlib.util
import io
from pathlib import Path
import tarfile
import struct
import unittest
from unittest import mock
from urllib.parse import quote
import zlib
import zipfile
import test_b09_next3_decoder_refusal as model


class F84Rest(unittest.TestCase):
    def verify(self, raw):
        return model.DecoderRefusalTests().verify(raw)

    def test_zlib_and_bz2_private_members_do_not_pass(self):
        for pack in (zlib.compress, bz2.compress):
            with self.subTest(codec=pack.__module__):
                code, report = self.verify(base64.b64encode(pack(model.MARKER.encode())))
                self.assertNotEqual(code, 0, 'F84 silently skipped supported inner compression')
                self.assertIn('denylist-content-match', {r['class'] for r in report['findings']})

    def test_clean_zlib_and_bz2_are_actually_supported(self):
        for pack in (zlib.compress, bz2.compress):
            with self.subTest(codec=pack.__module__):
                self.assertEqual(self.verify(base64.b64encode(pack(b'clean fixture text')))[0], 0)

    def test_truncated_and_tailed_streams_refuse(self):
        for pack in (zlib.compress, bz2.compress):
            raw = pack(b'clean fixture text')
            for bad in (raw[:-2], raw + b'opaque trailing data'):
                with self.subTest(codec=pack.__module__, size=len(bad)):
                    self.assertNotEqual(self.verify(base64.b64encode(bad))[0], 0,
                                        'F84 accepted incomplete recognised compressed stream')

    def test_short_header_and_packed_address_do_not_skip_decoder(self):
        import ipaddress
        for raw in (base64.b64encode(gzip.compress(b'clean', mtime=0)[:10]),
                    base64.b64encode(ipaddress.ip_address('192.0.2.73').packed)):
            with self.subTest(symbols=len(raw.rstrip(b'='))):
                if len(raw.rstrip(b'=')) < 8:
                    found = model.GATE._fleet_boundary.classes(raw, ['192.0.2.73'])
                    self.assertTrue(found, 'F84 skipped six-symbol encoded packed value')
                else:
                    self.assertNotEqual(self.verify(raw)[0], 0, 'F84 skipped fourteen-symbol gzip prefix')

    def test_recognised_unsupported_containers_refuse(self):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode='w') as archive:
            member = tarfile.TarInfo('inert')
            member.size = 5
            archive.addfile(member, io.BytesIO(b'clean'))
        for raw in (b'\xfd7zXZ\0' + bytes(32), b'\x28\xb5\x2f\xfd' + bytes(32),
                    b'7z\xbc\xaf\x27\x1c' + bytes(32), b'Rar!\x1a\x07\0' + bytes(32),
                    b'!<arch>\n' + bytes(32), stream.getvalue()):
            with self.subTest(size=len(raw)):
                self.assertNotEqual(self.verify(base64.b64encode(raw))[0], 0,
                                    'F84 treated recognised opaque container as clean')

    def test_nested_zip_gzip_zlib_bz2_keeps_boundaries(self):
        blob = io.BytesIO()
        with zipfile.ZipFile(blob, 'w') as archive:
            archive.writestr('a', bz2.compress(model.MARKER.encode()))
        raw = base64.b64encode(blob.getvalue())
        self.assertNotEqual(self.verify(raw)[0], 0, 'F84 lost member boundary before bz2')
        with mock.patch.object(model.GATE._fleet_boundary, 'MAX_GZIP_BYTES', 2):
            self.assertNotEqual(self.verify(base64.b64encode(zlib.compress(b'clean fixture')))[0], 0,
                                'F84 did not enforce inner decompression budget')

    def test_percent_cap_is_a_refusal_not_a_clean_view(self):
        raw = '/' + 'home/synthetic-f84-fixture'
        for _ in range(6):
            raw = quote(raw, safe='')
        self.assertNotEqual(self.verify(raw.encode())[0], 0, 'F84 silently exhausted percent-view limit')

    def test_short_plain_known_value_still_matches(self):
        self.assertIn('private-fleet-value', model.GATE._fleet_boundary.classes(
            base64.b64encode(b'tiny.test'), ['tiny.test']))

    def test_ascii_header_collisions_and_identifiers_are_not_container_exceptions(self):
        for raw in (b'HKDF error table\n', b'CB0AAAAA ordinary identifier\n'):
            self.assertEqual(self.verify(raw)[0], 0)
        compressor = zlib.compressobj(wbits=12)
        header = (compressor.compress(b'clean') + compressor.flush())[:2]
        # Valid weak CMF/FLG but reserved first DEFLATE block type: opaque
        # synthetic data, not a parseable compressed frame or a path exception.
        self.assertEqual(self.verify(base64.b64encode(header + b'\7' + bytes(45)))[0], 0)

    def test_short_single_case_known_packed_token_is_not_ignored(self):
        import ipaddress
        value = '255.255.255.255'  # Synthetic value, not a private control.
        encoded = base64.b64encode(ipaddress.ip_address(value).packed)
        self.assertIn('private-fleet-value', model.GATE._fleet_boundary.classes(encoded, [value]))

    def test_zip_comment_and_extra_values_are_opened(self):
        for metadata in ('comment', 'extra'):
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, 'w') as archive:
                packed = zlib.compress(model.MARKER.encode())
                item = zipfile.ZipInfo('inert')
                if metadata == 'comment':
                    archive.comment = packed
                else:
                    item.extra = struct.pack('<HH', 0xdead, len(packed)) + packed
                archive.writestr(item, b'clean')
            with self.subTest(metadata=metadata):
                self.assertNotEqual(self.verify(base64.b64encode(stream.getvalue()))[0], 0)

    def test_bz2_concat_and_decoder_depth_never_silently_pass(self):
        self.assertNotEqual(self.verify(base64.b64encode(bz2.compress(b'clean') + bz2.compress(model.MARKER.encode())))[0], 0)
        raw = bz2.compress(b'clean')
        for _ in range(4):
            raw = zlib.compress(raw)
        self.assertNotEqual(self.verify(base64.b64encode(raw))[0], 0)

    def test_shared_object_and_byte_limits_are_refusals(self):
        fleet = model.GATE._fleet_boundary
        raw = base64.b64encode(b'clean fixture text')
        for setting in ('MAX_NESTED_BYTES', 'MAX_NESTED_OBJECTS'):
            with self.subTest(setting=setting), mock.patch.object(fleet, setting, 1):
                self.assertNotEqual(self.verify(raw)[0], 0)

    def test_zip_prefix_tail_and_unframed_gap_refuse(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('inert', b'clean fixture')
        raw = stream.getvalue()
        central, end = raw.index(b'PK\x01\x02'), raw.rindex(b'PK\x05\x06')
        gap = bytearray(raw[:central] + b'opaque' + raw[central:])
        struct.pack_into('<I', gap, end + 6 + 16, central + 6)
        for value in (b'prefix' + raw, raw + b'tail', bytes(gap)):
            self.assertNotEqual(self.verify(base64.b64encode(value))[0], 0)

    def test_zip_deflate_stream_cannot_hide_an_unused_tail(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('inert', b'clean fixture')
        raw = stream.getvalue()
        central, end = raw.index(b'PK\x01\x02'), raw.rindex(b'PK\x05\x06')
        name, extra = struct.unpack_from('<HH', raw, 26)
        compressed = struct.unpack_from('<I', raw, 18)[0]
        boundary = 30 + name + extra + compressed
        tail = b'opaque'
        changed = bytearray(raw[:boundary] + tail + raw[boundary:])
        struct.pack_into('<I', changed, 18, compressed + len(tail))
        struct.pack_into('<I', changed, central + len(tail) + 20, compressed + len(tail))
        struct.pack_into('<I', changed, end + len(tail) + 16, central + len(tail))
        self.assertNotEqual(self.verify(base64.b64encode(changed))[0], 0)
