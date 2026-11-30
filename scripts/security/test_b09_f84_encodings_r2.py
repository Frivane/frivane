"""Synthetic only: whitespace encodings and ignored gzip header objects."""
import base64
import bz2
import gzip
import struct
import unittest
from unittest import mock
import zlib
import test_b09_next3_decoder_refusal as model


def framed_gzip(field, data):
    body = gzip.compress(b'clean body', mtime=0)
    flags = {'extra': 4, 'name': 8, 'comment': 16}[field]
    header = body[:3] + bytes([flags]) + body[4:10]
    if field == 'extra':
        extra = b'XY' + struct.pack('<H', len(data)) + data
        return header + struct.pack('<H', len(extra)) + extra + body[10:]
    return header + data + b'\0' + body[10:]


class Encodings(unittest.TestCase):
    def verify(self, raw):
        return model.DecoderRefusalTests().verify(raw)

    def test_space_inside_base64_is_not_a_clean_value(self):
        encoded = base64.b64encode(model.MARKER.encode())
        with self.subTest(separator='space'):
            self.assertNotEqual(self.verify(encoded[:8] + b' ' + encoded[8:])[0], 0,
                                'F84 base64 space hid the listed synthetic marker')
        with self.subTest(separator='tab'):
            self.assertNotEqual(self.verify(encoded[:8] + b'\t' + encoded[8:])[0], 0,
                                'F84 base64 tab hid the listed synthetic marker')

    def test_whitespace_before_eight_symbols_does_not_skip_packed_alias(self):
        import ipaddress
        fleet = model.GATE._fleet_boundary
        raw = base64.b64encode(ipaddress.ip_address('192.0.2.73').packed).rstrip(b'=')
        for separator in (b' ', b'\t', b'\n', b'\r\n', b'\\n'):
            with self.subTest(separator=separator):
                self.assertTrue(fleet.classes(raw[:2] + separator + raw[2:], ['192.0.2.73']),
                                'F84 split short packed alias was ignored')

    def test_urlsafe_unpadded_short_wrapped_compressed_value(self):
        raw = base64.urlsafe_b64encode(bz2.compress(model.MARKER.encode())).rstrip(b'=')
        for separator in (b' ', b'\t', b'\n', b'\r\n'):
            with self.subTest(separator=separator):
                wrapped = separator.join(raw[i:i + 4] for i in range(0, len(raw), 4))
                self.assertNotEqual(self.verify(wrapped)[0], 0,
                                    'F84 wrapped compressed object was not inspected')

    def test_canonical_standard_urlsafe_padded_unpadded_controls(self):
        for encode in (base64.b64encode, base64.urlsafe_b64encode):
            value = encode(b'\xfb\xff' + model.MARKER.encode())
            for raw in (value, value.rstrip(b'=')):
                with self.subTest(symbols=len(raw)):
                    self.assertNotEqual(self.verify(raw)[0], 0)

    def test_gzip_extra_opens_compressed_subfield(self):
        for pack in (zlib.compress, bz2.compress):
            with self.subTest(codec=pack.__module__):
                raw = base64.b64encode(framed_gzip('extra', pack(model.MARKER.encode())))
                self.assertNotEqual(self.verify(raw)[0], 0,
                                    'F84 compressed gzip extra subfield was ignored')

    def test_gzip_name_and_comment_open_framed_hex_and_base32(self):
        packed = zlib.compress(model.MARKER.encode())
        for field in ('name', 'comment'):
            for data in (b'hex:' + packed.hex().encode(), b'base32:' + base64.b32encode(packed)):
                with self.subTest(field=field, encoding=data.split(b':')[0]):
                    self.assertNotEqual(self.verify(base64.b64encode(framed_gzip(field, data)))[0], 0,
                                        'F84 encoded object in gzip metadata was ignored')

    def test_unframed_hex_and_base32_known_values_are_not_hidden(self):
        for raw in (model.MARKER.encode().hex().encode(), base64.b32encode(model.MARKER.encode()),
                    base64.b32encode(model.MARKER.encode()).rstrip(b'=').lower()):
            with self.subTest(symbols=len(raw)):
                self.assertNotEqual(self.verify(raw)[0], 0,
                                    'F84 known-value hex/base32 form was ignored')

    def test_clean_gzip_extra_and_framed_metadata_are_legal(self):
        for field, data in (('extra', zlib.compress(b'clean text')), ('name', b'hex:636c65616e'),
                            ('comment', b'base32:' + base64.b32encode(b'clean text'))):
            with self.subTest(field=field):
                self.assertEqual(self.verify(base64.b64encode(framed_gzip(field, data)))[0], 0)

    def test_mixed_case_known_hex_and_base32_do_not_evade_matching(self):
        for raw in (model.MARKER.encode().hex().encode(), base64.b32encode(model.MARKER.encode())):
            mixed = bytes(byte + 32 if 65 <= byte <= 90 and i % 2 else
                          byte - 32 if 97 <= byte <= 122 and i % 2 else byte
                          for i, byte in enumerate(raw))
            self.assertNotEqual(self.verify(mixed)[0], 0)

    def test_framed_hex_and_base32_refuse_bad_or_noncanonical_input(self):
        for raw in (b'hex:0', b'hex:zz', b'base32:A', b'base32:MN======junk', b'base32:'):
            with self.subTest(size=len(raw)):
                self.assertNotEqual(self.verify(raw)[0], 0)

    def test_header_subfields_share_the_original_byte_budget(self):
        raw = base64.b64encode(framed_gzip('extra', zlib.compress(b'clean text')))
        with mock.patch.object(model.GATE._fleet_boundary, 'MAX_GZIP_BYTES', 2):
            self.assertNotEqual(self.verify(raw)[0], 0)

    def test_malformed_gzip_extra_is_a_refusal_not_ignored_data(self):
        # XLEN covers an extra field with a lying internal payload length.
        raw = bytearray(framed_gzip('extra', b'clean'))
        raw[14:16] = b'\xff\xff'
        self.assertNotEqual(self.verify(base64.b64encode(raw))[0], 0)

    def test_unframed_hashes_and_identifiers_are_not_generic_codec_signatures(self):
        fleet = model.GATE._fleet_boundary
        for raw in (b'0123456789abcdef' * 4, b'ABCDEF234567ABCD', b'lowercaseIdentifier'):
            self.assertFalse(fleet.classes(raw, ['synthetic.example']))
