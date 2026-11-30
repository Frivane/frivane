"""Synthetic documentation identities; never load operational controls."""
import base64
import bz2
import gzip
import json
import unittest
import zlib
from unittest import mock
import test_b09_next3_decoder_refusal as model

FLEET = model.GATE._fleet_boundary
ADDRESS = '192.0.2.73'
HOST = 'relay.example.test'
SPACES = ('\u00a0', '\u1680', '\u2002', '\u2007', '\u2009', '\u202f', '\u205f', '\u3000')


class SeparatorsAndHex(unittest.TestCase):
    def test_unicode_dot_substitutes_are_known_address_and_host_forms(self):
        for separator in ('\u2024', '\u3002', '\uff0e', '\uff61', '\u00b7', '\u22c5'):
            for value in (ADDRESS, HOST):
                with self.subTest(codepoint=ord(separator), kind='address' if value == ADDRESS else 'host'):
                    self.assertTrue(FLEET.classes(value.replace('.', separator).encode(), [value]),
                                    'F84 Unicode dot substitute hid a listed synthetic identity')

    def test_unicode_spaces_separate_ipv4_octets(self):
        for separator in SPACES:
            with self.subTest(codepoint=ord(separator)):
                self.assertTrue(FLEET.classes(ADDRESS.replace('.', separator).encode(), [ADDRESS]),
                                'F84 Unicode whitespace hid synthetic address octets')

    def test_unicode_space_and_slash_home_roots_are_inspected(self):
        for separator in (*SPACES, '\u2044', '\u2215', '\uff0f'):
            root = '/' if separator in SPACES else separator
            path = root + 'home' + separator + 'fictional-r3' + separator + 'project'
            with self.subTest(codepoint=ord(separator)):
                self.assertIn('personal-home-path', FLEET.classes(path.encode()),
                              'F84 Unicode home separator was ignored')

    def test_unicode_wrapped_base64_reaches_identity_and_home_checks(self):
        for value in (ADDRESS, '/' + 'home/' + 'fictional-r3/project'):
            encoded = base64.b64encode(value.encode()).decode()
            for separator in SPACES:
                wrapped = separator.join(encoded[i:i + 2] for i in range(0, len(encoded), 2))
                with self.subTest(codepoint=ord(separator), size=len(encoded)):
                    self.assertTrue(FLEET.classes(wrapped.encode(), [ADDRESS]),
                                    'F84 Unicode-wrapped base64 was ignored')

    def test_unframed_hex_compressed_objects_are_really_inspected(self):
        for pack in (zlib.compress, bz2.compress, gzip.compress):
            raw = pack(ADDRESS.encode()).hex().encode()
            with self.subTest(codec=pack.__module__):
                self.assertIn('private-fleet-value', FLEET.classes(raw, [ADDRESS]),
                              'F84 unframed hex compression hid a synthetic address')

    def test_truncated_unframed_hex_with_strong_magic_refuses(self):
        for raw in (gzip.compress(b'clean')[:-3], bz2.compress(b'clean')[:-3]):
            self.assertTrue(FLEET.classes(raw.hex().encode()),
                            'F84 recognised hex container truncation was accepted')

    def test_document_lists_are_not_absolute_home_paths(self):
        for raw in (b'a/home/b', b'checkout/ancestors/home/CARGO_HOME', b'prefix/Users/synthetic'):
            with self.subTest(size=len(raw)):
                self.assertFalse(FLEET.classes(raw), 'relative/list notation was treated as a home root')
        for prefix in ('', 'path=', 'file://', ' '):
            self.assertIn('personal-home-path', FLEET.classes((prefix + '/' + 'home/fictional-r3').encode()))

    def test_clean_hex_and_address_neighbours_remain_legal(self):
        for pack in (zlib.compress, bz2.compress, gzip.compress):
            self.assertFalse(FLEET.classes(pack(b'clean fixture').hex().encode(), [ADDRESS]))
        for raw in (b'c0000249ab', b'0xc0000249ff', b'0123456789abcdef' * 4):
            self.assertFalse(FLEET.classes(raw, [ADDRESS]))

    def test_home_boundaries_survive_unicode_punctuation_and_public_entry(self):
        for prefix in ('—', '«', '\u00a0'):
            self.assertIn('personal-home-path', FLEET.classes((prefix + '/' + 'home/fictional-r3').encode()))
        for raw in (b'a/home/b', b'checkout/ancestors/home/CARGO_HOME'):
            self.assertEqual(model.DecoderRefusalTests().verify(raw)[0], 0,
                             'public fallback still treats a relative list as an absolute home')

    def test_json_escaped_unicode_and_uppercase_hex_use_the_same_policy(self):
        raw = json.dumps(ADDRESS.replace('.', '\uff0e')).encode()
        self.assertTrue(FLEET.classes(raw, [ADDRESS]))
        raw = gzip.compress(ADDRESS.encode()).hex().upper().encode()
        self.assertIn('private-fleet-value', FLEET.classes(b'0x' + raw, [ADDRESS]))

    def test_weak_hex_magic_is_not_a_digest_exception_and_probe_is_bounded(self):
        self.assertFalse(FLEET.classes(bytes.fromhex('789c070000000000').hex().encode()))
        raw = zlib.compress(b'clean fixture').hex().encode()
        with mock.patch.object(FLEET, 'MAX_NESTED_BYTES', 16):
            self.assertTrue(FLEET.classes(raw), 'hex/probe exhaustion was accepted as a clean result')
