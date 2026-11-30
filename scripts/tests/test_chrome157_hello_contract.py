#!/usr/bin/env python3
"""The comparison of the M2 contract, on the committed captures alone."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
import chrome157_hello_contract as m2  # noqa: E402


class ReferenceTests(unittest.TestCase):
    def test_every_committed_capture_is_one_family(self):
        named = m2.captures()
        self.assertEqual((len(named), len(m2.records(m2.IP_CAPTURE))), (2, 6))
        for record in named:
            self.assertEqual(m2.ja4(record), 't13d1518h2_8daaf6152771_4980c97edce0')
        for record in m2.records(m2.IP_CAPTURE):
            self.assertEqual(m2.ja4(record), 't13i1517h2_8daaf6152771_4980c97edce0')

    def test_the_legacy_reference_is_the_capture_without_one_extension(self):
        for full, reduced in zip(m2.references('enrolled'), m2.references('legacy')):
            sets = [{kind for kind, _ in m2.parse(record).extensions} for record in (full, reduced)]
            self.assertEqual(sets[0] - sets[1], {m2.TRUST_ANCHORS})
            self.assertEqual(sets[1] - sets[0], set())
            self.assertNotEqual(m2.ja4(full), m2.ja4(reduced))
            self.assertNotEqual(m2.set_hashes(full)[1], m2.set_hashes(reduced)[1])

    def test_records_survive_parse_and_build(self):
        for record in m2.records(m2.NAMED_CAPTURE) + m2.records(m2.IP_CAPTURE):
            self.assertEqual(m2.build(m2.parse(record)), record)


class ComparisonTests(unittest.TestCase):
    def assert_refused(self, path, record):
        with self.assertRaises(m2.Mismatch):
            m2.compare(path, record)

    def test_each_path_accepts_only_its_own_reference(self):
        for path in m2.PATHS:
            for record in m2.references(path):
                m2.compare(path, record)
                for other in m2.PATHS:
                    if other != path:
                        self.assert_refused(other, record)

    def test_one_extension_dropped_or_added_is_refused_on_both_paths(self):
        for path in m2.PATHS:
            record = m2.references(path)[0]
            # Every extension dropped, two or three added, the other reference.
            expected = len(m2.parse(record).extensions) + (3 if path == 'legacy' else 2) + 1
            self.assertEqual(m2.refused(path, record), expected)

    def test_a_control_that_would_be_accepted_fails_the_report(self):
        original = m2.compare
        m2.compare = lambda path, record: None
        try:
            with self.assertRaises(m2.Mismatch):
                m2.report('enrolled', m2.captures()[0])
        finally:
            m2.compare = original

    def change(self, kind, edit):
        hello = m2.parse(m2.captures()[0])
        rows = tuple((k, edit(body)) if k == kind else (k, body) for k, body in hello.extensions)
        return m2.build(hello._replace(extensions=rows))

    def test_order_and_bodies_count_as_well_as_the_sets(self):
        hello = m2.parse(m2.captures()[0])
        swapped = hello.ciphers[:1] + hello.ciphers[2:3] + hello.ciphers[1:2] + hello.ciphers[3:]
        self.assert_refused('enrolled', m2.build(hello._replace(ciphers=swapped)))
        self.assert_refused('enrolled', m2.build(hello._replace(ciphers=hello.ciphers[:-1])))
        # signature_algorithms: the last two schemes swapped.
        self.assert_refused('enrolled', self.change(0x000d, lambda b: b[:-4] + b[-2:] + b[-4:-2]))
        # trust_anchors: one byte of the opaque body.
        self.assert_refused('enrolled', self.change(
            m2.TRUST_ANCHORS, lambda b: b[:-1] + bytes([b[-1] ^ 1])))
        # server_name: another host.
        self.assert_refused('enrolled', self.change(0, lambda b: b[:-4] + b'TEST'))
        # The trailing GREASE extension in front, and an ECH payload Chrome never draws.
        rows = hello.extensions
        self.assert_refused('enrolled', m2.build(hello._replace(extensions=rows[-1:] + rows[:-1])))
        moved = rows[:1] + rows[1:-1][::-1] + rows[-1:]
        m2.compare('enrolled', m2.build(hello._replace(extensions=moved)))

    def test_the_grease_ties_count(self):
        record = m2.captures()[0]
        groups = dict(m2.parse(record).extensions)[0x000a]
        other = b'\x1a\x1a' if groups[2:4] != b'\x1a\x1a' else b'\x2a\x2a'
        untied = self.change(0x000a, lambda b: b[:2] + other + b[4:])
        self.assertEqual(m2.canonical(untied)['extensions'], m2.canonical(record)['extensions'])
        self.assert_refused('enrolled', untied)
        plain = self.change(0x000a, lambda b: b[:2] + b'\x00\x1d' + b[4:])
        self.assert_refused('enrolled', plain)

    def test_per_connection_values_do_not_count(self):
        hello = m2.parse(m2.captures()[0])
        other = hello._replace(random=bytes(32), session=bytes(len(hello.session)))
        m2.compare('enrolled', m2.build(other))
        self.assert_refused('enrolled', m2.build(hello._replace(session=b'')))

    def test_damaged_records_are_refused(self):
        record = m2.captures()[0]
        for damaged in (b'', record[:-1], record + b'\0', b'\x17' + record[1:],
                        record[:5] + b'\x02' + record[6:],
                        record[:4] + bytes([record[4] ^ 1]) + record[5:]):
            self.assert_refused('enrolled', damaged)
        hello = m2.parse(record)
        twice = hello.extensions[:-1] + hello.extensions[1:2] + hello.extensions[-1:]
        self.assert_refused('enrolled', m2.build(hello._replace(extensions=twice)))


if __name__ == '__main__':
    unittest.main(verbosity=1)
