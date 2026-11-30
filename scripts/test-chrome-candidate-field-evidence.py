#!/usr/bin/env python3
"""Inert CHG105 checks for private, unqualified Chrome field evidence."""

import importlib.util
import os
from pathlib import Path
import sys
import unittest
from unittest import mock


SOURCE = Path(__file__).with_name("refresh-chrome-profile.py")
spec = importlib.util.spec_from_file_location("chrome_field_source", SOURCE)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class FieldEvidenceTest(unittest.TestCase):
    @staticmethod
    def rows():
        return [dict(pid=100 + index, starttime_ticks=200 + index, exe_dev=1,
                     exe_inode=2, exe_sha256="a" * 64, netns_inode=3,
                     cgroup="0::/aegis", apparmor_label="chrome (unconfined)",
                     uid=1000, stage=stage)
                for index, stage in enumerate(("tcp", "h2", "quic",
                                               "fetch_post", "dns_sni"))]

    def test_process_manifest_missing_mismatch_and_bounds(self):
        rows = self.rows()
        manifest = module.validate_process_evidence(rows, "a" * 64)
        self.assertIn(b'"qualified":false', manifest)
        for mutation in (lambda item: item.pop("netns_inode"),
                         lambda item: item.__setitem__("netns_inode", 4),
                         lambda item: item.__setitem__("exe_sha256", "b" * 64),
                         lambda item: item.__setitem__("cgroup", "")):
            changed = [row.copy() for row in rows]
            mutation(changed[2])
            with self.assertRaises(ValueError):
                module.validate_process_evidence(changed, "a" * 64)
        with self.assertRaises(ValueError):
            module.validate_process_evidence(rows[:-1], "a" * 64)

    @unittest.skipUnless(sys.platform == "linux", "Linux /proc evidence")
    def test_live_process_identity_and_changed_pin(self):
        executable = os.readlink("/proc/self/exe")
        pin = module.chrome_executable_pin(executable)
        row = module.linux_process_provenance(os.getpid(), pin)
        self.assertEqual(row["pid"], os.getpid())
        self.assertEqual(row["exe_sha256"], pin[0])
        self.assertGreater(row["exe_inode"], 0)
        self.assertGreater(row["netns_inode"], 0)
        self.assertTrue(row["cgroup"])
        with self.assertRaises(ValueError):
            module.linux_process_provenance(os.getpid(), ("0" * 64, pin[1]))

    def test_missing_pid_and_packet_overflow_refused(self):
        if sys.platform == "linux":
            pin = module.chrome_executable_pin(os.readlink("/proc/self/exe"))
            with self.assertRaises((ValueError, ProcessLookupError)):
                module.linux_process_provenance(99999999, pin)
        with self.assertRaises(ValueError):
            module.encode_initial_datagrams([b"x" * 65536])
        with self.assertRaises(ValueError):
            module.encode_initial_datagrams([])

    def test_quic_tuple_and_cid_change_refused(self):
        first = bytes.fromhex("c00000000104aabbccdd04eeff0011") + b"payload"
        changed = bytes.fromhex("c00000000104aabbccdd04eeff0022") + b"payload"
        collector = module.InitialPayloadCollector()
        collector.add(first, ("127.0.0.1", 41000))
        with self.assertRaises(ValueError):
            collector.add(first, ("127.0.0.1", 41001))
        with self.assertRaises(ValueError):
            collector.add(changed, ("127.0.0.1", 41000))

    def test_retained_l4_reparse_mismatch_and_overflow(self):
        packet = bytes.fromhex("c00000000104aabbccdd04eeff0011") + b"payload"
        with mock.patch.object(module, "parse_client_hello",
                               side_effect=[{}, {"transport_raw": b"tp"}]), \
             mock.patch.object(module, "decrypt_quic_initial", return_value=[(0, b"abc")]), \
             mock.patch.object(module, "assemble_client_hello", return_value=b"abc"):
            tcp, raw = module.validate_candidate_l4(b"record", [packet], b"tp")
        self.assertEqual(tcp, b"record")
        self.assertEqual(raw, len(packet).to_bytes(2, "big") + packet)
        with mock.patch.object(module, "parse_client_hello",
                               side_effect=[{}, {"transport_raw": b"wrong"}]), \
             mock.patch.object(module, "decrypt_quic_initial", return_value=[(0, b"abc")]), \
             mock.patch.object(module, "assemble_client_hello", return_value=b"abc"):
            with self.assertRaises(ValueError):
                module.validate_candidate_l4(b"record", [packet], b"tp")
        with self.assertRaises(ValueError):
            module.encode_initial_datagrams([b"x"] * 33)


if __name__ == "__main__":
    unittest.main()
