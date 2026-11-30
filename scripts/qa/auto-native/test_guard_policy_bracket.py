"""Inert pre/post guardian lease checks; no nft, systemd or route mutation."""
import json
import os
from pathlib import Path
import socket
import struct
import tempfile
import unittest
from unittest import mock

import guard_policy_lease as lease


def observed(output=4, forward=2):
    return {
        "schema": lease.SCHEMA, "diagnostic_only": True, "ack": False,
        "binary_provenance_verified": False,
        "boot_id": "00000000-0000-0000-0000-000000000001", "netns_ino": 42,
        "nft_reported_policy_sha256": "a" * 64,
        "nft_reported_output_drop_handle": 6,
        "nft_reported_forward_drop_handle": 7,
        "nft_reported_output_drop_packets": output,
        "nft_reported_forward_drop_packets": forward,
    }


class BracketTest(unittest.TestCase):
    def test_stable_reported_policy_is_only_diagnostic(self):
        value = lease._compare_diagnostic_bracket(observed(), observed(5, 3))
        self.assertEqual(value["schema"], lease.BRACKET_SCHEMA)
        self.assertEqual(value["nft_reported_output_drop_delta"], 1)
        self.assertEqual(value["nft_reported_forward_drop_delta"], 1)
        self.assertIs(value["ack"], False)
        self.assertIs(value["diagnostic_only"], True)
        self.assertNotIn("grant", value)

    def test_boot_netns_policy_and_terminal_handle_changes_refuse(self):
        for key, new in (("boot_id", "other"), ("netns_ino", 99),
                         ("nft_reported_policy_sha256", "b" * 64),
                         ("nft_reported_output_drop_handle", 8),
                         ("nft_reported_forward_drop_handle", 9)):
            with self.subTest(key=key):
                after = observed(5, 3)
                after[key] = new
                with self.assertRaises(lease.Refused):
                    lease._compare_diagnostic_bracket(observed(), after)

    def test_counter_reset_and_boolean_refuse(self):
        for value in (-1, True, 3):
            after = observed(value, 3)
            with self.assertRaises(lease.Refused):
                lease._compare_diagnostic_bracket(observed(), after)

    def test_truthy_ack_extra_field_and_schema_change_refuse(self):
        for key, value in (("ack", True), ("diagnostic_only", False),
                           ("binary_provenance_verified", True),
                           ("schema", "different"), ("foreign", "data")):
            after = observed(5, 3)
            after[key] = value
            with self.assertRaises(lease.Refused):
                lease._compare_diagnostic_bracket(observed(), after)

    def test_guardian_holds_same_lock_through_second_readback(self):
        with tempfile.TemporaryDirectory(prefix="aegis-b02-bracket-") as tmp:
            root = Path(tmp)
            root.chmod(0o700)
            lock = root / "guard.lock"
            lock.write_bytes(b"")
            lock.chmod(0o600)
            replies = []
            calls = []

            class Client:
                def settimeout(self, value):
                    self.timeout = value

                def getsockopt(self, *_):
                    return struct.pack("3i", os.getpid(), os.getuid(), os.getgid())

                def recv(self, _):
                    calls.append("recv")
                    return (lease.BRACKET_REQUEST, lease.BRACKET_DONE, b"")[len(calls) - 1]

                def sendall(self, payload):
                    replies.append(json.loads(payload))
                    rival = lease._owned_file(lock, os.getuid())
                    try:
                        with mock.patch.object(lease, "LOCK_WAIT_SECONDS", 0.01):
                            with self_assert_raises(lease.Refused):
                                lease._flock_bounded(rival)
                    finally:
                        os.close(rival)

                def close(self):
                    pass

            class Server:
                def accept(self):
                    return Client(), None

            self_assert_raises = self.assertRaises
            guardian = lease.Guardian(lock, root, root / "nft", uid=os.getuid())
            guardian.server = Server()
            with mock.patch.object(lease.socket, "SO_PEERCRED", 17, create=True), \
                 mock.patch.object(lease, "_snapshot", side_effect=(observed(), observed(5, 3))) as snap:
                guardian.serve_one()
            self.assertEqual(snap.call_count, 2)
            self.assertEqual(len(replies), 2)
            self.assertIs(replies[0]["ack"], False)
            self.assertIs(replies[1]["ack"], False)
            self.assertEqual(calls, ["recv", "recv", "recv"])

    def test_missing_completion_refuses_before_second_readback(self):
        with tempfile.TemporaryDirectory(prefix="aegis-b02-bracket-") as tmp:
            root = Path(tmp)
            root.chmod(0o700)
            lock = root / "guard.lock"
            lock.write_bytes(b"")
            lock.chmod(0o600)

            class Client:
                count = 0
                def settimeout(self, _):
                    pass
                def getsockopt(self, *_):
                    return struct.pack("3i", os.getpid(), os.getuid(), os.getgid())
                def recv(self, _):
                    self.count += 1
                    return lease.BRACKET_REQUEST if self.count == 1 else b"BAD\n"
                def sendall(self, _):
                    pass
                def close(self):
                    pass

            class Server:
                def accept(self):
                    return Client(), None

            guardian = lease.Guardian(lock, root, root / "nft", uid=os.getuid())
            guardian.server = Server()
            with mock.patch.object(lease.socket, "SO_PEERCRED", 17, create=True), \
                 mock.patch.object(lease, "_snapshot", return_value=observed()) as snap:
                with self.assertRaises(lease.Refused):
                    guardian.serve_one()
            self.assertEqual(snap.call_count, 1)


if __name__ == "__main__":
    unittest.main()
