#!/usr/bin/env python3
"""Typed retirement of an exact unjournaled emergency deny, and exact write temps.

The assertions describe the repaired behaviour. On the previous controller an
exact emergency table without a journal raises "lacks an owned journal", and
any extra identity or drop-in name, including a random ".b14-*" temp, refuses.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


SOURCE = Path(__file__).parent / "lib/aegis_gateway_control.py"
SPEC = importlib.util.spec_from_file_location("aegis_gateway_control", SOURCE)
gw = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gw)


REQUIRED = {".lock", "identity.json", "device.key", "device.pem",
            "bundle-profile.sha256"}


class ExactEmergencyAdopt(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_matching_unjournaled_table_is_bound_then_retired(self):
        cfg = {"status": "closed", "lan": []}
        state_raw = b'{"status":"closed"}\n'
        digest = hashlib.sha256(state_raw).hexdigest()
        intent = self.root / "emergency.json"
        events = []
        gone = {"table": False}

        def table_exists(_name=gw.TABLE):
            return not gone["table"]

        def write(path, row):
            Path(path).write_text(json.dumps(row))
            events.append(("journal", row["status"], row.get("state_sha256")))

        def kernel(*args, **_kwargs):
            self.assertEqual(args, ("nft", "delete", "table", "inet", gw.EMERGENCY))
            gone["table"] = True
            events.append("delete")

        with mock.patch.object(gw, "EMERGENCY_INTENT", intent), \
             mock.patch.object(gw, "table_exists", side_effect=table_exists), \
             mock.patch.object(gw, "emergency_policy_pair",
                               side_effect=lambda _cfg: events.append("proof")), \
             mock.patch.object(gw, "closed_policy_pair",
                               side_effect=lambda _cfg, **_kw: events.append("closed")), \
             mock.patch.object(gw, "emergency_intent",
                               side_effect=lambda _cfg, status, *, state_digest=None, nonce=None: {
                                   "status": status, "state_sha256": state_digest}), \
             mock.patch.object(gw, "write_state", side_effect=write), \
             mock.patch.object(gw, "read_emergency_intent",
                               side_effect=lambda _cfg: json.loads(intent.read_text())), \
             mock.patch.object(gw, "run", side_effect=kernel), \
             mock.patch.object(gw, "archive_emergency_intent",
                               side_effect=lambda tag: events.append(("archive", tag))):
            gw.retire_emergency(cfg, state_raw=state_raw)
        self.assertEqual(events[0], "proof")
        self.assertEqual(events[1], ("journal", "ready", digest))
        self.assertLess(events.index(("journal", "ready", digest)), events.index("delete"))
        self.assertEqual(events[-1], ("archive", "retired"))

    def test_mismatched_table_is_kept_and_not_journaled(self):
        cfg = {"status": "closed", "lan": []}
        intent = self.root / "emergency.json"
        deleted = []

        def pair(_cfg):
            raise gw.Refused("emergency kernel snapshots changed")

        with mock.patch.object(gw, "EMERGENCY_INTENT", intent), \
             mock.patch.object(gw, "table_exists", return_value=True), \
             mock.patch.object(gw, "emergency_policy_pair", side_effect=pair), \
             mock.patch.object(gw, "write_state") as journal, \
             mock.patch.object(gw, "run", side_effect=lambda *args, **_kw: deleted.append(args)):
            with self.assertRaisesRegex(gw.Refused, "snapshots changed"):
                gw.retire_emergency(cfg, state_raw=b'{"status":"closed"}\n')
        self.assertFalse(intent.exists())
        journal.assert_not_called()
        self.assertEqual(deleted, [])

    def test_unjournaled_table_without_state_bytes_still_refuses(self):
        cfg = {"status": "closed", "lan": []}
        intent = self.root / "emergency.json"
        with mock.patch.object(gw, "EMERGENCY_INTENT", intent), \
             mock.patch.object(gw, "table_exists", return_value=True), \
             mock.patch.object(gw, "emergency_policy_pair") as proof, \
             mock.patch.object(gw, "run") as kernel:
            with self.assertRaisesRegex(gw.Refused, "lacks an owned journal"):
                gw.retire_emergency(cfg)
        proof.assert_not_called()
        kernel.assert_not_called()
        self.assertFalse(intent.exists())

    def test_opt_out_binds_retirement_to_the_post_close_bytes(self):
        state = self.root / "gateway-state.json"
        state.write_bytes(b'{"status":"closed"}\n')
        closed = b'{"status": "closed", "lan": []}\n'
        seen = {}

        def retire(cfg, *, state_raw=None):
            seen["status"] = cfg["status"]
            seen["raw"] = state_raw

        with mock.patch.object(gw, "table_exists", return_value=True), \
             mock.patch.object(gw, "EMERGENCY_INTENT", self.root / "no-emergency.json"), \
             mock.patch.object(gw, "CLIENT_STAGE", self.root / "no-client-stage"), \
             mock.patch.object(gw, "IDENTITY_STAGE", self.root / "no-identity-stage"), \
             mock.patch.object(gw, "close"), \
             mock.patch.object(gw, "read_root_file", return_value=closed), \
             mock.patch.object(gw, "retire_emergency", side_effect=retire), \
             mock.patch.object(gw, "dedicated_client_baseline"), \
             mock.patch.object(gw, "verify_owned_policy"), \
             mock.patch.object(gw, "archive_private_view"), \
             mock.patch.object(gw, "delete_owned_tables"), \
             mock.patch.object(gw, "finalize_private_view_archive"):
            gw.opt_out(state)
        self.assertEqual(seen["status"], "closed")
        self.assertEqual(seen["raw"], closed)


class ExactWriteTemp(unittest.TestCase):
    def test_identity_roster_tolerates_only_the_exact_pin_temp(self):
        roster = gw.identity_roster_names(set(REQUIRED))
        self.assertEqual(roster, sorted(REQUIRED))
        with_temp = set(REQUIRED)
        with_temp.add(gw.IDENTITY_PROFILE_TEMP)
        self.assertEqual(gw.identity_roster_names(with_temp), sorted(REQUIRED))
        for extra in (".b14-identity-" + "a" * 24,
                      ".b14-client-sandbox",
                      "bundle-profile.sha256.b14-other",
                      "notes"):
            foreign = set(REQUIRED)
            foreign.add(extra)
            with self.subTest(extra=extra):
                with self.assertRaisesRegex(gw.Refused, "foreign entries"):
                    gw.identity_roster_names(foreign)
        missing = set(REQUIRED)
        missing.remove("device.key")
        missing.add(gw.IDENTITY_PROFILE_TEMP)
        with self.assertRaisesRegex(gw.Refused, "foreign entries"):
            gw.identity_roster_names(missing)

    def test_reclaim_removes_only_the_exact_dropin_temp(self):
        parent = self.root()
        exact = parent / gw.CLIENT_SANDBOX_TEMP
        exact.write_bytes(b"partial")
        os.chmod(exact, 0o600)
        gw.reclaim_exact_write_temps(
            parent, frozenset({gw.CLIENT_SANDBOX_TEMP, gw.CLIENT_COMMAND_TEMP}),
            owner=os.getuid(), reason="foreign", refuse_foreign=True)
        self.assertFalse(exact.exists())
        foreign = parent / (".b14-client-" + "ab" * 12)
        foreign.write_bytes(b"x")
        os.chmod(foreign, 0o600)
        with self.assertRaisesRegex(gw.Refused, "foreign"):
            gw.reclaim_exact_write_temps(
                parent, frozenset({gw.CLIENT_SANDBOX_TEMP, gw.CLIENT_COMMAND_TEMP}),
                owner=os.getuid(), reason="foreign", refuse_foreign=True)
        self.assertTrue(foreign.is_file())

    def test_wrong_mode_exact_temp_is_not_deleted(self):
        parent = self.root()
        exact = parent / gw.IDENTITY_DROPIN_TEMP
        exact.write_bytes(b"partial")
        os.chmod(exact, 0o644)
        with self.assertRaises(gw.Refused):
            gw.reclaim_exact_write_temps(
                parent, frozenset({gw.IDENTITY_DROPIN_TEMP}),
                owner=os.getuid(), reason="custody", refuse_foreign=True)
        self.assertTrue(exact.is_file())

    def root(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        path = Path(temporary.name) / "dropin"
        path.mkdir()
        return path


if __name__ == "__main__":
    unittest.main()
