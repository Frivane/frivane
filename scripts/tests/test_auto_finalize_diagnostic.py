"""Closed finalize trace coordinates (CHG-2026-11-15-AUTOFIN-DIAG); no host actions."""
import importlib.util
import json
import os
from pathlib import Path
import re
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "scripts/lib/aegis_installer_auto_v2.py"
TRACE = ROOT / "aegis-client/src/profile_auto_transaction.rs"
SPEC = importlib.util.spec_from_file_location("aegis_finalize_diagnostic_test", SOURCE)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def rust_list(name):
    """One plain Rust `&[&str]` literal, read from the committed source."""
    text = TRACE.read_text(encoding="utf-8")
    body = re.findall(r"pub\(crate\) const %s: &\[&str\] = &\[(.*?)\];" % name, text, re.S)
    if len(body) != 1:
        raise AssertionError("one Rust %s literal required" % name)
    items = re.findall(r'"([a-z0-9_]+)",', body[0])
    if re.sub(r'\s|"[a-z0-9_]+",', "", body[0]):
        raise AssertionError("Rust %s literal is not a plain list" % name)
    return items


class Worker:
    def __init__(self):
        self.stdin = mock.Mock()

    def poll(self):
        return None


PRIMARY = {"finalize_step": "active_observe", "finalize_check": "policy_namespace",
           "failure_id": "0123456789abcdef"}


class FinalizeDiagnosticTests(unittest.TestCase):
    def failure(self, response, words=("finalize",)):
        with mock.patch.object(MODULE, "fixed_lines",
                               return_value=json.dumps(response).encode() + b"\n"):
            with self.assertRaises(MODULE.Refused) as caught:
                MODULE.worker_phase(Worker(), list(words), time.monotonic())
        return caught.exception

    def record(self, phase, error):
        with tempfile.TemporaryDirectory() as temporary:
            held = lambda: os.open(temporary, os.O_RDONLY | os.O_DIRECTORY)
            with mock.patch.object(MODULE, "control_directory", side_effect=held):
                MODULE.record_failure({"phase": phase}, error)
            files = list(Path(temporary).glob("failure-*.json"))
            self.assertEqual(len(files), 1)
            raw = files[0].read_bytes()
        self.assertLessEqual(len(raw), 512)
        return json.loads(raw)

    def test_rust_and_python_lists_are_identical(self):
        steps = rust_list("FINALIZE_STEPS")
        checks = rust_list("FINALIZE_CHECKS")
        self.assertEqual(len(steps), len(set(steps)))
        self.assertEqual(len(checks), len(set(checks)))
        self.assertEqual(set(steps), MODULE.FINALIZE_STEPS)
        self.assertEqual(set(checks), MODULE.FINALIZE_CHECKS)

    def test_typed_finalize_refusal_reaches_failure_receipt(self):
        for reason in ("phase_refused", "native_recovery_required"):
            error = self.failure({"status": "error", "reason": reason, **PRIMARY})
            self.assertEqual(error.finalize_primary, PRIMARY)
            value = self.record("finalize", error)
            self.assertEqual(set(value), {"schema", "phase", "reason", "worker_exit",
                                          "remaining_ms", *MODULE.FINALIZE_FIELDS})
            self.assertEqual({key: value[key] for key in MODULE.FINALIZE_FIELDS}, PRIMARY)

    def test_longest_coordinates_fit_the_receipt_bound(self):
        error = MODULE.Refused()
        error.finalize_primary = {
            "finalize_step": max(MODULE.FINALIZE_STEPS, key=len),
            "finalize_check": max(MODULE.FINALIZE_CHECKS, key=len),
            "failure_id": "f" * 16}
        value = self.record("finalize", error)
        self.assertEqual(value["finalize_check"], max(MODULE.FINALIZE_CHECKS, key=len))

    def test_untyped_and_foreign_coordinates_refuse_closed(self):
        plain = self.failure({"status": "error", "reason": "phase_refused"})
        self.assertFalse(hasattr(plain, "finalize_primary"))
        self.assertNotIn("finalize_step", self.record("finalize", plain))
        for bad in ({**PRIMARY, "finalize_step": "PRIVATE_SENTINEL"},
                    {**PRIMARY, "finalize_check": "PRIVATE_SENTINEL"},
                    {**PRIMARY, "failure_id": "PRIVATE_SENTINEL"},
                    {**PRIMARY, "failure_id": "0123456789ABCDEF"},
                    {key: PRIMARY[key] for key in ("finalize_step", "finalize_check")},
                    {**PRIMARY, "extra": "PRIVATE_SENTINEL"}):
            with self.subTest(bad=bad):
                error = self.failure({"status": "error", "reason": "phase_refused", **bad})
                self.assertFalse(hasattr(error, "finalize_primary"))
        # Only the finalize command may carry finalize coordinates.
        error = self.failure({"status": "error", "reason": "phase_refused", **PRIMARY},
                             words=("begin-capture",))
        self.assertFalse(hasattr(error, "finalize_primary"))
        typed = MODULE.Refused()
        typed.finalize_primary = dict(PRIMARY)
        with self.assertRaises(MODULE.Refused):
            self.record("begin_capture", typed)


if __name__ == "__main__":
    unittest.main()
