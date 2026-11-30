#!/usr/bin/env python3
"""Invitation registration must not overlap a registry refresh.

The refresh timer is enabled only after the hash (and a device name) is
written. A busy or same-generation refusal is kept as that exact text; any
other child output is not copied and is not retried here.
"""
import contextlib
import importlib.util
import inspect
import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
BUSY = b"Error: device registry transaction busy\nsecret-token"
GENERATION = b"registry rollback or same-generation equivocation rejected\n"
OTHER = b"device id already registered; use rotate-invite explicitly\n"
GENERIC = "hash-only registration failed; matching server required"
TIMER = "aegis-own-registry-refresh.timer"


def installer():
    spec = importlib.util.spec_from_file_location(
        "invite_race", ROOT / "aegis-provision/installer/install-own-server.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class InviteRace(unittest.TestCase):
    def test_registry_busy_is_kept_verbatim_and_not_retried_here(self):
        module = installer()
        calls = {"n": 0}

        def run(*_args, **_kwargs):
            calls["n"] += 1
            return subprocess.CompletedProcess(["bin"], 1, b"", BUSY)

        with patch.object(module.subprocess, "run", side_effect=run), patch.object(
            module, "publish_service_files"
        ), patch.object(module, "progress"):
            with self.assertRaises(module.Fail) as raised:
                module.issue_invite("hello-qa", "ab" * 32)
        self.assertEqual(raised.exception.code, "invite")
        self.assertEqual(raised.exception.detail, "device registry transaction busy")
        self.assertNotIn("secret-token", raised.exception.detail)
        self.assertEqual(calls["n"], 1)

    def test_generation_conflict_is_kept_and_other_errors_are_not(self):
        module = installer()

        def refuse(stderr):
            with patch.object(
                module.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(["bin"], 1, b"", stderr),
            ), patch.object(module, "publish_service_files"), patch.object(module, "progress"):
                with self.assertRaises(module.Fail) as raised:
                    module.issue_invite("hello-qa", "ab" * 32)
            return raised.exception

        generation = refuse(GENERATION)
        self.assertEqual(
            generation.detail,
            "registry rollback or same-generation equivocation rejected",
        )
        other = refuse(OTHER)
        self.assertEqual(other.detail, GENERIC)
        self.assertNotIn("rotate-invite", other.detail)

    def test_start_units_does_not_enable_the_refresh_timer(self):
        module = installer()
        seen = []

        def spawn(argv, **_kwargs):
            seen.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, b"active\n", b"")

        with patch.object(module, "arm"), patch.object(module, "progress"):
            module.start_units(restart=False, spawn=spawn)
        self.assertTrue(seen)
        self.assertFalse(any(TIMER in arg for argv in seen for arg in argv))
        self.assertNotIn(TIMER, inspect.getsource(module.start_units))

    def test_refresh_timer_starts_after_the_hash_and_the_name(self):
        module = installer()
        source = inspect.getsource(module.commit_reuse)
        invite_at = source.find("issue_invite(")
        name_at = source.find("name-device")
        timer_at = source.find(TIMER)
        self.assertGreaterEqual(invite_at, 0)
        self.assertLess(invite_at, name_at)
        self.assertLess(name_at, timer_at)

    def test_deferred_reuse_does_not_start_the_refresh_timer(self):
        module = installer()
        seen = []

        def spawn(argv, **_kwargs):
            seen.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, b"", b"")

        def record_run(argv, timeout=60, rollback=True, detail=""):
            seen.append(list(argv))
            return b""

        with tempfile.TemporaryDirectory(prefix="invite-race-") as directory:
            root = Path(directory)
            (root / "state").write_text("{}")
            (root / "bundle.json").write_text("{}")
            (root / "ca.pem").write_text("fixture")
            with patch.object(module, "STATE", root / "state"), patch.object(
                module, "ROOT", root
            ), patch.object(module, "BUNDLE", root), patch.object(module, "ETC", root), patch.object(
                module, "load_journal", return_value=None
            ), patch.object(module, "run", side_effect=record_run), patch.object(
                module, "wait_for_authority"
            ), patch.object(module.subprocess, "run", side_effect=spawn), contextlib.redirect_stdout(
                io.StringIO()
            ):
                module.commit_reuse(
                    {
                        "device_id": "hello-qa",
                        "invitation_sha256": "ab" * 32,
                        "defer_invitation": True,
                    }
                )
        self.assertFalse(any(TIMER in arg for argv in seen for arg in argv))

    def test_issued_reuse_enables_the_refresh_timer_after_registration(self):
        module = installer()
        seen = []

        def spawn(argv, **_kwargs):
            seen.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, b"hash-only invitation registered\n", b"")

        noted = []

        def record_run(argv, timeout=60, rollback=True, detail=""):
            seen.append(list(argv))
            if TIMER in argv:
                noted.append((rollback, detail))
            return b""

        with tempfile.TemporaryDirectory(prefix="invite-race-") as directory:
            root = Path(directory)
            (root / "state").write_text('{"enroll_port": 0}')
            (root / "bundle.json").write_text("{}")
            (root / "ca.pem").write_text("fixture")
            with patch.object(module, "STATE", root / "state"), patch.object(
                module, "ROOT", root
            ), patch.object(module, "BUNDLE", root), patch.object(module, "ETC", root), patch.object(
                module, "load_journal", return_value=None
            ), patch.object(module, "run", side_effect=record_run), patch.object(
                module, "wait_for_authority"
            ), patch.object(module, "publish_service_files"), patch.object(
                module, "progress"
            ), patch.object(module.subprocess, "run", side_effect=spawn), contextlib.redirect_stdout(
                io.StringIO()
            ):
                module.commit_reuse(
                    {"device_id": "hello-qa", "invitation_sha256": "cd" * 32}
                )
        registration = next(argv for argv in seen if "register-invite-hash" in argv)
        timer = next(argv for argv in seen if TIMER in argv)
        self.assertLess(seen.index(registration), seen.index(timer))
        self.assertEqual(timer[:4], ["systemctl", "enable", "--now", "--"])
        self.assertEqual(
            noted,
            [(False, "device policy expires in one hour without the registry refresh timer")],
        )

    def test_registry_timer_failure_keeps_the_hash_and_names_the_hour(self):
        module = installer()
        seen = []
        hour = "device policy expires in one hour without the registry refresh timer"

        def spawn(argv, **_kwargs):
            seen.append(list(argv))
            code = 1 if TIMER in argv and "--now" in argv else 0
            return subprocess.CompletedProcess(argv, code, b"hash-only invitation registered\n", b"")

        with tempfile.TemporaryDirectory(prefix="invite-race-") as directory:
            root = Path(directory)
            (root / "state").write_text('{"enroll_port": 0}')
            (root / "bundle.json").write_text("{}")
            (root / "ca.pem").write_text("fixture")
            with patch.object(module, "STATE", root / "state"), patch.object(
                module, "ROOT", root
            ), patch.object(module, "BUNDLE", root), patch.object(module, "ETC", root), patch.object(
                module, "load_journal", return_value=None
            ), patch.object(module, "wait_for_authority"), patch.object(
                module, "publish_service_files"
            ), patch.object(module, "progress"), patch.object(
                module.subprocess, "run", side_effect=spawn
            ), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(module.Fail) as raised:
                    module.commit_reuse(
                        {"device_id": "hello-qa", "invitation_sha256": "cd" * 32}
                    )
        self.assertEqual(raised.exception.code, "command_failed")
        self.assertEqual(raised.exception.detail, hour)
        self.assertFalse(raised.exception.rollback)
        self.assertTrue(any("register-invite-hash" in argv for argv in seen))
        self.assertFalse(any("cancel-selected-enrollment" in argv for argv in seen))
        self.assertNotIn("secret-token", raised.exception.detail)

    def test_a_different_command_failure_is_not_the_timer_warning(self):
        module = installer()

        def spawn(argv, **_kwargs):
            code = 1 if argv[:3] == ["systemctl", "start", "aegis-own-relay.service"] else 0
            return subprocess.CompletedProcess(argv, code, b"", b"secret-token")

        with tempfile.TemporaryDirectory(prefix="invite-race-") as directory:
            root = Path(directory)
            (root / "state").write_text('{"enroll_port": 0}')
            with patch.object(module, "STATE", root / "state"), patch.object(
                module, "load_journal", return_value=None
            ), patch.object(module.subprocess, "run", side_effect=spawn):
                with self.assertRaises(module.Fail) as raised:
                    module.commit_reuse({"device_id": "hello-qa", "invitation_sha256": "ab" * 32})
        self.assertEqual(raised.exception.detail, "child exit 1")
        self.assertNotIn("one hour", raised.exception.detail)
        self.assertNotIn("secret-token", raised.exception.detail)


if __name__ == "__main__":
    unittest.main()
