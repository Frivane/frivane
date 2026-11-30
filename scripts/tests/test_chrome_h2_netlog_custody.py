"""Sensitive Chrome NetLog reads must use a held bounded private file."""

import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "refresh_chrome_netlog_custody", ROOT / "scripts/refresh-chrome-profile.py")
assert SPEC and SPEC.loader
REFRESH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REFRESH)


class NetlogCustody(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-h2-netlog-test-")
        self.addCleanup(self.temp.cleanup)
        self.private = Path(self.temp.name).resolve() / "fetch"
        self.private.mkdir(mode=0o700)
        self.path = self.private / "netlog.json"
        self.path.write_bytes(b'{"events":[]}')
        self.path.chmod(0o600)

    def test_held_regular_file_reads_exact_bytes(self):
        self.assertEqual(REFRESH.read_private_netlog(self.path), b'{"events":[]}')

    def test_symlink_and_fifo_refuse_without_blocking(self):
        self.path.unlink()
        target = self.private / "secret"
        target.write_bytes(b"private")
        target.chmod(0o600)
        self.path.symlink_to(target)
        with self.assertRaises((OSError, RuntimeError, ValueError)):
            REFRESH.read_private_netlog(self.path)
        self.path.unlink()
        os.mkfifo(self.path, 0o600)
        with self.assertRaises((OSError, RuntimeError, ValueError)):
            REFRESH.read_private_netlog(self.path)

    def test_name_swap_refuses_after_held_read(self):
        original = os.read
        switched = False

        def swap(fd, amount):
            nonlocal switched
            result = original(fd, amount)
            if not switched:
                switched = True
                self.path.rename(self.private / "retained-netlog.json")
                self.path.write_bytes(b'{"events":[1]}')
                self.path.chmod(0o600)
            return result

        with mock.patch.object(REFRESH.os, "read", side_effect=swap):
            with self.assertRaises((OSError, RuntimeError, ValueError)):
                REFRESH.read_private_netlog(self.path)
        self.assertTrue(switched)

    def test_growth_refuses_after_held_read(self):
        original = os.read
        grown = False

        def grow(fd, amount):
            nonlocal grown
            result = original(fd, amount)
            if not grown:
                grown = True
                with self.path.open("ab") as writer:
                    writer.write(b"more")
            return result

        with mock.patch.object(REFRESH.os, "read", side_effect=grow):
            with self.assertRaises((OSError, RuntimeError, ValueError)):
                REFRESH.read_private_netlog(self.path)
        self.assertTrue(grown)

    def test_oversize_and_nonprivate_mode_refuse(self):
        self.path.write_bytes(b"x" * (8 * 1024 * 1024 + 1))
        with self.assertRaises((RuntimeError, ValueError)):
            REFRESH.read_private_netlog(self.path)
        self.path.write_bytes(b"{}")
        self.path.chmod(0o644)
        with self.assertRaises((RuntimeError, ValueError)):
            REFRESH.read_private_netlog(self.path)

    def test_capture_refuses_preexisting_final_symlink_before_actor(self):
        target = Path(self.temp.name).resolve() / "alternate"
        target.mkdir(mode=0o700)
        link = Path(self.temp.name).resolve() / "linked-fetch"
        link.symlink_to(target, target_is_directory=True)
        with mock.patch.object(REFRESH, "make_cert", side_effect=AssertionError("actor reached")):
            with self.assertRaisesRegex(RuntimeError, "private directory path refused"):
                REFRESH.capture_fetch_post("unused", str(link))

    def test_capture_refuses_symlink_ancestor_below_temp_root(self):
        target = Path(self.temp.name).resolve() / "alternate"
        target.mkdir(mode=0o700)
        link = Path(self.temp.name).resolve() / "linked-parent"
        link.symlink_to(target, target_is_directory=True)
        with mock.patch.object(REFRESH, "make_cert", side_effect=AssertionError("actor reached")):
            with self.assertRaisesRegex(RuntimeError, "private directory path refused"):
                REFRESH.capture_fetch_post("unused", str(link / "fetch"))

    def test_capture_accepts_normal_temp_alias_until_actor_setup(self):
        ordinary = Path(self.temp.name) / "ordinary-fetch"
        with mock.patch.object(REFRESH, "make_cert", side_effect=AssertionError("actor setup reached")):
            with self.assertRaisesRegex(AssertionError, "actor setup reached"):
                REFRESH.capture_fetch_post("unused", str(ordinary))

    def test_capture_refuses_nonprivate_existing_tail_ancestor_before_actor(self):
        for mode in (0o777, 0o770, 0o755):
            with self.subTest(mode=oct(mode)):
                parent = Path(self.temp.name).resolve() / f"open-parent-{mode:o}"
                parent.mkdir(mode=0o700)
                parent.chmod(mode)
                with mock.patch.object(REFRESH, "make_cert", side_effect=AssertionError("actor reached")):
                    with self.assertRaisesRegex(RuntimeError, "private directory path refused"):
                        REFRESH.capture_fetch_post("unused", str(parent / "fetch"))


if __name__ == "__main__":
    unittest.main()
