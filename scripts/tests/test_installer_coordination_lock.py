"""Verify reports the shared boot lock without replacing its inode."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from private_uninstall_fixture import private_uninstall


def run_verify(root):
    # The same bytes from a private copy (see private_uninstall_fixture).
    script = private_uninstall()
    done = subprocess.run(["bash", str(script), "verify"], text=True, capture_output=True,
                          env={**os.environ, "AEGIS_UNINSTALL_FAKE_ROOT": str(root)}, timeout=30)
    return done.returncode, done.stdout + done.stderr


@unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0,
                     "requires the production root-owned Linux lock")
class InstallerCoordinationLock(unittest.TestCase):
    def test_verify_preserves_held_and_idle_lock_and_refuses_foreign_metadata(self):
        import fcntl

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock = root / "run/aegis-auto-install.lock"
            lock.parent.mkdir()
            lock.touch(mode=0o600)
            inode = lock.stat().st_ino
            with lock.open("rb") as holder:
                fcntl.flock(holder, fcntl.LOCK_EX)
                for held in (True, False):
                    if not held:
                        fcntl.flock(holder, fcntl.LOCK_UN)
                    rc, output = run_verify(root)
                    self.assertEqual(rc, 0, output)
                    self.assertIn("retained_state=coordination-lock", output)
                    self.assertEqual(lock.stat().st_ino, inode)
                    if held:
                        with lock.open("rb") as waiter, self.assertRaises(BlockingIOError):
                            fcntl.flock(waiter, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.chown(lock, 65534, 65534)
            rc, output = run_verify(root)
            self.assertEqual(rc, 1, output)
            self.assertIn("reason=unexpected-lock-metadata", output)
            self.assertEqual(lock.stat().st_ino, inode)


@unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0,
                     "requires Linux OFD locks and production root ownership")
class DebianReinstallLocks(unittest.TestCase):
    def test_dpkg_writer_conflicts_with_installers_open_descriptions(self):
        import fcntl
        import importlib.util
        from unittest import mock

        source = Path(__file__).resolve().parents[1] / "lib/aegis_installer_auto_v2.py"
        spec = importlib.util.spec_from_file_location("socks_reinstall_lock_test", source)
        coordinator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(coordinator)
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            files = [parent / name for name in ("lock-frontend", "lock")]
            for path in files:
                path.touch(mode=0o640)
            for busy in files:
                with self.subTest(busy=busy.name), files[0].open("rb") as frontend, files[1].open("rb") as db:
                    with mock.patch.object(coordinator, "directory", side_effect=lambda path: os.open(parent, os.O_RDONLY)):
                        # POSIX locks conflict with OFD locks even in this process.
                        with busy.open("r+b") as writer:
                            fcntl.lockf(writer, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            with self.assertRaises(BlockingIOError):
                                coordinator.lock_socks_package(frontend.fileno(), db.fileno())
                        coordinator.lock_socks_package(frontend.fileno(), db.fileno())
                        with busy.open("r+b") as writer, self.assertRaises(BlockingIOError):
                            fcntl.lockf(writer, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with busy.open("r+b") as writer:
                    fcntl.lockf(writer, fcntl.LOCK_EX | fcntl.LOCK_NB)


class InstallLockPreflightDispatch(unittest.TestCase):
    """The real shell helper runs optional dpkg admission before opening its lock."""

    def run_helper(self, status):
        import re

        source = (Path(__file__).resolve().parents[2] / "install.sh").read_text()
        helper = re.search(r"^stage_auto_install_lock_acquire\(\) \{\n.*?^\}",
                           source, re.M | re.S)[0]
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            lock, trace = parent / "install.lock", parent / "trace"
            coordinator = parent / "coordinator.py"
            coordinator.write_text(
                "from pathlib import Path\n"
                "def main(argv):\n"
                "    assert argv == ['lock-socks-package', '--frontend-fd', '10', '--database-fd', '11']\n"
                f"    assert not Path({str(lock)!r}).exists()\n"
                f"    Path({str(trace)!r}).write_text('dpkg-before-install')\n"
                f"    return {status}\n")
            # Only paths and fixture ownership change; dispatch and both checks
            # remain the actual helper. No production lock is opened.
            helper = helper.replace("/run/aegis-auto-install.lock", str(lock))
            helper = helper.replace("st_uid==0", f"st_uid=={os.geteuid()}")
            helper = helper.replace("st_gid==0", f"st_gid=={os.getegid()}")
            call = 'stage_auto_install_lock_acquire "$1" lock-socks-package --frontend-fd 10 --database-fd 11'
            done = subprocess.run(["bash", "-c", helper + "\n" + call,
                                   "fixture", str(coordinator)], capture_output=True,
                                  text=True, timeout=10)
            self.assertEqual(trace.read_text(), "dpkg-before-install")
            self.assertEqual(lock.exists(), status == 0, done.stderr)
            if status == 0:
                self.assertEqual(done.returncode, 0, done.stderr)
                inode = lock.stat().st_ino
                # Ordinary callers still use the same helper without importing
                # a coordinator and preserve the existing lock inode.
                ordinary = subprocess.run(["bash", "-c", helper + "\nstage_auto_install_lock_acquire"],
                                          capture_output=True, text=True, timeout=10)
                self.assertEqual(ordinary.returncode, 0, ordinary.stderr)
                self.assertEqual(lock.stat().st_ino, inode)
            else:
                self.assertNotEqual(done.returncode, 0, done.stderr)

    def test_dpkg_admission_precedes_install_lock(self):
        self.run_helper(0)

    def test_dpkg_refusal_does_not_open_install_lock(self):
        self.run_helper(37)
