"""Inert regression for the guard helper's intentional flock handoff gap."""
import fcntl
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

import guard_policy_lease as lease


SOURCE = Path(__file__).resolve().parents[2] / "aegis-device-egress-guard.sh"


def require_shell_marker_order(source: str) -> None:
    body = source.split("recover_native() {", 1)[1].split("\ncase \"$ACTION\" in", 1)[0]
    first, second = body.split('  # ExecStopPost must be able', 1)
    armed0_check = first.index('lease_split_check_if_present')
    armed0_delete = first.index('nft delete table inet "$TABLE"')
    armed0_clear = first.index('lease_split_clear_if_present')
    before = second.index('lease_split_mark')
    unlock = second.index('flock -u 9')
    relock = second.index('lock_guard || fail')
    verify = second.index('lease_split_exact', relock)
    final_delete = second.index('nft delete table inet "$TABLE"', relock)
    clear = second.index('lease_split_clear_if_present', relock)
    if not (armed0_check < armed0_delete < armed0_clear and
            before < unlock < relock < verify < final_delete < clear):
        raise ValueError("lease-split marker ordering lost")


def run_shell_marker(marker: Path, action: str, fail_read=False) -> subprocess.CompletedProcess:
    source = SOURCE.read_text()
    helpers = source.split('lease_split_present() {', 1)[1].split('open_guard_lock() {', 1)[0]
    helpers = 'lease_split_present() {' + helpers
    harness = '''
set -euo pipefail
fail() { exit 97; }
aegis_root_read() { [[ "${FAKE_READ_FAIL:-0}" != 1 && ! -L "$1" ]] || return 1; cat -- "$1"; }
aegis_root_write() { [[ ! -L "$1" ]] || return 1; cat > "$1"; }
aegis_root_remove() { [[ ! -L "$1" ]] || return 1; rm -- "$1"; }
''' + helpers + '''
case "$ACTION" in
  mark) lease_split_mark;;
  armed0) lease_split_check_if_present; lease_split_clear_if_present;;
  armed1) lease_split_mark; lease_split_exact; lease_split_clear_if_present;;
  *) exit 98;;
esac
'''
    return subprocess.run(['bash', '-c', harness], env={**os.environ,
        'LEASE_SPLIT_MARKER': str(marker), 'ACTION': action,
        'FAKE_READ_FAIL': '1' if fail_read else '0'},
        capture_output=True, timeout=3, check=False)


class SplitTest(unittest.TestCase):
    def test_production_shell_orders_durable_marker_before_unlock(self):
        require_shell_marker_order(SOURCE.read_text())

    def test_mutated_shell_releasing_before_marker_is_rejected(self):
        original = SOURCE.read_text()
        marker = "    lease_split_mark\n"
        self.assertIn(marker, original)
        body = original.replace(marker, "", 1).replace(
            "  flock -u 9 || fail 'cannot release lifecycle lock'\n",
            "  flock -u 9 || fail 'cannot release lifecycle lock'\n" + marker, 1)
        with self.assertRaises(ValueError):
            require_shell_marker_order(body)

    def test_both_armed_paths_reject_unknown_without_overwrite_or_clear(self):
        with tempfile.TemporaryDirectory(prefix="aegis-b02-marker-") as tmp:
            marker = Path(tmp) / 'split'
            for invalid in (b'foreign\n', b'', b'capture-recovery-in-progress-v1',
                            b'capture-recovery-in-progress-v1\n\n'):
                marker.write_bytes(invalid)
                original = marker.stat()
                for action in ('armed0', 'armed1'):
                    result = run_shell_marker(marker, action)
                    self.assertEqual(result.returncode, 97, (action, invalid, result.stderr))
                    self.assertEqual(marker.read_bytes(), invalid)
                    self.assertEqual(marker.stat().st_ino, original.st_ino)

    def test_exact_retry_preserves_inode_then_both_paths_clear(self):
        with tempfile.TemporaryDirectory(prefix="aegis-b02-marker-") as tmp:
            marker = Path(tmp) / 'split'
            self.assertEqual(run_shell_marker(marker, 'mark').returncode, 0)
            inode = marker.stat().st_ino
            self.assertEqual(run_shell_marker(marker, 'mark').returncode, 0)
            self.assertEqual(marker.stat().st_ino, inode)
            self.assertEqual(marker.read_bytes(), b'capture-recovery-in-progress-v1\n')
            self.assertEqual(run_shell_marker(marker, 'armed0').returncode, 0)
            self.assertFalse(marker.exists())
            self.assertEqual(run_shell_marker(marker, 'armed1').returncode, 0)
            self.assertFalse(marker.exists())

    def test_symlink_and_unreadable_marker_stay_sticky(self):
        with tempfile.TemporaryDirectory(prefix="aegis-b02-marker-") as tmp:
            root = Path(tmp)
            marker = root / 'split'
            victim = root / 'victim'
            victim.write_bytes(b'capture-recovery-in-progress-v1\n')
            marker.symlink_to(victim)
            for action in ('armed0', 'armed1'):
                self.assertEqual(run_shell_marker(marker, action).returncode, 97)
                self.assertTrue(marker.is_symlink())
                self.assertEqual(victim.read_bytes(), b'capture-recovery-in-progress-v1\n')
            marker.unlink()
            marker.write_bytes(b'capture-recovery-in-progress-v1\n')
            for action in ('armed0', 'armed1'):
                self.assertEqual(run_shell_marker(marker, action, fail_read=True).returncode, 97)
                self.assertTrue(marker.exists())

    def test_original_unlock_window_is_observable_but_marker_refuses(self):
        with tempfile.TemporaryDirectory(prefix="aegis-b02-split-") as tmp:
            root = Path(tmp)
            root.chmod(0o700)
            path = root / "device-guard.conf.lock"
            path.write_bytes(b"")
            path.chmod(0o600)
            marker = root / "device-guard.conf.auto-lease-split"
            initial = lease._owned_file(path, os.getuid())
            lease._flock_bounded(initial)
            cleanup_active = threading.Event()
            cleanup_done = threading.Event()
            def recovery_gap():
                marker.write_text("capture-recovery-in-progress-v1\n")
                marker.chmod(0o600)
                os.close(initial)  # original recovery now releases the flock
                cleanup_active.set()
                cleanup_done.wait(1)
            worker = threading.Thread(target=recovery_gap)
            worker.start()
            self.assertTrue(cleanup_active.wait(1))
            rival = lease._owned_file(path, os.getuid())
            try:
                lease._flock_bounded(rival)  # the dangerous gap is real
                with self.assertRaises(lease.Refused):
                    lease._require_no_split_marker(path, os.getuid())
            finally:
                os.close(rival)
                cleanup_done.set()
                worker.join(timeout=1)
            self.assertFalse(worker.is_alive())

    def test_bracket_refuses_marker_before_first_snapshot(self):
        with tempfile.TemporaryDirectory(prefix="aegis-b02-split-") as tmp:
            root = Path(tmp)
            root.chmod(0o700)
            path = root / "device-guard.conf.lock"
            path.write_bytes(b"")
            path.chmod(0o600)
            marker = root / "device-guard.conf.auto-lease-split"
            marker.write_bytes(b"uncertain")
            marker.chmod(0o600)
            class Client:
                def settimeout(self, _): pass
                def getsockopt(self, *_):
                    return struct.pack("3i", os.getpid(), os.getuid(), os.getgid())
                def recv(self, _): return lease.BRACKET_REQUEST
                def close(self): pass
            class Server:
                def accept(self): return Client(), None
            guardian = lease.Guardian(path, root, root / "nft", uid=os.getuid())
            guardian.server = Server()
            with mock.patch.object(lease.socket, "SO_PEERCRED", 17, create=True), \
                 mock.patch.object(lease, "_snapshot") as snapshot:
                with self.assertRaises(lease.Refused):
                    guardian.serve_one()
            snapshot.assert_not_called()

    def test_symlink_or_unknown_marker_bytes_also_refuse(self):
        with tempfile.TemporaryDirectory(prefix="aegis-b02-split-") as tmp:
            root = Path(tmp)
            root.chmod(0o700)
            path = root / "device-guard.conf.lock"
            path.write_bytes(b"")
            path.chmod(0o600)
            marker = root / "device-guard.conf.auto-lease-split"
            lease._require_no_split_marker(path, os.getuid())
            marker.symlink_to(path)
            with self.assertRaises(lease.Refused):
                lease._require_no_split_marker(path, os.getuid())
            marker.unlink()
            marker.write_bytes(b"foreign")
            with self.assertRaises(lease.Refused):
                lease._require_no_split_marker(path, os.getuid())


if __name__ == "__main__":
    unittest.main()
