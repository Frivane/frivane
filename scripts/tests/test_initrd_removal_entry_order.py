"""Real wrapper entries must reach boot inverse before guard recovery."""
import unittest
from unittest import mock
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import test_installer_removal_fail_closed as existing


class BusyPackageDatabase(unittest.TestCase):
    def test_a_held_dpkg_lock_refuses_before_the_guard_and_after_the_inverse(self):
        text = (Path(__file__).resolve().parents[1] / 'lib/aegis-ubuntu-manual-purge.sh').read_text()
        body = text[text.index('package_database_idle() {'):]
        idle = body[:body.index('\n}\n') + 3]
        purge = text[text.index('purge_via_apt() {'):]
        purge = purge[:purge.index('\n}\n')]
        order = [line.strip() for line in purge.splitlines() if line.strip()]
        self.assertEqual(order[2], 'package_database_idle || return 1')
        self.assertEqual(order[order.index('package_boot_policy_end || return 1') + 1],
                         'package_database_idle || return 1')
        for held, status in (('/var/lib/dpkg/lock', 1), ('/var/lib/dpkg/lock-frontend', 1),
                             ('/var/lib/dpkg/lock-frontend.old', 0), ('', 0), ('failed', 1)):
            run = subprocess.run(['bash', '-c', 'lslocks() { printf "%s\\n" /run/x "$HELD"; return "$RC"; }\n' + idle +
                                  'package_database_idle'],
                                 env=dict(os.environ, HELD=held, RC=str(int(held == 'failed'))),
                                 capture_output=True, text=True, check=False)
            self.assertEqual(run.returncode, status, held)
            self.assertEqual('protection is kept' in run.stderr, bool(status))


class ResidueBeforeDisarm(unittest.TestCase):
    def test_boot_residue_after_the_inverse_refuses_inside_the_boot_step(self):
        with tempfile.TemporaryDirectory() as directory:
            hook, _ = existing.generated_hook(Path(directory), 'prerm')
            order = []
            hook['_retained_boot_helper_ok'] = lambda: True
            hook['subprocess'] = mock.Mock(PIPE=-1, DEVNULL=-3, run=mock.Mock(
                side_effect=lambda *a, **k: order.append('inverse') or mock.Mock(returncode=0)))

            def owner():
                order.append('residue')
                raise ValueError('policy files remain')
            hook['boot_policy_owner'] = owner
            with self.assertRaisesRegex(ValueError, 'policy files remain'):
                hook['uninstall_boot_policy']({'owner': True})
            self.assertEqual(order, ['inverse', 'residue'])


@unittest.skipUnless(sys.platform == 'linux', 'Linux inherited flock')
class IdentityJournalInstallLock(unittest.TestCase):
    def test_both_journal_routes_keep_the_original_install_ofd(self):
        import fcntl
        helper = Path(__file__).resolve().parents[1] / 'purge-installed-aegis.sh'
        program = helper.read_text().split("<<'PY_IDENTITY_JOURNAL'\n", 1)[1].split(
            '\nPY_IDENTITY_JOURNAL', 1)[0]
        for retain in ('0', '1'):
            with self.subTest(retain=retain), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                identity = root / 'var/lib/aegis-identity/client'
                identity.mkdir(parents=True, mode=0o700)
                key = identity / 'device.key'
                key.write_bytes(b'fixture-key')
                key.chmod(0o600)
                lock = root / 'original-install.lock'
                lock.touch(mode=0o600)
                marker = root / 'child-ran'
                child = """import fcntl, os, sys
fd = int(os.environ['AEGIS_BOOT_POLICY_INSTALL_FD'])
other = os.open(sys.argv[1], os.O_RDONLY)
try:
    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    pass
else:
    raise SystemExit('original OFD was lost')
fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
open(sys.argv[2], 'w').write('held')
"""
                with lock.open('r+b') as original:
                    fcntl.flock(original, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    done = subprocess.run([sys.executable, '-B', '-c', program, str(root),
                        'run', retain, sys.executable, '-c', child, str(lock), str(marker)],
                        pass_fds=(original.fileno(),), capture_output=True, text=True,
                        env={**os.environ, 'AEGIS_BOOT_POLICY_INSTALL_FD': str(original.fileno())})
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual(marker.read_text(), 'held')
                self.assertEqual(key.read_bytes(), b'fixture-key')


class WrapperEntryOrder(unittest.TestCase):
    def test_late_handoff_failure_still_reports_failed_rearm(self):
        fixture = existing.RemovalFailsClosed()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.dracut(0)
        fixture.block_fails = True
        fixture.coordinator_patches(_handoff_explicit_package=mock.Mock(
            side_effect=existing.coordinator.Refused('late handoff refused')))
        rc, err = fixture.remove()
        self.assertNotEqual(rc, 0, err)
        self.assertFalse(fixture.table)
        self.assertIn(existing.REARM_FAILED, err)
        self.assertIn('AEGIS removal needs attention:', err)

    def test_bootstrap_and_manual_refusals_stop_before_teardown(self):
        harness = existing.WrapperPathFailsClosed()
        for entry in ('purge_via_bootstrap', 'purge_manual'):
            call = ('package_boot_policy_end() { echo BOOT; return 1; }; '
                    'teardown_wide_before_purge() { echo TEARDOWN; }; '
                    'preflight_purge_fs_targets() { :; }; '
                    'PURGE_HELPER=/bin/true; ' + entry + '; echo "rc=$?"')
            with self.subTest(entry=entry):
                _, out, err = harness.bash(call)
                self.assertIn('BOOT', out, err)
                self.assertIn('rc=1', out, err)
                self.assertNotIn('TEARDOWN', out, err)

    def test_bootstrap_finishes_boot_step_before_teardown(self):
        call = ('package_boot_policy_end() { echo BOOT; }; '
                'teardown_wide_before_purge() { echo TEARDOWN; }; '
                'stop_client_before_log_cleanup() { :; }; '
                'cleanup_auto_runtime_logs() { :; }; '
                'PURGE_HELPER=/bin/true; purge_via_bootstrap; echo "rc=$?"')
        _, out, err = existing.WrapperPathFailsClosed().bash(call)
        self.assertLess(out.index('BOOT'), out.index('TEARDOWN'), err)
        self.assertIn('rc=0', out, err)

    def test_missing_package_helper_with_boot_owner_refuses(self):
        call = ('mkdir -p "$TMPDIR_T/var/lib/aegis-install/boot-backup"; '
                'printf \'{}\\n\' > "$TMPDIR_T/var/lib/aegis-install/boot-backup/manifest.json"; '
                'package_boot_policy_end; echo "rc=$?"')
        _, out, err = existing.WrapperPathFailsClosed().bash(call)
        self.assertIn('rc=1', out)
        self.assertIn('before guard recovery', err)


if __name__ == '__main__':
    unittest.main()
