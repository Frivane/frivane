"""Real boot-gate directory creation under InstallLock's restrictive umask.

No PID1, installed paths, privileges, package installation or network access.
"""
import ast
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import types
import unittest


SOURCE = Path(__file__).resolve().parents[2] / 'install.sh'


class BootGateMode(unittest.TestCase):
    def create_dropin(self, root):
        source = SOURCE.read_text().split("<<'PY_AUTO_BOOT_GATE'\n", 1)[1].split('\nPY_AUTO_BOOT_GATE', 1)[0]
        tree = ast.parse(source)
        # Execute the actual directory walk, not a rewritten mkdir analogue.
        walk = next(node for node in ast.walk(tree) if isinstance(node, ast.For)
                    and isinstance(node.target, ast.Name) and node.target.id == 'component')
        parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        actual_fstat = os.fstat

        def fstat(fd):
            info = actual_fstat(fd)
            # The fixture is unprivileged; root ownership is modeled only.
            return types.SimpleNamespace(st_mode=info.st_mode, st_uid=0, st_gid=0)

        fake_os = types.SimpleNamespace(**{name: getattr(os, name) for name in
            ('mkdir', 'fsync', 'open', 'close', 'fchmod', 'O_RDONLY', 'O_DIRECTORY',
             'O_NOFOLLOW', 'O_CLOEXEC')}, fstat=fstat)
        def need(ok):
            self.assertTrue(ok)
        namespace = dict(os=fake_os, stat=stat, parent=parent, need=need)
        mask = os.umask(0o077)
        try:
            exec(compile(ast.Module(body=[walk], type_ignores=[]), '<actual-boot-gate-walk>', 'exec'), namespace)
        finally:
            os.umask(mask)
            os.close(namespace['parent'])

    def test_new_boot_gate_directory_is_0755_even_under_install_lock_umask(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / 'etc/systemd/system').mkdir(parents=True)
            self.create_dropin(root)
            self.assertEqual(stat.S_IMODE((root / 'etc/systemd/system/aegis-client.service.d').stat().st_mode), 0o755)

    def test_existing_private_directory_is_not_chmodded(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            dropin = root / 'etc/systemd/system/aegis-client.service.d'
            dropin.mkdir(parents=True, mode=0o700)
            self.create_dropin(root)
            self.assertEqual(stat.S_IMODE(dropin.stat().st_mode), 0o700)

    def test_symlink_is_refused_without_chmodding_its_target(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / 'etc/systemd/system').mkdir(parents=True)
            target = root / 'unrelated'
            target.mkdir(mode=0o700)
            (root / 'etc/systemd/system/aegis-client.service.d').symlink_to(target)
            with self.assertRaises(OSError):
                self.create_dropin(root)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)

    def test_exit_diagnostic_is_typed_and_does_not_echo_private_arguments(self):
        text = SOURCE.read_text()
        functions = text.split('cleanup_temp_paths() {', 1)[1].split('trap install_exit EXIT', 1)[0]
        script = ('set -euo pipefail\nTEMP_PATHS=()\nINSTALL_FAILURE_PHASE=client_install\n'
                  'cleanup_temp_paths() {' + functions +
                  'trap install_exit EXIT\nfalse\n')
        result = subprocess.run(['bash', '-c', script, 'installer', 'private-auth-token'],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, 'AEGIS_INSTALL_REFUSED phase=client_install rc=1\n')


if __name__ == '__main__':
    unittest.main()
