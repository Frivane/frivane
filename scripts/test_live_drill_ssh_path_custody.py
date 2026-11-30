#!/usr/bin/env python3
"""Actual drill admission/helper bodies; no SSH, SCP, keys or network."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name('aegis-full-ubuntu-live-drill.sh')


class SshPathCustodyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir()))
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.private = self.root / 'private'
        self.private.mkdir(mode=0o700)
        self.key = self.private / 'key'
        self.key.write_bytes(b'INERT_NOT_A_KEY\n')
        self.key.chmod(0o600)
        source = SCRIPT.read_text()
        self.function = source.split('ssh_private_file_ready() {', 1)[1].split('\n}\n', 1)[0]

    def ready(self, path):
        result = subprocess.run(['bash', '-c',
            'ssh_private_file_ready() {' + self.function + '\n}\nssh_private_file_ready "$1"',
            'fixture', str(path)], capture_output=True, timeout=10)
        self.assertEqual(result.stdout, b'')
        self.assertEqual(result.stderr, b'')
        return result.returncode == 0

    def test_private_regular_0400_0600_controls(self):
        for mode in (0o400, 0o600):
            self.key.chmod(mode)
            self.assertTrue(self.ready(self.key))

    def test_symlink_parent_refused(self):
        alias = self.root / 'alias'
        alias.symlink_to(self.private, target_is_directory=True)
        self.assertFalse(self.ready(alias / 'key'))

    def test_group_and_world_writable_parents_refused(self):
        for mode in (0o770, 0o777):
            self.private.chmod(mode)
            self.assertFalse(self.ready(self.key))

    def test_leaf_symlink_public_mode_and_hardlink_refused(self):
        alias = self.private / 'alias'
        alias.symlink_to(self.key)
        self.assertFalse(self.ready(alias))
        alias.unlink()
        self.key.chmod(0o644)
        self.assertFalse(self.ready(self.key))
        self.key.chmod(0o600)
        os.link(self.key, alias)
        self.assertFalse(self.ready(self.key))

    def test_dot_parent_components_refused(self):
        self.assertFalse(self.ready(str(self.private) + '/../private/key'))

    def test_parent_replaced_after_it_is_held_is_refused(self):
        # Final named-component recheck: right after the leaf is opened through
        # held descriptors, its parent is renamed away and an equally private
        # directory with an equally safe key takes its name.
        guard = SCRIPT.read_text().split("<<'PYSSH'\n", 1)[1].split('\nPYSSH\n', 1)[0]
        other = self.root / 'other'
        other.mkdir(mode=0o700)
        (other / 'key').write_bytes(b'INERT_NOT_A_KEY\n')
        (other / 'key').chmod(0o600)
        hook = (
            'import os\n_open = os.open\n'
            'def _swap(path, *args, **kwargs):\n'
            '    fd = _open(path, *args, **kwargs)\n'
            '    if SWAP and path == "key":\n'
            '        os.rename(%r, %r)\n'
            '        os.rename(%r, %r)\n'
            '    return fd\n'
            'os.open = _swap\n') % (str(self.private), str(self.root / 'moved'),
                                     str(other), str(self.private))
        for swap, expected in ((False, 0), (True, 1)):
            with self.subTest(swap=swap):
                result = subprocess.run(
                    [sys.executable, '-I', '-B', '-c', 'SWAP = %r\n' % swap + hook + guard,
                     str(self.key)], capture_output=True, timeout=10)
                self.assertEqual(result.stderr, b'')
                self.assertEqual(result.returncode, expected)
        self.assertTrue((self.root / 'moved' / 'key').exists())

    def test_transport_helpers_recheck_before_stub_transport(self):
        # Only the actual metadata guard and three helpers are evaluated.
        # Shell functions stand in for transport: no ssh/scp executable runs.
        source = SCRIPT.read_text()
        functions = 'ssh_private_file_ready() {' + self.function + '\n}\n'
        refusal = source.split('ssh_input_refused() {', 1)[1].split('\n}\n', 1)[0]
        functions += 'ssh_input_refused() {' + refusal + '\n}\n'
        for name in ('ssh_a', 'ssh_b', 'scp_a'):
            body = source.split(name + '() {', 1)[1].split('\n}\n', 1)[0]
            functions += name + '() {' + body + '\n}\n'
        env = {k: v for k, v in os.environ.items() if not k.startswith('VPS_')}
        # Rechecks are bound to the admitted device:inode (the drill's own
        # admission pins it; distinct inputs: test_live_drill_ssh_transport_refusal).
        pin = subprocess.run(['bash', '-c', functions + 'ssh_private_file_ready "$1" pin',
                              'fixture', str(self.key)], capture_output=True, text=True,
                             timeout=10, check=True).stdout.strip()
        env.update(VPS_A_SSH_KEY=str(self.key), VPS_B_SSH_KEY=str(self.key),
                   AEGIS_SSH_KNOWN_HOSTS=str(self.key), VPS_A_HOST='192.0.2.1',
                   VPS_B_HOST='192.0.2.2', VPS_A_SSH_ALIAS='fixture-a', VPS_B_SSH_ALIAS='fixture-b',
                   VPS_A_SSH_KEY_PIN=pin, VPS_B_SSH_KEY_PIN=pin, AEGIS_SSH_KNOWN_HOSTS_PIN=pin)
        preamble = 'ssh() { echo TRANSPORT_STUB; }; scp() { echo TRANSPORT_STUB; };\n'
        for helper in ('ssh_a', 'ssh_b', 'scp_a'):
            self.key.chmod(0o600)
            result = subprocess.run(['bash', '-c', preamble + functions + helper + ' fixture'],
                                    env=env, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0)
            self.assertIn(b'TRANSPORT_STUB', result.stdout)
            self.key.chmod(0o644)
            result = subprocess.run(['bash', '-c', preamble + functions + helper + ' fixture'],
                                    env=env, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn(b'TRANSPORT_STUB', result.stdout)
            self.assertNotIn(str(self.key).encode(), result.stderr)


if __name__ == '__main__':
    unittest.main()
