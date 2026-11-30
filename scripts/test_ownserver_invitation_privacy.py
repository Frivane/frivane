#!/usr/bin/env python3
"""Fixture-only stdout/error probes. Never print generated credential or captures."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import secrets
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def installer():
    spec = importlib.util.spec_from_file_location('invite_fixture', ROOT / 'aegis-provision/installer/install-own-server.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class InvitationPrivacy(unittest.TestCase):
    def test_child_stderr_never_becomes_error_detail(self):
        module = installer()
        sentinel = secrets.token_hex(32)
        result = subprocess.CompletedProcess(['fixture'], 1, b'', sentinel.encode())
        with patch.object(module.subprocess, 'run', return_value=result):
            with self.assertRaises(module.Fail) as raised:
                module.run(['fixture'])
        self.assertTrue(sentinel not in raised.exception.detail, 'child credential leaked into detail')

    def test_invite_owner_never_reads_or_returns_plaintext(self):
        module = installer()
        sentinel = secrets.token_hex(32)
        digest = __import__('hashlib').sha256(sentinel.encode()).hexdigest()
        with tempfile.TemporaryDirectory(prefix='invitation-private-') as directory:
            calls = []
            def command(argv, **_kwargs):
                calls.append(argv)
                if '--token-out' in argv:
                    Path(argv[argv.index('--token-out') + 1]).write_text(sentinel)
                return subprocess.CompletedProcess(argv, 0, b'', b'')
            output = io.StringIO()
            with patch.object(module, 'ROOT', Path(directory)), patch.object(module, 'run', side_effect=command), \
                 patch.object(module.subprocess, 'run', side_effect=command), \
                 patch.object(module, 'publish_service_files'), contextlib.redirect_stdout(output):
                # Accommodate predecessor API solely to obtain causal assertion RED.
                import inspect
                args = ['fixture', digest] if len(inspect.signature(module.issue_invite).parameters) == 2 else ['fixture']
                returned = module.issue_invite(*args)
            self.assertTrue(returned != sentinel, 'owner returned a plaintext invitation')
            self.assertTrue(sentinel not in output.getvalue(), 'plaintext invitation in stdout')
            self.assertTrue(all('--token-out' not in argv for argv in calls), 'legacy plaintext issue path still used')

    def test_commit_refuses_old_protocol_before_any_mutation(self):
        module = installer()
        with patch.object(module, 'require_root') as root, patch.object(module, 'commit_reuse'):
            refused = False
            try:
                module.commit({'decision': 'reuse'})
            except module.Fail:
                refused = True
            except (KeyError, OSError):
                pass
        self.assertTrue(refused and not root.called, 'old protocol reached commit mutations')

    def test_hash_registration_failure_cannot_echo_child_output(self):
        module = installer()
        sentinel = secrets.token_hex(32)
        result = subprocess.CompletedProcess(['fixture'], 1, sentinel.encode(), sentinel.encode())
        with patch.object(module.subprocess, 'run', return_value=result), patch.object(module, 'publish_service_files'), patch.object(module, 'progress'):
            with self.assertRaises(module.Fail) as raised:
                module.issue_invite('fixture', 'a' * 64)
        self.assertTrue(sentinel not in raised.exception.detail, 'registration output leaked')

    def test_actual_reuse_stdout_contains_only_acknowledged_hash(self):
        module = installer()
        token = secrets.token_hex(32)
        digest = __import__('hashlib').sha256(token.encode()).hexdigest()
        with tempfile.TemporaryDirectory(prefix='invitation-reuse-') as directory:
            root = Path(directory)
            (root / 'state').write_text('{}')
            (root / 'bundle.json').write_text('{}')
            (root / 'ca.pem').write_text('fixture public CA')
            result = subprocess.CompletedProcess(['fixture'], 0, b'', b'')
            output = io.StringIO()
            with patch.object(module, 'STATE', root / 'state'), patch.object(module, 'ROOT', root), \
                 patch.object(module, 'BUNDLE', root), patch.object(module, 'ETC', root), \
                 patch.object(module, 'load_journal', return_value=None), patch.object(module, 'run'), \
                 patch.object(module, 'wait_for_authority'), patch.object(module, 'publish_service_files'), \
                 patch.object(module, 'progress'), patch.object(module.subprocess, 'run', return_value=result) as child, \
                 contextlib.redirect_stdout(output):
                module.commit_reuse({'device_id': 'fixture', 'invitation_sha256': digest})
            response = json.loads(output.getvalue())
            self.assertEqual(response.get('invitation_sha256'), digest)
            self.assertTrue('invitation' not in response and token not in output.getvalue(), 'reuse emitted plaintext')
            registration = next(call for call in child.call_args_list if 'register-invite-hash' in call.args[0])
            self.assertTrue(registration.kwargs['input'] == digest.encode(), 'registration must receive only hash stdin')
            self.assertTrue(all(token not in arg for arg in registration.args[0]), 'token crossed argv')


if __name__ == '__main__':
    unittest.main()
