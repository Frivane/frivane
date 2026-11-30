#!/usr/bin/env python3
"""Root-free installer boundary regression; no subprocess or system writes."""
import base64
from contextlib import ExitStack
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


class StopBeforeRegistry(Exception):
    pass


class OwnerUpdate(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location(
            'owner_update_installer', ROOT / 'aegis-provision/installer/install-own-server.py')
        self.module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = self.module
        spec.loader.exec_module(self.module)

    def exercise(self, decision):
        m = self.module
        with tempfile.TemporaryDirectory(prefix='owner-update-') as directory, ExitStack() as stack:
            etc = Path(directory)
            (etc / 'bundle').mkdir()
            profile, ca = b'{"legacy":"exact P0 bytes"}\n', b'ca'
            for name, value in [('ca.pem', ca), ('server.toml', b'old-server\n'),
                                ('authority.toml', b'old-authority\n'),
                                ('bundle/bundle.json', profile)]:
                (etc / name).write_bytes(value)
            request = dict(invitation_sha256='ab' * 32, decision=decision, profile_b64=base64.b64encode(profile).decode(),
                           digest=m.profile_digest([(n, profile if n == 'bundle.json' else ca)
                                                    for n in m.MEMBERS]),
                           advertise='192.0.2.1', relay_port=443, enroll_port=9445)
            for name in ('require_root', 'require_run_owner', 'snapshot_update_files'):
                stack.enter_context(patch.object(m, name))
            stack.enter_context(patch.object(m, 'ETC', etc))
            stack.enter_context(patch.object(m, 'BUNDLE', etc / 'bundle'))
            stack.enter_context(patch.object(m, 'profile_quic_port', return_value=None))
            stack.enter_context(patch.object(m, 'server_toml', return_value='new-server'))
            stack.enter_context(patch.object(m, 'authority_toml', return_value='new-authority'))
            copied = stack.enter_context(patch.object(m, 'copy_authority_key'))
            invoked = stack.enter_context(patch.object(m, 'run', return_value=b'{}'))
            stack.enter_context(patch.object(m.shutil, 'chown'))
            stack.enter_context(patch.object(m, 'init_registry', side_effect=StopBeforeRegistry))
            with self.assertRaises(StopBeforeRegistry):
                m.commit(request)
            return ((etc / 'server.toml').read_bytes(),
                    (etc / 'authority.toml').read_bytes(), copied.call_count,
                    [call.args[0] for call in invoked.call_args_list])

    def test_update_keeps_exact_p0_configs_and_authority_key(self):
        server, authority, copied, _ = self.exercise('update')
        self.assertEqual((server, authority, copied), (b'old-server\n', b'old-authority\n', 0))

    def test_update_delegates_to_rust_before_registry_or_restart(self):
        _, _, _, invoked = self.exercise('update')
        self.assertTrue(any(args[1:3] == ['own-server', 'owner-update-preserve'] for args in invoked))

    def test_fresh_install_still_generates_configs_and_copies_key(self):
        server, authority, copied, _ = self.exercise('install')
        self.assertEqual((server, authority, copied), (b'new-server', b'new-authority', 1))


if __name__ == '__main__':
    unittest.main()
