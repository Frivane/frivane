#!/usr/bin/env python3
"""QA of unchanged legacy refusal and shell gate caller, not Rust acceptance."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'tools/macos/aegis-network-extension/packaging/build-sign-notarize.sh'
GUARDED = 'aegis-device-registry-v2-package-floor-v1'


class PackagePolicy(unittest.TestCase):
    def test_legacy_installer_refuses_guarded_epoch_before_update(self):
        spec = importlib.util.spec_from_file_location('own_policy_fixture',
            ROOT / 'aegis-provision/installer/install-own-server.py')
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        with mock.patch.dict(os.environ, dict(os.environ), clear=True):
            spec.loader.exec_module(module)
        with self.assertRaises(module.Fail):
            module.require_registry_compatible('aegis-device-registry-v2', {'registry_format': GUARDED})
        module.require_registry_compatible(GUARDED, {'registry_format': GUARDED})

    def test_sign_and_notarize_reach_release_gate_before_signer(self):
        text = SCRIPT.read_text()
        for stage, forbidden in [('sign', 'pinned_identity'), ('verify', 'codesign --verify'),
                                 ('notarize', 'bounded 7500')]:
            body = text.split('stage_' + stage + '() {', 1)[1].split('\n}\n', 1)[0]
            self.assertLess(body.index('check_own_server_release'), body.index(forbidden))

    def test_dry_run_cannot_skip_the_missing_cli_refusal(self):
        text = SCRIPT.read_text()
        body = ('check_own_server_release() {'
                + text.split('check_own_server_release() {', 1)[1].split('\n}\n', 1)[0]
                + '\n}\n')
        self.assertLess(body.index('own-server release gate requires --provision-cli'),
                        body.index('"$DRY_RUN"'))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sentinel = root / 'signer-called'
            # Extracted function only: no codesign, notarytool, security, or cargo.
            run = subprocess.run(
                ['bash', '-c', 'die() { echo "die:$*" >&2; exit 29; }; quote() { :; };\n'
                 + body + '\ncheck_own_server_release\n: > "$SENTINEL"'],
                env=dict(os.environ, APP=str(root), PROVISION_CLI='', DRY_RUN='1',
                         SENTINEL=str(sentinel)),
                capture_output=True, text=True, timeout=10)
            self.assertEqual(run.returncode, 29)
            self.assertIn('own-server release gate requires --provision-cli', run.stderr)
            self.assertFalse(sentinel.exists())

    def test_release_gate_caller_stops_on_cli_refusal(self):
        text = SCRIPT.read_text()
        body = 'check_own_server_release() {' + text.split('check_own_server_release() {', 1)[1].split('\n}\n', 1)[0] + '\n}\n'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / 'refusing-rust-cli-fixture'
            cli.write_text('#!/bin/sh\nexit 41\n')
            cli.chmod(0o700)
            sentinel = root / 'signer-called'
            # Fixture executable only: never codesign/notarytool/SSH/root/Cargo.
            run = subprocess.run(['bash', '-c', 'die() { exit 29; }; quote() { :; };\n' + body +
                '\ncheck_own_server_release\n: > "$SENTINEL"'],
                env=dict(os.environ, APP=str(root), PROVISION_CLI=str(cli), DRY_RUN='0', SENTINEL=str(sentinel)),
                capture_output=True, timeout=10)
            self.assertEqual(run.returncode, 29)
            self.assertFalse(sentinel.exists())


if __name__ == '__main__':
    unittest.main()
