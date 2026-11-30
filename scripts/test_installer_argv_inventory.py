#!/usr/bin/env python3
"""Source inventory contracts and actual refusal leaves; no native/network use."""
from pathlib import Path
import json
import os
import secrets
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ArgvInventory(unittest.TestCase):
    def test_provision_and_native_wrapper_refuse_before_clap_can_echo(self):
        for name, parse in [('aegis-provision/src/main.rs', 'Cli::parse()'),
                            ('tools/windows/aegis-winctl/src/main.rs', 'Cli::parse()')]:
            text = (ROOT / name).read_text()
            with self.subTest(path=name):
                self.assertTrue('inline_secret_args::refuse' in text[:text.index(parse)], 'inline secret rejection must precede parser diagnostics')

    def test_probe_wrappers_do_not_expand_proxy_credentials_in_curl_argv(self):
        for name in ['scripts/run-phase-c-fronted-transport-two-vps-live.sh',
                     'scripts/windows/run-service-baseline-proof.ps1']:
            with self.subTest(path=name):
                text = (ROOT / name).read_text()
                commands = [line for line in text.splitlines() if 'curl' in line and '--proxy-user' in line]
                self.assertTrue(not any('token' in line.lower() and '<optional' not in line for line in commands), 'curl still receives a plaintext proxy credential in argv')

    def test_rejected_aliases_do_not_echo_generated_inline_values(self):
        value = secrets.token_hex(32)
        for name in ['install.sh', 'bootstrap-install.sh', 'install-server.sh']:
            for flag in ['--password', '--passphrase', '--socks-password']:
                with self.subTest(path=name, flag=flag):
                    result = subprocess.run(['/bin/bash', str(ROOT / name), 'client', flag + '=' + value], capture_output=True)
                    self.assertTrue(result.returncode != 0)
                    self.assertTrue(value.encode() not in result.stdout + result.stderr, 'inline value leaked through refusal')

    def test_actual_remote_probe_leaf_gives_curl_only_private_stdin(self):
        source = (ROOT / 'scripts/run-phase-c-fronted-transport-two-vps-live.sh').read_text()
        leaf = source[source.index('    run_client_ssh "set -euo pipefail'):]
        leaf = leaf[:leaf.index('\n  )"; then')]
        token = secrets.token_hex(32)
        with tempfile.TemporaryDirectory(prefix='argv-probe-') as directory:
            root = Path(directory)
            awk = root / 'awk'
            awk.write_text('#!/bin/sh\ncase "$1" in *username*) echo aegis;; *auth_token*) printf %s "$QA_TOKEN";; *) echo 127.0.0.1:1080;; esac\n')
            curl = root / 'curl'
            import sys
            curl.write_text('#!' + sys.executable + '\nimport json,os,sys\nfrom pathlib import Path\n'
                'Path(os.environ["QA_CAPTURE"]).write_text(json.dumps({"argv":sys.argv[1:],"stdin":sys.stdin.read()}))\n')
            awk.chmod(0o700); curl.chmod(0o700)
            capture = root / 'capture'
            env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ['PATH'], QA_TOKEN=token, QA_CAPTURE=str(capture))
            result = subprocess.run(['/bin/bash', '-c', 'run_client_ssh() { bash -c "$1"; }; PROBE_URL=https://fixture.invalid\n' + leaf], env=env, capture_output=True)
            self.assertEqual(result.returncode, 0, 'probe leaf did not complete')
            row = json.loads(capture.read_text())
            self.assertTrue(all(token not in arg for arg in row['argv']), 'curl argv contains credential')
            self.assertTrue(token in row['stdin'] and '--config' in row['argv'], 'test missed private stdin transport')
            self.assertTrue(token.encode() not in result.stdout + result.stderr, 'probe printed credential')

    def test_actual_rust_inline_guard(self):
        with tempfile.TemporaryDirectory(prefix='argv-guard-') as directory:
            binary = str(Path(directory) / 'tests')
            command = ['rustc', '--edition=2021', '--test', str(ROOT / 'aegis-provision/src/inline_secret_args.rs'), '-o', binary]
            result = subprocess.run(command, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(subprocess.run([binary], capture_output=True).returncode, 0)


if __name__ == '__main__':
    unittest.main()
