#!/usr/bin/env python3
"""Local SOCKS credentials in live proofs and installer/bundle fixtures."""
import contextlib
import io
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGETS = {
    'H1': 'scripts/smoke-wide-linux-redirect.sh',
    'H2': 'scripts/run-geneva-hostile-netns-live.sh',
    'H3': 'scripts/smoke-wide-linux-tproxy.sh'
}
LITERAL = re.compile(r"(?m)^\s*(?:RELAY_AUTH_TOKEN|auth_token)\s*=\s*[\"']?[0-9a-fA-F]{32,}(?:[\"']|\b)")

class OperatorTokenLiteralContract(unittest.TestCase):
    def test_udp_probe_authenticates_before_associate_and_refuses_bad_password(self):
        source = (ROOT / 'scripts/run-geneva-hybrid-relay-live.sh').read_text()
        helper = source.split('run_udp_probe() {\n', 1)[1].split("<<'PY'\n", 1)[1].split('\nPY\n', 1)[0]
        token = secrets.token_hex(32)
        for accepted in (True, False):
            with self.subTest(accepted=accepted), tempfile.TemporaryDirectory() as directory:
                control, udp = mock.MagicMock(), mock.MagicMock()
                reply = io.BytesIO(b'\x05\x02\x01' + bytes([0 if accepted else 1]) +
                                   b'\x05\x00\x00\x01\x7f\x00\x00\x01\x14\xe9')
                control.recv.side_effect = reply.read
                udp.recvfrom.return_value = (
                    b'\x00\x00\x00\x01\x7f\x00\x00\x01\x00\x35' +
                    b'\xa3\xd4\x80\x00' + b'\x00' * 8, ('127.0.0.1', 5353))
                output = Path(directory) / 'probe.json'
                with mock.patch('sys.argv', ['-', '1080', '192.0.2.53', 'ipv4', str(output), token]), \
                        mock.patch('socket.create_connection', return_value=control), \
                        mock.patch('socket.socket', return_value=udp), contextlib.redirect_stdout(io.StringIO()):
                    if accepted:
                        exec(compile(helper, '<UDP probe>', 'exec'), {})
                        self.assertEqual(json.loads(output.read_text())['status'], 'PASS')
                    else:
                        with self.assertRaisesRegex(RuntimeError, 'password authentication failed'):
                            exec(compile(helper, '<UDP probe>', 'exec'), {})
                        udp.sendto.assert_not_called()
                sent = [call.args[0] for call in control.sendall.call_args_list]
                self.assertTrue(sent[0] == b'\x05\x01\x02', 'password method not selected')
                self.assertTrue(sent[1] == b'\x01\x05aegis\x40' + token.encode(),
                                'RFC1929 credential framing mismatch')
                self.assertEqual(len(sent), 3 if accepted else 2)

    def test_transient_audit_configs_have_local_credentials(self):
        source = (ROOT / 'scripts/run-linux-wide-mimicry-live-audit.sh').read_text()
        helpers = [body for body in re.findall(r"<<'PY'\n(.*?)\nPY", source, re.S)
                   if '[socks]' in body]
        self.assertEqual(len(helpers), 3)
        with tempfile.TemporaryDirectory() as directory:
            original = Path(directory) / 'original.toml'
            original.write_text('[relay]\nserver="192.0.2.1:443"\nserver_name="relay.test"\n'
                                'auth_token="fixture-relay"\nca_cert="ca.pem"\n')
            for index, helper in enumerate(helpers):
                output = Path(directory) / 'generated.toml'
                token = secrets.token_hex(32)
                result = subprocess.run(
                    [sys.executable, '-I', '-', str(original), str(output), '1080',
                     '16384' if index == 0 else 'disabled', 'grpc_stream', token],
                    input=helper, capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, 'audit config generation failed')
                socks = tomllib.loads(output.read_text())['socks']
                generated = socks.get('auth_token', '')
                self.assertTrue(bool(re.fullmatch('[0-9a-f]{64}', generated)),
                                'audit local credential missing')
                self.assertFalse(generated in result.stdout or generated in result.stderr,
                                 'audit printed local credential')
                if index == 0:
                    self.assertTrue(generated == token, 'relay probe credential differs')

    def test_live_socks_configs_use_fresh_credentials(self):
        targets = list(TARGETS.values()) + [
            'scripts/run-geneva-hybrid-relay-live.sh',
            'scripts/run-macos-utun-w3-local-relay-bridge-proof.sh',
        ]
        for relative in targets:
            with self.subTest(script=relative):
                content = (ROOT / relative).read_text()
                assignment = re.search(r'^LOCAL_SOCKS_TOKEN=.*$', content, re.M)[0]
                block = re.search(r'\[socks\]\n.*?(?=\n\[)', content, re.S)[0]
                block = block.replace('{port}', '1080')
                block = block.replace('{socks_token}', '${LOCAL_SOCKS_TOKEN}')
                program = (assignment + '\ncat <<EOF\n' + block + '\nEOF\n')
                tokens = []
                for _ in range(2):
                    result = subprocess.run(['bash', '-c', program],
                                            env={**os.environ, 'SOCKS_PORT': '1080'},
                                            capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 0, 'SOCKS config writer refused')
                    socks = tomllib.loads(result.stdout)['socks']
                    token = socks.get('auth_token', '')
                    self.assertTrue(bool(re.fullmatch('[0-9a-f]{64}', token)),
                                    'SOCKS credential missing or malformed')
                    self.assertFalse(token in result.stderr, 'SOCKS credential leaked')
                    tokens.append(token)
                self.assertTrue(tokens[0] != tokens[1], 'SOCKS credential reused')

    def test_installer_injects_credentials_into_unauthed_bundle_templates(self):
        source = (ROOT / 'install.sh').read_text()
        writer = source.split('inject_client_socks_auth_token() {\n', 1)[1].split('\n}\n', 1)[0]
        for relative in ('scripts/render-client-bundle.sh',
                         'scripts/test-installer-user-flow-contract.sh'):
            content = (ROOT / relative).read_text()
            for block in re.findall(r'\[socks\]\n.*?(?=\n\[)', content, re.S):
                with self.subTest(script=relative), tempfile.TemporaryDirectory() as directory:
                    config = Path(directory) / 'client.toml'
                    config.write_text(block)
                    result = subprocess.run(
                        ['bash', '-c', 'inject() {\n' + writer + '\n}\ninject "$1"',
                         'fixture', str(config)], capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 0, 'installer credential writer refused')
                    socks = tomllib.loads(config.read_text())['socks']
                    token = socks.get('auth_token', '')
                    self.assertTrue(bool(re.fullmatch('[0-9a-f]{64}', token)),
                                    'installed SOCKS credential missing')
                    self.assertFalse(token in result.stdout or token in result.stderr,
                                     'installer printed credential')
                    self.assertEqual(config.stat().st_mode & 0o777, 0o600)

    def test_macos_bootstrap_fixture_receives_its_installer_credential(self):
        source = (ROOT / 'scripts/build-macos-client-tarball.sh').read_text()
        writer = 'export -n SOCKS_TOKEN\n' + source.split('export -n SOCKS_TOKEN\n', 1)[1].split(
            '\nchown_target_user "${CONFIG_DIR}/aegis.toml"', 1)[0]
        fixture = (ROOT / 'scripts/test-macos-bootstrap-tempdir-contract.sh').read_text()
        block = re.search(r'\[socks\]\n.*?(?=\n\[)', fixture, re.S)[0]
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / 'aegis.toml'
            config.write_text(block)
            result = subprocess.run(['bash', '-c', writer],
                                    env={**os.environ, 'CONFIG_DIR': directory},
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, 'macOS credential writer refused')
            token = tomllib.loads(config.read_text())['socks'].get('auth_token', '')
            self.assertTrue(bool(re.fullmatch('[0-9a-f]{64}', token)),
                            'macOS installed credential missing')
            self.assertFalse(token in result.stdout or token in result.stderr,
                             'macOS installer printed credential')
            self.assertEqual(config.stat().st_mode & 0o777, 0o600)

    def test_no_embedded_credential_shaped_token(self):
        for opaque_id, relative in TARGETS.items():
            with self.subTest(script=opaque_id):
                content = (ROOT / relative).read_text()
                self.assertFalse(bool(LITERAL.search(content)),
                                  f"{opaque_id}: embedded credential-shaped literal")

    def test_trace_guard_precedes_token_operations(self):
        for opaque_id, relative in TARGETS.items():
            with self.subTest(script=opaque_id):
                content = (ROOT / relative).read_text()
                guard = content.index('case $- in')
                token_operation = content.index('openssl rand -hex 32') if opaque_id != "H2" else content.index('read_private_auth_token()')
                self.assertLess(guard, token_operation,
                                f"{opaque_id}: shell tracing can expose token")

    def test_generated_smoke_token_is_shared_with_server(self):
        for opaque_id in ("H1", "H3"):
            with self.subTest(script=opaque_id):
                content = (ROOT / TARGETS[opaque_id]).read_text()
                self.assertEqual(content.count('RELAY_AUTH_TOKEN="$(openssl rand -hex 32)"'), 1)
                self.assertEqual(content.count('auth_token = "${RELAY_AUTH_TOKEN}"'), 2)

    def test_private_token_file_preflight_has_no_network_effect(self):
        script = ROOT / TARGETS["H2"]
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            token = secrets.token_hex(32)
            private_file = Path(directory) / "auth.private"
            private_file.write_text(token + "\n")
            private_file.chmod(0o600)

            def check(path):
                result = subprocess.run(
                    ["bash", str(script), "--auth-token-file", str(path),
                     "--check-auth-token-file-only"],
                    capture_output=True, text=True, check=False, timeout=10)
                self.assertFalse(token in result.stdout or token in result.stderr,
                                 "H2: token appeared in preflight output")
                return result.returncode

            self.assertEqual(check(private_file), 0, "H2: private token refused")
            missing_option = subprocess.run(
                ["bash", str(script), "--check-auth-token-file-only"],
                capture_output=True, text=True, check=False, timeout=10)
            self.assertNotEqual(missing_option.returncode, 0,
                                "H2: missing token option admitted")
            traced = subprocess.run(
                ["bash", "-x", str(script), "--auth-token-file", str(private_file),
                 "--check-auth-token-file-only"],
                capture_output=True, text=True, check=False, timeout=10)
            self.assertNotEqual(traced.returncode, 0, "H2: tracing admitted")
            self.assertFalse(token in traced.stdout or token in traced.stderr,
                             "H2: token appeared under tracing")
            private_file.chmod(0o644)
            self.assertNotEqual(check(private_file), 0, "H2: public token admitted")
            private_file.chmod(0o600)
            private_file.write_text(token[:-1])
            self.assertNotEqual(check(private_file), 0, "H2: short token admitted")
            private_file.write_text(token + "\n")
            alias = Path(directory) / "alias.private"
            alias.symlink_to(private_file)
            self.assertNotEqual(check(alias), 0, "H2: symlink token admitted")
            hardlink = Path(directory) / "hardlink.private"
            os.link(private_file, hardlink)
            self.assertNotEqual(check(private_file), 0, "H2: hardlink token admitted")
            hardlink.unlink()
            os.chmod(directory, 0o755)
            self.assertNotEqual(check(private_file), 0, "H2: public parent admitted")
            os.chmod(directory, 0o700)
            self.assertNotEqual(check(Path(directory) / "missing.private"), 0,
                                "H2: missing token admitted")

    def test_private_parent_replacement_refused(self):
        script = (ROOT / TARGETS["H2"]).read_text()
        match = re.search(r"<<'AEGIS_PRIVATE_AUTH_TOKEN_PY'\n(.*?)\nAEGIS_PRIVATE_AUTH_TOKEN_PY", script, re.S)
        self.assertTrue(bool(match), "H2: private reader missing")
        helper = match.group(1)
        with tempfile.TemporaryDirectory() as base:
            os.chmod(base, 0o700)
            old = Path(base) / "original"
            other = Path(base) / "replacement"
            displaced = Path(base) / "displaced"
            old.mkdir(mode=0o700)
            other.mkdir(mode=0o700)
            first = secrets.token_hex(32)
            second = secrets.token_hex(32)
            for directory, value in ((old, first), (other, second)):
                token_file = directory / "auth.private"
                token_file.write_text(value + "\n")
                token_file.chmod(0o600)
            wrapper = ("import os, sys\n"
                       "orig = os.open\n"
                       "expected_parent, replacement, displaced = sys.argv[1:4]\n"
                       "def swapped(path, flags, *args, **kwargs):\n"
                       "    if os.fspath(path) == expected_parent and 'dir_fd' not in kwargs:\n"
                       "        os.rename(expected_parent, displaced)\n"
                       "        os.rename(replacement, expected_parent)\n"
                       "        sys.stderr.write('SWAP_EVENT\\n')\n"
                       "    return orig(path, flags, *args, **kwargs)\n"
                       "os.open = swapped\n"
                       "sys.argv = ['-', expected_parent + '/auth.private']\n"
                       "exec(" + repr(helper) + ")\n")
            result = subprocess.run([sys.executable, "-I", "-", str(old), str(other), str(displaced)],
                                    input=wrapper, capture_output=True, text=True,
                                    check=False, timeout=10)
            self.assertTrue("SWAP_EVENT" in result.stderr, "H2: race fixture did not swap")
            self.assertNotEqual(result.returncode, 0,
                                "H2: swapped private parent admitted")
            self.assertFalse(first in result.stdout or second in result.stdout
                             or first in result.stderr or second in result.stderr,
                             "H2: token appeared during parent-race refusal")

    def test_shell_syntax(self):
        for opaque_id, relative in TARGETS.items():
            with self.subTest(script=opaque_id):
                result = subprocess.run(["bash", "-n", str(ROOT / relative)],
                                        capture_output=True, check=False)
                self.assertEqual(result.returncode, 0, f"{opaque_id}: shell syntax refusal")

if __name__ == "__main__":
    unittest.main()
