#!/usr/bin/env python3
"""Actual fronted/renderer/packager bodies; fixture private reader, no Cargo/network.

Only a fixture-generated value is compared. Captured streams never appear in
assertion diagnostics. This is shell transport, not compiled reader acceptance.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT
READER = '''import json, os, sys, tomllib, unicodedata
from pathlib import Path
args=sys.argv[1:]
with open(os.environ['QA_CAPTURE'], 'a') as output:
    output.write(json.dumps({'argv':args, 'startup_env':any(k in os.environ for k in ('BASH_ENV','ENV'))})+'\\n')
if args == ['installer-secret','version']:
    print('installer-secret-v1')
elif args == ['installer-secret','token-stdin']:
    # installer_secret::checked_text(TOKEN_LIMIT=4096, trailing_lf=false).
    # Keep the original bytes: whitespace is not ours to trim or normalize.
    token=sys.stdin.buffer.read(4097)
    try: text=token.decode('utf-8')
    except UnicodeDecodeError: raise SystemExit(92)
    if not token or len(token)>4096 or any(unicodedata.category(c)=='Cc' for c in text):
        raise SystemExit(92)
    sys.stdout.buffer.write(token)
elif args[:1] == ['--config'] and args[2:] == ['installer-paths','plan','--keep']:
    token=tomllib.loads(Path(args[1]).read_text())['auth_token']
    print('mode=keep\\ncredential='+token+'\\nwebsocket_path=/private/socket\\ngrpc_path=/private.Stream/Open')
elif args[:1] == ['--config'] and args[2:] == ['installer-paths','issued']:
    print('websocket_path=/private/socket\\ngrpc_path=/private.Stream/Open')
else:
    raise SystemExit(93)
'''


class FrontedPrivacy(unittest.TestCase):
    def case(self, bash, body_trace=False):
        with tempfile.TemporaryDirectory(prefix='fronted-private-') as directory:
            root = Path(directory).resolve()
            scripts = root / 'scripts'; scripts.mkdir()
            for name in ('issue-fronted-bundle.sh', 'render-client-bundle.sh', 'package-client-bundle.sh'):
                text = (SOURCE / 'scripts' / name).read_text()
                if name == 'issue-fronted-bundle.sh' and body_trace:
                    text = text.replace('set -euo pipefail\n', 'set -euo pipefail\nset -x\n', 1)
                (scripts / name).write_text(text)
            reader_source = root / 'reader.py'; reader_source.write_text(READER)
            reader = root / 'reader'
            reader.write_text('#!/bin/sh\nexec ' + json.dumps(sys.executable) + ' -I -B '
                              + json.dumps(str(reader_source)) + ' "$@"\n')
            reader.chmod(0o700)
            value = secrets.token_hex(32).encode()
            config = root / 'server.toml'
            config.write_text('auth_token = "' + value.decode() + '"\n')
            config.chmod(0o600)
            ca = root / 'ca.pem'; ca.write_text('fixture public CA')
            startup = root / 'startup.sh'; startup.write_text("trap 'set -x' DEBUG\n")
            archive = root / 'bundle.tar.gz'
            capture = root / 'argv.jsonl'
            env = {'PATH': os.environ['PATH'], 'HOME': str(root), 'LANG': 'C',
                   'BASH_ENV': str(startup), 'ENV': str(startup),
                   'SHELLOPTS': 'xtrace:verbose:functrace', 'QA_CAPTURE': str(capture)}
            trace = root / 'trace.log'
            with trace.open('xb') as output:
                env['BASH_XTRACEFD'] = str(output.fileno())
                result = subprocess.run([bash, str(scripts / 'issue-fronted-bundle.sh'),
                    '--config', str(config), '--primary', 'relay.example.org', '--ca', str(ca),
                    '--out', str(archive), '--server-bin', str(reader)], env=env,
                    capture_output=True, pass_fds=(output.fileno(),), timeout=20)
            self.assertEqual(result.returncode, 0, 'actual fronted fixture did not complete')
            combined = result.stdout + result.stderr + trace.read_bytes()
            (root / 'install.log').write_bytes(combined)
            self.assertTrue(value not in combined, 'credential escaped actual body through stdout/stderr/log/trace')
            self.assertTrue(value not in capture.read_bytes(), 'credential crossed argv/environment')
            self.assertTrue(all(not row['startup_env'] for row in map(json.loads, capture.read_text().splitlines())), 'child inherited startup injection')
            self.assertEqual(stat.S_IMODE(archive.stat().st_mode), 0o600)
            self.assertEqual(archive.stat().st_uid, os.geteuid())
            with tarfile.open(archive) as bundle:
                config_member = next(item for item in bundle.getmembers() if item.name.endswith('/aegis-client.toml'))
                self.assertTrue(value in bundle.extractfile(config_member).read(), 'fixture did not exercise private token transport')

    def test_actual_body_with_real_startup_debug_trap(self):
        for bash in dict.fromkeys(['/bin/bash', shutil.which('bash')]):
            with self.subTest(bash=bash): self.case(bash)

    def test_body_reenabled_xtrace_cannot_expose_a_shell_token_variable(self):
        for bash in dict.fromkeys(['/bin/bash', shutil.which('bash')]):
            with self.subTest(bash=bash): self.case(bash, body_trace=True)


class ReaderContract(unittest.TestCase):
    def read(self, payload):
        with tempfile.TemporaryDirectory(prefix='fronted-reader-contract-') as directory:
            env = {'PATH': os.environ['PATH'], 'HOME': directory,
                   'QA_CAPTURE': str(Path(directory) / 'argv.jsonl')}
            return subprocess.run([sys.executable, '-I', '-B', '-c', READER,
                                   'installer-secret', 'token-stdin'], input=payload,
                                  env=env, capture_output=True, timeout=10)

    def test_exact_valid_utf8_bytes_including_spaces_and_limit(self):
        marker = secrets.token_hex(32).encode()
        cases = [('fixture-token', marker), ('spaces', b' ' + marker + b' '),
                 ('utf8-not-control', 'fixture\u2028value'.encode()),
                 ('format-not-control', 'fixture\u200bvalue'.encode()),
                 ('utf8-byte-limit', ('\u00e9' * 2048).encode()),
                 ('byte-limit', b' ' * 4096)]
        for label, payload in cases:
            with self.subTest(case=label):
                result = self.read(payload)
                self.assertTrue(result.returncode == 0, 'valid fixture reader input refused')
                self.assertTrue(result.stdout == payload, 'fixture reader normalized private input')
                self.assertTrue(result.stderr == b'', 'fixture reader emitted diagnostics')

    def test_every_control_empty_invalid_utf8_and_over_limit_refuse(self):
        marker = secrets.token_hex(32).encode()
        controls = [chr(c) for c in (*range(32), *range(127, 160))]
        cases = [('empty', b''), ('invalid-utf8', b'\xff'), ('over-limit', b' ' * 4097)]
        for index, control in enumerate(controls):
            for place in ('prefix', 'middle', 'suffix'):
                raw = control.encode()
                payload = raw + marker if place == 'prefix' else marker + raw if place == 'suffix' else marker[:8] + raw + marker[8:]
                cases.append((f'control-{index}-{place}', payload))
        for label, payload in cases:
            with self.subTest(case=label):
                result = self.read(payload)
                self.assertTrue(result.returncode != 0, 'invalid fixture reader input accepted')
                self.assertTrue(result.stdout == b'', 'fixture reader emitted rejected private input')
                self.assertTrue(result.stderr == b'', 'fixture reader exposed failure details')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-root', type=Path, default=ROOT)
    args, rest = parser.parse_known_args()
    SOURCE = args.source_root.resolve()
    unittest.main(argv=[sys.argv[0], *rest])
