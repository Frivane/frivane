#!/usr/bin/env python3
"""Actual installer owners/preambles with inert OS tools, no root/Cargo/network.

Only fixture-generated values are compared. Failures never print those values
or captured streams. This is not a full installed/service acceptance run.
"""
import argparse
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = ROOT
ENTRIES = ('install.sh', 'bootstrap-install.sh', 'install-server.sh',
           'scripts/render-client-bundle.sh', 'scripts/issue-fronted-bundle.sh', 'macos-template')
TOOL = '''import json, os, secrets, sys
from pathlib import Path
with open(os.environ['QA_ARGV'], 'a') as stream:
    stream.write(json.dumps({'tool': Path(sys.argv[0]).name, 'argv': sys.argv[1:],
        'env': {k: os.environ[k] for k in ('AUTH_TOKEN','SOCKS_TOKEN','BUNDLE_URL') if k in os.environ}})+'\\n')
if Path(sys.argv[0]).name == 'openssl':
    assert sys.argv[1:] == ['rand','-hex','32']
    value = secrets.token_hex(32)
    fd = os.open(os.environ['QA_GENERATED'], os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as stream: stream.write(value)
    print(value)
else:
    os.execv('/bin/'+Path(sys.argv[0]).name, [Path(sys.argv[0]).name]+sys.argv[1:])
'''


def entry_source(name):
    if name != 'macos-template':
        return (SOURCE_ROOT / name).read_text()
    text = (SOURCE_ROOT / 'scripts/build-macos-client-tarball.sh').read_text()
    return re.search(r'^cat > "\$\{BUNDLE_DIR\}/install-macos-client.sh" <<\'EOF\'\n(.*?)^EOF$',
                     text, re.M | re.S)[1]


def preamble(name):
    source = entry_source(name)
    end = re.search(r'^set -euo pipefail$', source, re.M).end()
    return source[:end] + '\n'


def function(source, name):
    return re.search(r'^' + name + r'\(\) \{\n.*?^\}\n', source, re.M | re.S)[0]


class InstallerSecretPrivacy(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='installer-private-', dir=Path(tempfile.gettempdir()).resolve())
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.source = (SOURCE_ROOT / 'install.sh').read_text()
        self.bash = shutil.which('bash')

    def fixture(self, entry, mode='normal', failure=False, socks=False):
        case = self.base / (entry.replace('/', '-') + mode + str(failure) + str(socks))
        case.mkdir(mode=0o700)
        tools = case / 'tools'; tools.mkdir()
        for name in ('openssl', 'cat', 'chmod'):
            file = tools / name
            file.write_text('#!' + sys.executable + ' -I\n' + TOOL)
            file.chmod(0o700)
        config = case / 'config.toml'
        if socks:
            config.write_text('[socks]\nlisten="127.0.0.1:1080"\nauth_user="aegis"\n')
            config.chmod(0o600)
        owners = ''.join(function(self.source, name) for name in (
            'random_token', 'server_install_path_pair_valid', 'write_server_config', 'inject_client_socks_auth_token'))
        kind = 'client' if socks else 'server'
        start = self.source.rindex('  cat <<EOF\n\nAEGIS ' + kind + ' installed')
        stop = self.source.index('  print_product_summary' if socks else '  print_systemd_followup', start)
        summary = self.source[start:stop]
        setup = '''
config_path="$1/config.toml"; bin_path="$1/bin"; state_dir="$1/state"
cert_dir="$1/certs"; install_manifest_path="$1/manifest"; runtime_events_path="$1/events"
helper_dir="$1/helpers"; privileged_dns_profile_installed=0; privileged_dns_example_path="$1/dns"
BUNDLE_OUT="$1/bundle"; BUNDLE_ARCHIVE_OUT="$1/bundle.tar.gz"
'''
        write = ('inject_client_socks_auth_token "$config_path"\n' if socks else
                 'AUTH_TOKEN="$(random_token)"\nwrite_server_config "$config_path" "$cert_dir/cert" "$cert_dir/key" "$AUTH_TOKEN" "127.0.0.1:8443" /socket /rpc.Service/Open "[]" "[]"\n')
        script = case / 'entry.sh'
        script.write_text(preamble(entry) + owners + setup + write + ('false\n' if failure else summary))
        if mode.startswith('startup_child'):
            child = case / 'child.sh'
            child.write_text('set -euo pipefail\n' + owners + setup + write + ('false\n' if failure else summary))
            script.write_text(preamble(entry) + '\n"$QA_BASH" "$1/child.sh" "$1"\n')
        env = {key: os.environ[key] for key in ('PATH', 'LANG') if key in os.environ}
        env.update(PATH=str(tools) + os.pathsep + env.get('PATH', '/usr/bin:/bin'),
                   QA_ARGV=str(case / 'argv.log'), QA_GENERATED=str(case / 'generated'), QA_BASH=self.bash)
        if mode.startswith('startup'):
            startup = case / 'startup.sh'
            startup.write_text("trap 'set -x' DEBUG\n")
            env.update(BASH_ENV=str(startup), ENV=str(startup), SHELLOPTS='xtrace:verbose:functrace')
        flags = []
        if mode == 'flags': flags = ['-xv']
        if mode == 'inherited': env['SHELLOPTS'] = 'xtrace:verbose'
        trace = case / 'trace.log'
        with trace.open('xb') as stream:
            env['BASH_XTRACEFD'] = str(stream.fileno())
            result = subprocess.run([self.bash, *flags, str(script), str(case)], env=env,
                                    capture_output=True, timeout=15, pass_fds=(stream.fileno(),))
        combined = result.stdout + result.stderr
        (case / 'install.log').write_bytes(combined)
        self.assertEqual(result.returncode, 1 if failure else 0, 'fixture owner did not reach expected outcome')
        parsed = tomllib.loads(config.read_text())
        value = parsed['socks']['auth_token'] if socks else parsed['auth_token']
        if not socks:
            self.assertTrue((case / 'generated').read_text() == value, 'entropy fixture not consumed by writer')
        self.assertTrue(bool(re.fullmatch(r'[0-9a-f]{64}', value)), 'fixture did not generate a credential')
        self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o600)
        self.assertEqual(config.stat().st_uid, os.geteuid())
        streams = combined + trace.read_bytes() + (case / 'install.log').read_bytes()
        self.assertTrue(value.encode() not in streams, 'generated credential leaked into output/log/trace')
        argv = case / 'argv.log'
        self.assertTrue(not argv.exists() or value.encode() not in argv.read_bytes(), 'credential crossed external argv/env')
        if not failure:
            self.assertTrue(str(config).encode() in result.stdout, 'summary must show config path, not a value')

    def test_normal_generated_secret_file_and_summaries(self):
        for socks in (False, True):
            with self.subTest(socks=socks): self.fixture('install.sh', socks=socks)

    def test_all_secret_entrypoints_disable_explicit_trace_before_generation(self):
        for entry in ENTRIES:
            with self.subTest(entry=entry): self.fixture(entry, mode='flags')

    def test_inherited_trace_and_failure_do_not_log_generated_value(self):
        for entry in ENTRIES:
            with self.subTest(entry=entry): self.fixture(entry, mode='inherited', failure=True)

    def test_real_bash_env_debug_trap_is_removed_before_any_secret(self):
        for index, bash in enumerate(dict.fromkeys(['/bin/bash', shutil.which('bash')])):
            self.bash = bash
            for entry in ENTRIES:
                with self.subTest(bash=bash, entry=entry): self.fixture(entry, mode='startup_' + str(index))

    def test_unprotected_child_bash_cannot_reread_the_callers_startup_file(self):
        for index, bash in enumerate(dict.fromkeys(['/bin/bash', shutil.which('bash')])):
            self.bash = bash
            for entry in ENTRIES:
                with self.subTest(bash=bash, entry=entry): self.fixture(entry, mode='startup_child_' + str(index))

    def test_full_public_entrypoints_help_turns_trace_off(self):
        for name in ENTRIES[:3]:
            with self.subTest(entry=name):
                args = ['client', '--help'] if name == 'install.sh' else ['--help']
                result = subprocess.run([self.bash, '-x', str(SOURCE_ROOT / name), *args],
                                        env={'PATH': os.environ['PATH'], 'HOME': str(self.base), 'LANG': 'C'},
                                        capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0)
                self.assertTrue(b'+ usage' not in result.stderr, 'entrypoint left tracing enabled')

    def test_rejected_values_are_not_echoed_by_the_installer(self):
        value = secrets.token_hex(32)
        for name, args in [('install.sh', ['client', value]),
                           ('install-server.sh', ['--auth-token', value]),
                           ('scripts/issue-fronted-bundle.sh', [value])]:
            with self.subTest(entry=name):
                result = subprocess.run([self.bash, '-x', str(SOURCE_ROOT / name), *args],
                                        env={'PATH': os.environ['PATH'], 'HOME': str(self.base), 'LANG': 'C'},
                                        capture_output=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(value.encode() not in result.stdout + result.stderr,
                                'rejected synthetic option value entered installer diagnostics')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-root', type=Path, default=ROOT)
    args, rest = parser.parse_known_args()
    SOURCE_ROOT = args.source_root.resolve()
    unittest.main(argv=[sys.argv[0], *rest])
