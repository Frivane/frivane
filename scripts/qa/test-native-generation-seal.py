#!/usr/bin/env python3
"""Actual installed SOCKS seal on one pristine, disposable GitHub Linux runner."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import time


def diagnostic_excerpt(raw, private_values):
    """Only this disposable fixture's generated credentials may be inputs."""
    text = raw.decode('utf-8', errors='replace')
    text = re.sub(r'\x1b\[[0-9;]*m', '', text)
    text = re.sub(r'-----BEGIN [^\n]*PRIVATE KEY-----.*?(?:-----END [^\n]*PRIVATE KEY-----|\Z)',
                  '<private-key-redacted>', text, flags=re.S)
    for value in private_values:
        if value:
            text = text.replace(value, '<credential-redacted>')
    text = re.sub(r'(?im)(\b(?:auth_token|password|private_key|secret|token)\s*[:=]\s*)[^\r\n]+',
                  r'\1<credential-redacted>', text)
    text = re.sub(r'[0-9a-fA-F]{32,}', '<digest-or-credential-redacted>', text)
    return '\n'.join(text.splitlines()[-48:])[:8192]


def diagnostic_lines(raw):
    return [line for line in raw.decode('utf-8', errors='replace').splitlines()
            if re.fullmatch(r'(?:AUTO_[A-Z0-9_]+|AEGIS_INSTALL_REFUSED) (?:[a-z_]+=[a-zA-Z0-9_:-]+ ?)+', line)]


def finish_cleanup(receipt, cleanup, timer):
    # Publish overall success only after the independently armed cleanup and
    # fresh PID1 readback have completed. Any refusal retains passed=False.
    subprocess.run(['/usr/bin/python3', '-I', '-B', str(cleanup)], timeout=40, check=True)
    subprocess.run(['systemctl', 'stop', timer+'.timer'], timeout=15, check=True)
    assert subprocess.run(['systemctl', 'is-active', timer+'.timer'],
                          capture_output=True, text=True, timeout=10).stdout.strip() == 'inactive'
    receipt['cleanup_completed'] = True
    receipt['passed'] = receipt.get('product_checks_passed') is True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--admin-root', type=Path, required=True)
    parser.add_argument('--client-deb', type=Path, required=True)
    parser.add_argument('--source-sha', required=True)
    parser.add_argument('--evidence', type=Path, required=True)
    args = parser.parse_args()
    assert os.geteuid() == 0 and os.uname().sysname == 'Linux'
    assert os.environ.get('GITHUB_ACTIONS') == 'true'
    assert os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted'
    assert args.source_sha == os.environ.get('GITHUB_SHA')
    assert re.fullmatch('[0-9a-f]{40}', args.source_sha)
    assert Path('/proc/1/comm').read_text().strip() == 'systemd'
    repo = Path(__file__).resolve().parents[2]
    assert subprocess.check_output(['git', '-c', f'safe.directory={repo}', '-C', str(repo),
                                    'rev-parse', 'HEAD'], text=True).strip() == args.source_sha
    os.umask(0o077)
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    assert not args.evidence.exists()
    occupied = [path for path in (
        '/etc/aegis', '/var/lib/aegis-auto', '/var/lib/aegis-client',
        '/var/lib/aegis-install', '/usr/local/bin/aegis-client',
        '/run/aegis-installer-config-snapshots') if os.path.lexists(path)]
    units = bool(subprocess.check_output(['systemctl', 'list-units', '--all', '--no-legend',
                                        '--plain', 'aegis*'], text=True).strip())
    if occupied or units:
        failure = {'source_commit': args.source_sha, 'passed': False,
                   'preflight': 'canonical_paths_not_pristine',
                   'occupied_paths': occupied, 'aegis_units_present': units,
                   'host_mutated': False}
        args.evidence.write_text(json.dumps(failure, indent=2)+'\n')
        os.chown(args.evidence, int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID']))
        raise RuntimeError('native seal fixture requires pristine paths and units')
    assert shutil.disk_usage('/var/lib').free > 1_000_000_000
    os.umask(0o077)
    work = Path('/var/lib/aegis-native-seal-fixture')
    work.mkdir(mode=0o700)
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    assert not args.evidence.exists()
    admin = args.admin_root.resolve()
    deb = args.client_deb.resolve()
    assert admin.is_dir() and deb.is_file()
    for entry in (admin, *admin.rglob('*'), deb):
        assert not entry.is_symlink()
        os.chown(entry, 0, 0)
        entry.chmod(entry.stat().st_mode & ~0o022)
    # Release-layout admission requires root-owned ancestors too. RunnerTemp
    # is owned by the runner, so move the actual built fixture under /var/lib.
    admin = Path(shutil.move(str(admin), str(work/admin.name)))
    deb = Path(shutil.move(str(deb), str(work/deb.name)))
    receipt = {'source_commit': args.source_sha, 'platform': 'native-linux-root-systemd',
               'mode': 'socks-only', 'steps': [], 'passed': False,
               'client_sha256': hashlib.sha256((admin/'bin/aegis-client').read_bytes()).hexdigest(),
               'deb_sha256': hashlib.sha256(deb.read_bytes()).hexdigest()}

    private_values = []

    def call(name, argv, seconds=30, env=None, input_bytes=None):
        start = time.monotonic()
        so, se = work/(name+'.stdout'), work/(name+'.stderr')
        with so.open('xb') as output, se.open('xb') as error:
            try:
                result = subprocess.run(argv, stdout=output, stderr=error, timeout=seconds, env=env,
                                        **({'stdin': subprocess.DEVNULL} if input_bytes is None
                                           else {'input': input_bytes}))
                rc = result.returncode
            except subprocess.TimeoutExpired:
                rc = 124
        diagnostic = diagnostic_lines(se.read_bytes())
        receipt['steps'].append({'name': name, 'rc': rc, 'seconds': time.monotonic()-start,
                                'stdout_sha256': hashlib.sha256(so.read_bytes()).hexdigest(),
                                'stderr_sha256': hashlib.sha256(se.read_bytes()).hexdigest(),
                                'diagnostics': diagnostic,
                                'stderr_excerpt_redacted': diagnostic_excerpt(se.read_bytes(), private_values) if rc else ''})
        assert rc == 0, 'native seal stage failed: '+name
        return so.read_bytes()

    cleanup = work/'cleanup.py'
    cleanup.write_text("""import subprocess
p=subprocess.check_output(['systemctl','list-units','--all','--no-legend','--plain','aegis*'],text=True)
rows=[l.split() for l in p.splitlines() if l.split() and l.split()[0].startswith('aegis')]
own=('aegis-native-seal-cleanup.service','aegis-native-seal-cleanup.timer')
units=[r[0] for r in rows if r[0] not in own and r[2] not in ('inactive','failed')]
result=subprocess.run(['systemctl','stop',*units],timeout=30,capture_output=True) if units else None
missing=[]
for row in rows:
 if row[0] in own:continue
 raw=subprocess.check_output(['systemctl','show',row[0],'-p','LoadState','-p','ActiveState','-p','MainPID','-p','ControlPID'],text=True,timeout=3)
 props=dict(l.split('=',1) for l in raw.splitlines())
 assert props['ActiveState'] in ('inactive','failed') and props.get('MainPID','0')==props.get('ControlPID','0')=='0'
 if row[0] in units and props['LoadState']=='not-found':missing.append(row[0])
assert result is None or result.returncode==0 or result.returncode==5 and missing
""")
    cleanup.chmod(0o500)
    timer = 'aegis-native-seal-cleanup'
    armed = False
    try:
        call('arm-independent-cleanup', ['systemd-run', '--unit='+timer, '--on-active=600s',
                                         '/usr/bin/python3', '-I', '-B', str(cleanup)])
        armed = True
        version = call('client-version', [str(admin/'bin/aegis-client'), '--version']).decode().strip()
        assert args.source_sha in version
        feature_match = re.search(r'features ([a-z0-9_,.-]+), cargo-lock [0-9a-f]{64}', version)
        assert feature_match is not None
        features = feature_match.group(1).split(',')
        assert set(features) == {'raw-socket', 'chrome-like-tls', 'chrome-like-quic'}
        receipt.update(client_version=version, client_features=features)
        certs = work/'certs'
        call('relay-materials', ['bash', str(repo/'scripts/generate-relay-materials.sh'),
                                str(certs), 'relay.native-seal.invalid', '127.0.0.1'])
        token = secrets.token_hex(32)
        socks_token = secrets.token_hex(32)
        private_values.extend((token, socks_token))
        server = work/'server.toml'
        server.write_text(f'listen = "127.0.0.1:24443"\ncert = "{certs}/server.pem"\n'
                          f'key = "{certs}/server-key.pem"\nauth_token = "{token}"\nfallback = "close"\n')
        call('relay-start', ['systemd-run', '--unit=aegis-native-seal-relay',
                            '--property=RuntimeMaxSec=600s', str(admin/'bin/aegis-server'),
                            '--config', str(server)])
        bundle = work/'bundle'
        call('client-bundle', ['bash', str(admin/'scripts/render-client-bundle.sh'),
                               str(bundle), '127.0.0.1:24443', 'relay.native-seal.invalid',
                               '--auth-token-stdin', str(certs/'ca.pem'),
                               str(admin/'bin/aegis-server'), '', 'grpc_stream'],
             input_bytes=token.encode())
        config = bundle/'aegis-client.toml'
        before = config.read_text()
        needle = '[socks]\nlisten = "127.0.0.1:1080"\n'
        assert before.count(needle) == 1
        config.write_text(before.replace(needle, needle+f'auth_token = "{socks_token}"\n'))
        # Hosted images allow the runner to write /usr/local. Provision the
        # disposable fixture's standard root prefix before package installation.
        # Product held_root_file admission remains unchanged.
        receipt['fixture_prefix_provisioning'] = []
        for name in ('/usr', '/usr/local', '/usr/local/bin', '/usr/local/lib'):
            path = Path(name)
            before = path.lstat()
            row = {'path': name, 'before_uid': before.st_uid, 'before_gid': before.st_gid,
                   'before_mode': oct(stat.S_IMODE(before.st_mode))}
            receipt['fixture_prefix_provisioning'].append(row)
            assert stat.S_ISDIR(before.st_mode) and not stat.S_ISLNK(before.st_mode)
            if name == '/usr':
                assert before.st_uid == before.st_gid == 0 and not before.st_mode & 0o022
            else:
                os.chown(path, 0, 0)
                path.chmod(0o755)
            after = path.lstat()
            assert after.st_uid == after.st_gid == 0 and not after.st_mode & 0o022
            row.update(after_uid=after.st_uid, after_gid=after.st_gid,
                       after_mode=oct(stat.S_IMODE(after.st_mode)))
        call('passive-dpkg', ['/usr/bin/dpkg', '--force-confmiss', '-i', str(deb)], 90)
        installed = Path('/usr/local/bin/aegis-client')
        assert hashlib.sha256(installed.read_bytes()).hexdigest() == receipt['client_sha256']
        environment = dict(os.environ, AEGIS_INSTALL_NONINTERACTIVE='1', AEGIS_NO_BANNER='1',
                           PATH='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin')
        raw = call('normal-install', ['bash', str(admin/'install.sh'), 'client',
                                     '--profile', 'socks-only', '--bundle', str(bundle)], 240, environment)
        assert json.loads(raw) == {'status': 'terminal_active'}
        # The real coordinator awaits auto-seal-generation before emitting
        # terminal_active. Preserve that seal; a later report is not a reseal
        # authorization for the immutable generation leaf.
        control = Path('/var/lib/aegis-auto/control')
        stage = Path(json.loads((control/'current.json').read_bytes())['stage'])
        sealed = json.loads((control/'generation.json').read_bytes())
        assert sealed['report']['stage']['mode'] == 'socks-only'
        snapshot_sha = sealed['boot_snapshot_sha256']
        assert re.fullmatch('[0-9a-f]{64}', snapshot_sha)
        snapshot = control/'boot-snapshots'/('snapshot-'+snapshot_sha+'.json')
        assert hashlib.sha256(snapshot.read_bytes()).hexdigest() == snapshot_sha
        receipt.update(normal_install_automatic_seal_verified=True,
                       generation_sha256=hashlib.sha256((control/'generation.json').read_bytes()).hexdigest(),
                       boot_snapshot_sha256=snapshot_sha)
        # This production command calls read_history(), verify_boot_source(),
        # then the live StageGuard/PID1 inspector under its real InstallLock.
        verified = json.loads(call('read-history-and-verify-boot-source',
                                   [str(installed), 'auto-verify-current-socks'], 30))
        assert verified['stage'] == str(stage)
        assert verified['candidate_sha256'] == receipt['client_sha256']
        receipt.update(product_checks_passed=True, generation_sha256=hashlib.sha256((control/'generation.json').read_bytes()).hexdigest(),
                       boot_snapshot_sha256=snapshot_sha, read_history_and_verify_boot_source=True)
    finally:
        try:
            if armed:
                finish_cleanup(receipt, cleanup, timer)
        finally:
            args.evidence.write_text(json.dumps(receipt, indent=2)+'\n')
            os.chown(args.evidence, int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID']))
            print(json.dumps(receipt), flush=True)


if __name__ == '__main__':
    main()
