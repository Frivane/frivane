#!/usr/bin/python3
"""Read-only clock/interface samples from two identified QA hosts.

Invoke before and after a probe phase; retain each unique receipt. This never
starts or stops a VM, changes its clock, or grants installed acceptance.
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import shlex
import stat
import subprocess
import time

LIMA = '/opt/homebrew/bin/limactl'
# The uplink is the sole interface named by the guest's main-table IPv4 default
# routes (/proc/net/route, same netns as netns_ino): eth0 on Lima/public hosts,
# enp0s1 on Ubuntu KVM guests. Zero or several such interfaces are refused.
CODE = '''import json,os,socket,time
from pathlib import Path
assert os.geteuid()==0
rows=[row.split() for row in Path('/proc/net/route').read_text().splitlines()[1:]]
uplinks={row[0] for row in rows if len(row)>=8 and row[1]==row[7]=='00000000' and int(row[3],16)&1}
assert len(uplinks)==1,'guest_default_route_uplink_not_unique'
uplink=uplinks.pop()
print(json.dumps({'unix_ns':time.time_ns(),'monotonic_ns':time.monotonic_ns(),
 'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
 'netns_ino':os.stat('/proc/self/ns/net').st_ino,'uplink':uplink,
 'interfaces':{name:socket.if_nametoindex(name) for name in ('lo',uplink)}},sort_keys=True))
'''
SSH = '/usr/bin/ssh'
WRAPPER = '''import contextlib,io,json,os,socket,sys,time
from pathlib import Path
print(json.dumps({'ready':'aegis-clock-v1'}),flush=True)
for line in sys.stdin:
 request=json.loads(line)
 assert set(request)=={'nonce','ordinal'} and isinstance(request['nonce'],str)
 assert len(request['nonce'])==32 and isinstance(request['ordinal'],int)
 output=io.StringIO()
 with contextlib.redirect_stdout(output):
  exec(compile(sys.argv[1],'<aegis-clock-code>','exec'),{})
 guest=json.loads(output.getvalue())
 print(json.dumps({'nonce':request['nonce'],'ordinal':request['ordinal'],'guest':guest},sort_keys=True),flush=True)
'''
SAFE_SSH_DIRECTIVES = {
    'batchmode', 'connecttimeout', 'controlmaster', 'controlpath', 'host',
    'hostname', 'identitiesonly', 'identityfile', 'kbdinteractiveauthentication',
    'passwordauthentication', 'preferredauthentications',
    'stricthostkeychecking', 'user', 'port', 'userknownhostsfile',
    'serveraliveinterval', 'serveralivecountmax', 'loglevel', 'hashknownhosts',
    # Local source address only (e.g. rootless QEMU hostfwd admits 127.0.0.2).
    # It runs nothing and cannot change the peer, host key or forwarding.
    'bindaddress',
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def directory_chain(path, leaf_mode=None):
    assert path.is_absolute() and '..' not in path.parts
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd); fd = child
            info = os.fstat(fd)
            assert info.st_uid in (0, os.getuid()) and not stat.S_IMODE(info.st_mode) & 0o022
        info = os.fstat(fd)
        if leaf_mode is not None:
            assert info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == leaf_mode
    finally:
        os.close(fd)


def read_identity(base, role):
    path = base/role/'vm-identity.json'
    directory_chain(path.parent, 0o700)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        assert stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
        assert before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o600 and 0 < before.st_size <= 4096
        raw = os.read(fd, 4097); after = os.fstat(fd)
        assert len(raw) == before.st_size
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        assert all(getattr(before, key) == getattr(after, key) for key in fields)
    finally:
        os.close(fd)
    identity = json.loads(raw)
    assert set(identity) == {'role', 'vm', 'dir', 'dev', 'ino'} and identity['role'] == role
    assert re.fullmatch(r'aegis-b03-install-[0-9]{8}-'+role+r'-r[0-9]+', identity['vm'])
    assert identity['dir'] == str(Path.home()/'.lima'/identity['vm'])
    assert all(type(identity[k]) is int and identity[k] > 0 for k in ('dev', 'ino'))
    return raw, identity


def protected_file(path, maximum):
    directory_chain(path.parent, 0o700 if path.name == 'host-identity.json' else None)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        assert (stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid() and
                before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o600 and
                0 < before.st_size <= maximum)
        raw = os.read(fd, maximum+1)
        after = os.fstat(fd)
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink',
                  'st_size', 'st_mtime_ns', 'st_ctime_ns')
        assert len(raw) == before.st_size and all(
            getattr(before, key) == getattr(after, key) for key in fields)
        return raw
    finally:
        os.close(fd)


def read_host_identity(base, role, config, config_sha):
    path = base/role/'host-identity.json'
    raw = protected_file(path, 4096)
    identity = json.loads(raw)
    assert set(identity) == {'role', 'ssh_alias', 'ssh_config_sha256', 'expected_boot'}
    assert identity['role'] == role and identity['ssh_config_sha256'] == config_sha
    assert re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', identity['ssh_alias'])
    assert re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', identity['expected_boot'])
    assert sha(protected_file(config, 65536)) == config_sha
    return raw, identity


def admit_ssh_config(raw, aliases):
    """Reject command-bearing OpenSSH config, includes and implicit host aliases."""
    text = raw.decode('utf-8', errors='strict')
    assert '\x00' not in text and '\r' not in text
    declared = set()
    for line in text.splitlines():
        tokens = shlex.split(line, comments=True, posix=True)
        if not tokens:
            continue
        key = tokens[0].lower()
        assert key in SAFE_SSH_DIRECTIVES, 'ssh_config_directive_refused'
        assert len(tokens) >= 2 and (key == 'host' or len(tokens) == 2)
        if key == 'bindaddress':
            try:
                ipaddress.ip_address(tokens[1])
            except ValueError:
                raise AssertionError('ssh_bindaddress_not_literal') from None
        if key == 'host':
            for alias in tokens[1:]:
                assert re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', alias)
                declared.add(alias)
    assert len(aliases) == 2 and len(set(aliases)) == 2
    assert set(aliases).issubset(declared), 'ssh_alias_not_explicit'


def admit_public_roles(identities, config_raw, client_boot, server_boot):
    aliases = [identities[role][1]['ssh_alias'] for role in ('client', 'server')]
    boots = [identities[role][1]['expected_boot'] for role in ('client', 'server')]
    admit_ssh_config(config_raw, aliases)
    assert len(set(boots)) == 2, 'public_roles_same_boot'
    assert boots == [client_boot, server_boot], 'public_role_boot_mismatch'


def admit_interfaces(guest):
    """Require exactly lo plus the one guest-detected uplink, distinct and positive."""
    uplink, interfaces = guest.get('uplink'), guest.get('interfaces')
    # Same name rule as packet_observer --uplink: no loopback, product, tunnel,
    # veth or bridge device can stand in for the physical uplink.
    assert (type(uplink) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', uplink) and
            uplink != 'lo' and not uplink.startswith(('aegis', 'tun', 'veth', 'br-'))), \
        'guest_uplink_refused'
    assert type(interfaces) is dict and set(interfaces) == {'lo', uplink}, 'guest_interfaces_refused'
    assert all(type(value) is int and value > 0 for value in interfaces.values())
    assert interfaces['lo'] != interfaces[uplink], 'guest_interfaces_refused'


def ssh_argv(alias, config):
    # Explicit options override ordinary config defaults and disable sharing.
    remote = 'python3 -I -B -u -c ' + shlex.quote(WRAPPER) + ' ' + shlex.quote(CODE)
    return [SSH, '-T', '-F', str(config), '-o', 'StrictHostKeyChecking=yes',
            '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
            '-o', 'ConnectTimeout=12', '-o', 'ControlMaster=no',
            '-o', 'ControlPath=none', '-o', 'ControlPersist=no',
            '-o', 'NumberOfPasswordPrompts=0', '-o', 'ClearAllForwardings=yes',
            '-o', 'ForwardAgent=no', '-o', 'PermitLocalCommand=no', alias, remote]


def read_line(proc, pending, seconds):
    deadline = time.monotonic()+seconds
    while b'\n' not in pending:
        remaining = deadline-time.monotonic()
        assert remaining > 0, 'ssh_clock_line_timeout'
        ready, _, _ = select.select([proc.stdout], [], [], remaining)
        assert ready, 'ssh_clock_line_timeout'
        chunk = os.read(proc.stdout.fileno(), 4096)
        assert chunk, 'ssh_clock_stream_closed'
        pending += chunk
        assert len(pending) <= 8192, 'ssh_clock_line_oversize'
    line, pending = pending.split(b'\n', 1)
    assert 0 < len(line) <= 4096, 'ssh_clock_line_size'
    return json.loads(line), pending


def ssh_samples(identity, config, expected_boot, launch=subprocess.Popen):
    assert identity['expected_boot'] == expected_boot
    proc = launch(ssh_argv(identity['ssh_alias'], config), stdin=subprocess.PIPE,
                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
    pending = b''
    try:
        ready, pending = read_line(proc, pending, 10)  # SSH setup is outside clock measurement.
        assert ready == {'ready':'aegis-clock-v1'}
        samples = []
        for ordinal in range(3):
            nonce = os.urandom(16).hex()
            before, mono_before = time.time_ns(), time.monotonic_ns()
            proc.stdin.write((json.dumps({'nonce':nonce,'ordinal':ordinal})+'\n').encode())
            answer, pending = read_line(proc, pending, 10)
            mono_after, after = time.monotonic_ns(), time.time_ns()
            assert set(answer) == {'nonce','ordinal','guest'}
            assert answer['nonce'] == nonce and answer['ordinal'] == ordinal
            guest = answer['guest']
            assert type(guest) is dict and guest['boot_id'] == expected_boot
            admit_interfaces(guest)
            assert all(type(guest[key]) is int and guest[key] > 0
                       for key in ('unix_ns','monotonic_ns','netns_ino'))
            assert after >= before and abs((after-before)-(mono_after-mono_before)) <= 10000000, 'host_clock_step'
            bound_ns = max(abs(guest['unix_ns']-before), abs(guest['unix_ns']-after))
            samples.append(dict(host_before_ns=before, host_after_ns=after,
                                host_monotonic_before_ns=mono_before, host_monotonic_after_ns=mono_after,
                                guest=guest, stdout_sha256=sha(json.dumps(answer,sort_keys=True).encode()),
                                nonce=nonce, ordinal=ordinal, transport_wrapper_sha256=sha(WRAPPER.encode()),
                                round_trip_ms=round((mono_after-mono_before)/1000000,6),
                                maximum_absolute_clock_offset_ms=round(bound_ns/1000000,6)))
        proc.stdin.close()
        assert proc.wait(timeout=10) == 0 and not pending, 'ssh_clock_exit_refused'
        return samples
    finally:
        if not proc.stdin.closed:
            proc.stdin.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        proc.stdout.close()


def current_identity(rows, identity):
    current = [r for r in rows if r['name'] == identity['vm']]
    assert len(current) == 1 and current[0]['status'] == 'Running'
    assert current[0]['dir'] == identity['dir']
    directory_chain(Path(identity['dir']))
    directory = Path(identity['dir']).lstat()
    assert stat.S_ISDIR(directory.st_mode) and directory.st_uid == os.getuid()
    assert (directory.st_dev, directory.st_ino) == (identity['dev'], identity['ino'])


def check_samples(samples):
    assert len(samples) == 3
    first = samples[0]['guest']
    for sample in samples:
        assert sample['maximum_absolute_clock_offset_ms'] <= 250, 'guest_clock_offset_unbounded'
        guest = sample['guest']
        assert all(guest[k] == first[k] for k in ('boot_id', 'netns_ino', 'uplink', 'interfaces'))
    for a, b in zip(samples, samples[1:]):
        assert a['guest']['monotonic_ns'] < b['guest']['monotonic_ns']
        wall = b['guest']['unix_ns']-a['guest']['unix_ns']
        elapsed = b['guest']['monotonic_ns']-a['guest']['monotonic_ns']
        assert wall > 0 and abs(wall-elapsed) <= 10000000, 'guest_clock_step'
    return max(s['maximum_absolute_clock_offset_ms'] for s in samples)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--base', type=Path, required=True)
    parser.add_argument('--label', required=True)
    parser.add_argument('--client-boot', required=True)
    parser.add_argument('--server-boot', required=True)
    parser.add_argument('--ssh-config', type=Path,
                        help='operator-private SSH config for the explicit public-host transport')
    args = parser.parse_args()
    os.umask(0o077)
    assert args.base.is_absolute() and re.fullmatch(r'[A-Za-z0-9-]+', args.label)
    directory_chain(args.base, 0o700)
    destination = args.base/(args.label+'.json')
    assert not os.path.lexists(destination)
    public = args.ssh_config is not None
    if public:
        assert args.ssh_config.is_absolute() and '..' not in args.ssh_config.parts
        config_raw = protected_file(args.ssh_config, 65536)
        config_sha = sha(config_raw)
        rows = None
    else:
        rows = [json.loads(line) for line in subprocess.check_output(
            [LIMA, 'list', '--json'], text=True, timeout=10).splitlines()]
    proof = dict(schema='aegis_b03_bound_guest_clock_readback_v1',
                 source='independently_executed_bound_guest_clock_readback',
                 source_sha256=sha(Path(__file__).read_bytes()), guest_code_sha256=sha(CODE.encode()),
                 roles={}, accepted_cells=0)
    if public:
        proof['transport'] = 'ssh-public'
        proof['transport_wrapper_sha256'] = sha(WRAPPER.encode())
        proof['ssh_config_sha256'] = config_sha
    identities = {}
    if public:
        for role in ('client', 'server'):
            identities[role] = read_host_identity(args.base, role, args.ssh_config, config_sha)
        admit_public_roles(identities, config_raw, args.client_boot, args.server_boot)
    for role in ('client', 'server'):
        raw, identity = (identities[role] if public else read_identity(args.base, role))
        identities[role] = (raw, identity)
        if not public:
            current_identity(rows, identity)
        expected_boot = getattr(args, role+'_boot')
        assert re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', expected_boot)
        assert not public or identity['expected_boot'] == expected_boot
        if public:
            samples = ssh_samples(identity, args.ssh_config, expected_boot)
        else:
            samples = []
            for _ in range(3):
                before, mono_before = time.time_ns(), time.monotonic_ns()
                result = subprocess.run([LIMA, 'shell', identity['vm'], 'sudo',
                                         'python3', '-I', '-B', '-c', CODE],
                                        stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
                mono_after, after = time.monotonic_ns(), time.time_ns()
                assert result.returncode == 0 and not result.stderr and 0 < len(result.stdout) <= 4096
                guest = json.loads(result.stdout)
                assert guest['boot_id'] == expected_boot
                admit_interfaces(guest)
                assert all(type(guest[key]) is int and guest[key] > 0 for key in ('unix_ns', 'monotonic_ns', 'netns_ino'))
                assert after >= before and abs((after-before)-(mono_after-mono_before)) <= 10000000, 'host_clock_step'
                bound_ns = max(abs(guest['unix_ns']-before), abs(guest['unix_ns']-after))
                samples.append(dict(host_before_ns=before, host_after_ns=after,
                                    host_monotonic_before_ns=mono_before, host_monotonic_after_ns=mono_after,
                                    guest=guest, stdout_sha256=sha(result.stdout),
                                    round_trip_ms=round((mono_after-mono_before)/1000000, 6),
                                    maximum_absolute_clock_offset_ms=round(bound_ns/1000000, 6)))
        bound = check_samples(samples)
        first = samples[0]['guest']
        proof['roles'][role] = dict(identity_sha256=sha(raw), boot_id=expected_boot,
                                   netns_ino=first['netns_ino'],
                                   interfaces=first['interfaces'], samples=samples,
                                   maximum_absolute_guest_clock_offset_ms=bound)
        if public:
            proof['roles'][role]['ssh_alias'] = identity['ssh_alias']
    after_rows = None if public else [json.loads(line) for line in subprocess.check_output(
        [LIMA, 'list', '--json'], text=True, timeout=10).splitlines()]
    for role, (raw, identity) in identities.items():
        if public:
            assert read_host_identity(args.base, role, args.ssh_config, config_sha)[0] == raw
            assert sha(protected_file(args.ssh_config, 65536)) == config_sha
        else:
            assert read_identity(args.base, role)[0] == raw
            current_identity(after_rows, identity)
    proof['maximum_absolute_guest_clock_offset_ms'] = max(
        role['maximum_absolute_guest_clock_offset_ms'] for role in proof['roles'].values())
    with destination.open('x') as stream:
        json.dump(proof, stream, sort_keys=True); stream.write('\n'); stream.flush(); os.fsync(stream.fileno())
    parent = os.open(args.base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    print(json.dumps({'receipt':destination.name, 'sha256':sha(destination.read_bytes()),
                      'maximum_absolute_guest_clock_offset_ms':proof['maximum_absolute_guest_clock_offset_ms'],
                      'accepted_cells':0}, sort_keys=True))


if __name__ == '__main__':
    main()
