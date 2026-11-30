#!/usr/bin/python3
"""Private r4 endpoint packet observer; no product or routing mutation."""

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import time

ROOT = None
READY_PATH = None
LABEL = None
SOURCE = Path(__file__).absolute()
FILTER = None
READY_SHA = None
READY_EXPIRES = None
ENDPOINT_ADDRESSES = None
UPLINK = 'eth0'


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def command(argv, timeout=10):
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                            timeout=timeout, check=False)
    require(result.returncode == 0 and len(result.stdout) <= 65536 and
            len(result.stderr) <= 4096, 'observer_command_refused:' + Path(argv[0]).name)
    return result.stdout


def protected(path, mode, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == before.st_gid == 0 and
                before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == mode and
                0 < before.st_size <= limit, 'observer_file_refused')
        raw = os.read(fd, limit + 1)
        after = os.fstat(fd)
        keys = ('st_dev', 'st_ino', 'st_uid', 'st_gid', 'st_mode', 'st_nlink',
                'st_size', 'st_mtime_ns', 'st_ctime_ns')
        require(len(raw) == before.st_size and
                all(getattr(before, key) == getattr(after, key) for key in keys),
                'observer_file_changed')
        return raw
    finally:
        os.close(fd)


def ready_binding(path):
    require(path.is_absolute() and '..' not in path.parts, 'observer_ready_path_refused')
    directory = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=directory)
            os.close(directory)
            directory = child
        parent = os.fstat(directory)
        require(parent.st_uid == parent.st_gid == 0 and
                stat.S_IMODE(parent.st_mode) == 0o700, 'observer_ready_parent_refused')
        raw = protected(path, 0o600, 65536)
    finally:
        os.close(directory)
    return parse_ready(raw)


def parse_ready(raw):
    ready = json.loads(raw)
    require(ready['schema'] == 'aegis_b03_six_endpoint_fixture_v1' and
            ready['fixture_only'] is True and ready['operator_compatible'] is True and
            set(ready['probes']) == {'tcp4', 'tcp6', 'udp4', 'udp6', 'dns4', 'dns6'} and
            set(ready['dns_tcp']) == {'dns_tcp4', 'dns_tcp6'} and
            type(ready['expires_unix']) is int and ready['expires_unix'] > time.time() + 8,
            'observer_ready_shape_refused')
    addresses, ports = set(), set()
    for family in (4, 6):
        family_addresses = set()
        for key in ('tcp', 'udp', 'dns', 'dns_tcp'):
            endpoint = ready['dns_tcp' if key == 'dns_tcp' else 'probes'][key + str(family)]
            require(set(endpoint) == {'address', 'port'} and
                    type(endpoint['port']) is int and 1 <= endpoint['port'] <= 65535,
                    'observer_endpoint_shape_refused')
            address = ipaddress.ip_address(endpoint['address'])
            require(address.version == family and address.is_global and
                    not address.is_multicast and not address.is_unspecified and
                    not address.is_loopback and not address.is_reserved and
                    getattr(address, 'scope_id', None) is None and
                    (key not in ('dns', 'dns_tcp') or endpoint['port'] == 53),
                    'observer_endpoint_address_refused')
            family_addresses.add(str(address))
            ports.add(endpoint['port'])
        require(len(family_addresses) == 1, 'observer_endpoint_family_refused')
        addresses.update(family_addresses)
    host_terms = ' or '.join('host ' + address for address in sorted(addresses))
    port_terms = ' or '.join('port ' + str(port) for port in sorted(ports))
    # Cell carriage/absence is proved by endpoint tuples and unique payloads.
    # Shared relay443 may carry unrelated clients and is not captured here.
    # Outer transport diagnosis uses a separate explicit source-scoped window.
    return (sha(raw), ready['expires_unix'], sorted(addresses),
            '((' + host_terms + ') and (' + port_terms + '))')


def source_sha256():
    parent = SOURCE.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == parent.st_gid == 0 and
            stat.S_IMODE(parent.st_mode) == 0o700, 'observer_source_parent_refused')
    return sha(protected(SOURCE, 0o600, 65536))


def write_once(path, record):
    raw = (json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n').encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    require(protected(path, 0o600, 8192) == raw, 'observer_receipt_changed')
    return sha(raw)


def boot():
    raw = Path('/proc/sys/kernel/random/boot_id').read_text()
    require(re.fullmatch(r'[0-9a-f-]{36}\n', raw), 'observer_boot_refused')
    return raw[:-1]


def name(role):
    require(role in ('server', 'client'), 'observer_role_refused')
    require(LABEL is not None, 'observer_label_missing')
    return 'b03-' + role + '-packets-r4-' + LABEL + '.service'


def configure(label, ready_path, uplink='eth0'):
    global ROOT, READY_PATH, LABEL, FILTER, READY_SHA, READY_EXPIRES, ENDPOINT_ADDRESSES, UPLINK
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', uplink) and
            uplink != 'lo' and not uplink.startswith(('aegis', 'tun', 'veth', 'br-')),
            'observer_uplink_refused')
    UPLINK = uplink
    READY_PATH = ready_path
    require(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?', label) and
            len(label) <= 40, 'observer_label_refused')
    LABEL = label
    ROOT = Path('/root/b03-packets-r4-' + label)
    READY_SHA, READY_EXPIRES, ENDPOINT_ADDRESSES, FILTER = ready_binding(ready_path)


def argv():
    return ['/usr/bin/tcpdump', '-Z', 'root', '-i', 'any', '-nn', '-s', '0',
            '-U', '-w', str(ROOT / 'traffic.pcap'), FILTER]


def claim_capture_generation(root):
    """Permit one tcpdump process for a private capture directory."""
    info = root.stat(follow_symlinks=False)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and info.st_gid == os.getegid() and
            stat.S_IMODE(info.st_mode) == 0o700, 'observer_root_refused')
    marker = root / 'capture-generation'
    fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.fsync(fd)
    finally:
        os.close(fd)
    require(not any(os.path.lexists(root / name) for name in
                    ('traffic.pcap', 'observer.json', 'sealed.json')),
            'observer_capture_or_receipt_preexisting')


def run_capture_once():
    require(os.geteuid() == 0, 'observer_root_required')
    claim_capture_generation(ROOT)
    os.execv('/usr/bin/tcpdump', argv())


def unit_state(unit):
    fields = ('Id', 'LoadState', 'ActiveState', 'SubState', 'MainPID',
              'ControlPID', 'ControlGroup', 'InvocationID')
    request = ['/usr/bin/systemctl', 'show', unit, '--no-pager']
    for field in fields:
        request.extend(('-p', field))
    rows = command(request).decode('ascii').splitlines()
    state = dict(row.split('=', 1) for row in rows)
    require(len(rows) == len(state) and set(state) == set(fields) and
            state['Id'] == unit, 'observer_unit_shape_refused')
    return state


def no_job(unit):
    jobs = command(['/usr/bin/systemctl', 'list-jobs', '--no-legend', '--plain'])
    require(unit.encode() not in jobs, 'observer_unit_job_pending')


def tick(pid):
    raw = Path('/proc/' + str(pid) + '/stat').read_text()
    return int(raw[raw.rfind(')') + 2:].split()[19])


def identity(pid):
    proc = Path('/proc/' + str(pid))
    require(proc.joinpath('cmdline').read_bytes() ==
            ('\0'.join(argv()) + '\0').encode(), 'observer_cmdline_refused')
    require(os.readlink(proc / 'exe') == '/usr/bin/tcpdump', 'observer_exe_refused')
    expected_cgroup = '/system.slice/' + name_from_pid(pid)
    cgroups = proc.joinpath('cgroup').read_text().splitlines()
    require(any(line == '0::' + expected_cgroup for line in cgroups),
            'observer_cgroup_refused')
    proc_ns = os.stat(proc / 'ns/net')
    host_ns = os.stat('/proc/1/ns/net')
    require((proc_ns.st_dev, proc_ns.st_ino) == (host_ns.st_dev, host_ns.st_ino),
            'observer_netns_refused')
    return {'start_ticks': tick(pid), 'netns_dev': proc_ns.st_dev,
            'netns_inode': proc_ns.st_ino}


def name_from_pid(pid):
    # Called only after the exact current unit PID1 readback binds this PID.
    for role in ('server', 'client'):
        unit = name(role)
        state = unit_state(unit)
        if state['MainPID'] == str(pid):
            return unit
    raise RuntimeError('observer_main_not_owned')


def live(unit):
    state = unit_state(unit)
    require(state['LoadState'] == 'loaded' and state['ActiveState'] == 'active' and
            state['SubState'] == 'running' and state['ControlPID'] == '0' and
            state['ControlGroup'] == '/system.slice/' + unit and
            re.fullmatch(r'[0-9a-f]{32}', state['InvocationID']),
            'observer_not_live')
    pid = int(state['MainPID'])
    require(pid > 1, 'observer_no_main')
    observed = identity(pid)
    require(unit_state(unit) == state and tick(pid) == observed['start_ticks'],
            'observer_identity_raced')
    no_job(unit)
    return state, pid, observed


def parse_pcap(raw):
    # The exact header (LE microsecond magic, v2.4, snaplen 262144, SLL2) is
    # mandatory. A header with no records is a valid zero-packet capture: it is
    # sealed as zero, never credited as absence without a reader positive control.
    require(len(raw) >= 24 and raw[:24] ==
            bytes.fromhex('d4c3b2a10200040000000000000000000000040014010000'),
            'observer_pcap_header_refused')
    offset = 24
    count = 0
    while offset < len(raw):
        require(offset + 16 <= len(raw), 'observer_pcap_truncated')
        _sec, _usec, saved, original = struct.unpack_from('<IIII', raw, offset)
        require(0 < saved <= original <= 262144 and offset + 16 + saved <= len(raw),
                'observer_pcap_packet_refused')
        offset += 16 + saved
        count += 1
    require(offset == len(raw), 'observer_pcap_trailing')
    return count


def stats(raw):
    text = raw.decode('ascii')
    labels = ('packets captured', 'packets received by filter', 'packets dropped by kernel')
    values = []
    for label in labels:
        matches = re.findall(r'(?m)^(\d+) ' + re.escape(label) + r'$', text)
        require(len(matches) == 1, 'observer_stats_missing_or_duplicate')
        values.append(int(matches[0]))
    # pcap_stats(3PCAP) and tcpdump(1), from the libpcap/tcpdump maintainers:
    # https://github.com/the-tcpdump-group/libpcap/blob/master/pcap_stats.3pcap
    # https://github.com/the-tcpdump-group/tcpdump/blob/master/tcpdump.1.in
    # ps_recv is platform dependent and need not equal saved packet records.
    # The saved count is separately bound to the complete pcap. Zero kernel
    # drops alone never constitutes evidence that a blocked flow was blocked.
    # Zero captured is likewise recorded, not credited; seal() still binds it
    # to the parsed pcap record count.
    require(values[1] >= values[0] and values[2] == 0, 'observer_capture_lost')
    return dict(zip(('captured', 'received_by_filter', 'dropped_by_kernel'), values))


def quiet_capture_before_stop():
    deadline = time.monotonic() + 2
    stable_since = time.monotonic()
    previous = None
    while time.monotonic() < deadline:
        info = os.stat(ROOT / 'traffic.pcap', follow_symlinks=False)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and
                info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600,
                'observer_pcap_drift_before_stop')
        current = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
        if current != previous:
            previous = current
            stable_since = time.monotonic()
        elif time.monotonic() - stable_since >= 0.5:
            return {'wall_ns': time.time_ns(), 'monotonic_ns': time.monotonic_ns()}
        time.sleep(0.05)
    raise RuntimeError('observer_capture_not_quiet')


def start(role):
    require(os.geteuid() == 0 and not os.path.lexists(ROOT), 'observer_not_fresh')
    source_sha = source_sha256()
    unit = name(role)
    state = unit_state(unit)
    require(state['LoadState'] == 'not-found' and state['ActiveState'] == 'inactive' and
            state['MainPID'] == state['ControlPID'] == '0', 'observer_unit_preexisting')
    no_job(unit)
    ROOT.mkdir(mode=0o700)
    require(stat.S_IMODE(ROOT.stat().st_mode) == 0o700 and
            ROOT.stat().st_uid == ROOT.stat().st_gid == 0, 'observer_root_refused')
    started_before = {'wall_ns': time.time_ns(), 'monotonic_ns': time.monotonic_ns()}
    write_once(ROOT / 'intent.json', {'schema': 'aegis_b03_packet_observer_intent_v2',
               'role': role, 'label': LABEL, 'unit': unit, 'boot_id': boot(),
               'source_sha256': source_sha, 'argv_sha256': sha(('\0'.join(argv()) + '\0').encode()),
               'ready_sha256': READY_SHA, 'ready_expires_unix': READY_EXPIRES,
               'endpoint_addresses': ENDPOINT_ADDRESSES,
               'filter_sha256': sha(FILTER.encode()),
               'started_before': started_before})
    fd = os.open(ROOT / 'tcpdump.stderr', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600)
    os.fchmod(fd, 0o600)
    os.close(fd)
    command(['/usr/bin/systemd-run', '--unit=' + unit, '--property=Type=exec',
             '--property=KillMode=control-group', '--property=RuntimeMaxSec=1200',
             '--property=TimeoutStopSec=5', '--property=UMask=0077',
             '--property=StandardOutput=null',
             '--property=StandardError=append:' + str(ROOT / 'tcpdump.stderr'),
             '/usr/bin/python3', '-I', '-B', str(SOURCE), 'run-capture',
             '--role', role, '--label', LABEL, '--ready', str(READY_PATH),
             '--uplink', UPLINK])
    until = time.monotonic() + 5
    while True:
        try:
            state, pid, observed = live(unit)
            if os.path.lexists(ROOT / 'traffic.pcap'):
                protected(ROOT / 'traffic.pcap', 0o600, 67108864)
                break
        except (RuntimeError, FileNotFoundError):
            if time.monotonic() >= until:
                raise
            time.sleep(0.05)
            continue
        require(time.monotonic() < until, 'observer_pcap_not_opened')
        time.sleep(0.05)
    started_after = {'wall_ns': time.time_ns(), 'monotonic_ns': time.monotonic_ns()}
    record = {'schema': 'aegis_b03_packet_observer_start_v2', 'role': role,
              'label': LABEL, 'unit': unit,
              'boot_id': boot(), 'intent_sha256': sha(protected(ROOT / 'intent.json', 0o600, 8192)),
              'source_sha256': source_sha, 'pid': pid, 'start_ticks': observed['start_ticks'],
              'ready_sha256': READY_SHA, 'ready_expires_unix': READY_EXPIRES,
              'endpoint_addresses': ENDPOINT_ADDRESSES,
              'filter_sha256': sha(FILTER.encode()),
              'cmdline_sha256': sha(('\0'.join(argv()) + '\0').encode()),
              'invocation_id': state['InvocationID'], 'cgroup': state['ControlGroup'],
              'netns_dev': observed['netns_dev'], 'netns_inode': observed['netns_inode'],
              'lo_ifindex': socket.if_nametoindex('lo'),
              # Keep the historical wire key; the actual interface name is
              # mandatory and sealed alongside its index on every new run.
              'eth0_ifindex': socket.if_nametoindex(UPLINK),
              'physical_interface_name': UPLINK,
              'started_before': started_before, 'started_after': started_after,
              'runtime_max_seconds': 1200}
    write_once(ROOT / 'observer.json', record)
    print(json.dumps({'status': 'observer_live', 'observer_sha256':
                      sha(protected(ROOT / 'observer.json', 0o600, 8192))},
                     sort_keys=True, separators=(',', ':')))


def seal(role):
    require(os.geteuid() == 0 and not ROOT.is_symlink(), 'observer_root_refused')
    info = ROOT.stat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0 and
            stat.S_IMODE(info.st_mode) == 0o700 and
            not os.path.lexists(ROOT / 'sealed.json'), 'observer_root_changed')
    source_sha = source_sha256()
    record_raw = protected(ROOT / 'observer.json', 0o600, 8192)
    record = json.loads(record_raw)
    unit = name(role)
    require(record['schema'] == 'aegis_b03_packet_observer_start_v2' and
            record['role'] == role and record['label'] == LABEL and record['unit'] == unit and
            record['boot_id'] == boot() and record['source_sha256'] == source_sha and
            record['ready_sha256'] == READY_SHA and
            record['ready_expires_unix'] == READY_EXPIRES and
            record['endpoint_addresses'] == ENDPOINT_ADDRESSES and
            record['filter_sha256'] == sha(FILTER.encode()) and
            record['cmdline_sha256'] == sha(('\0'.join(argv()) + '\0').encode()) and
            record['runtime_max_seconds'] == 1200 and
            record['lo_ifindex'] == socket.if_nametoindex('lo') and
            record['physical_interface_name'] == UPLINK and
            record['eth0_ifindex'] == socket.if_nametoindex(UPLINK),
            'observer_start_record_refused')
    before, pid, observed = live(unit)
    require(pid == record['pid'] and observed['start_ticks'] == record['start_ticks'] and
            observed['netns_dev'] == record['netns_dev'] and
            observed['netns_inode'] == record['netns_inode'] and
            before['InvocationID'] == record['invocation_id'] and
            before['ControlGroup'] == record['cgroup'] and
            not os.path.lexists(ROOT / 'sealed.json'), 'observer_live_owner_changed')
    require(time.monotonic_ns() - record['started_after']['monotonic_ns'] < 1200 * 10**9,
            'observer_runtime_budget_elapsed')
    drained_before = quiet_capture_before_stop()
    before, pid, observed = live(unit)
    require(pid == record['pid'] and observed['start_ticks'] == record['start_ticks'] and
            before['InvocationID'] == record['invocation_id'], 'observer_owner_after_drain_changed')
    stopped_before = {'wall_ns': time.time_ns(), 'monotonic_ns': time.monotonic_ns()}
    command(['/usr/bin/systemctl', 'stop', unit], timeout=10)
    after = unit_state(unit)
    require(after['ActiveState'] == 'inactive' and after['SubState'] == 'dead' and
            after['MainPID'] == after['ControlPID'] == '0' and
            after['InvocationID'] in ('', record['invocation_id']), 'observer_not_stopped')
    no_job(unit)
    cgroup = Path('/sys/fs/cgroup') / record['cgroup'].lstrip('/')
    if cgroup.exists():
        require(not cgroup.joinpath('cgroup.procs').read_text().strip() and
                not cgroup.joinpath('cgroup.threads').read_text().strip(),
                'observer_cgroup_not_empty')
    proc = Path('/proc/' + str(pid))
    if proc.exists():
        require(tick(pid) != record['start_ticks'], 'observer_old_main_survived')
    raw = protected(ROOT / 'traffic.pcap', 0o600, 67108864)
    packets = parse_pcap(raw)
    counters = stats(protected(ROOT / 'tcpdump.stderr', 0o600, 65536))
    require(packets == counters['captured'], 'observer_pcap_stats_disagree')
    stopped_after = {'wall_ns': time.time_ns(), 'monotonic_ns': time.monotonic_ns()}
    require(record['started_before']['monotonic_ns'] <=
            record['started_after']['monotonic_ns'] < stopped_before['monotonic_ns'] <
            stopped_after['monotonic_ns'], 'observer_interval_refused')
    result = {'schema': 'aegis_b03_packet_observer_seal_v2', 'role': role,
              'label': LABEL, 'unit': unit,
              'boot_id': boot(), 'observer_sha256': sha(record_raw), 'pid': pid,
              'ready_sha256': READY_SHA, 'ready_expires_unix': READY_EXPIRES,
              'endpoint_addresses': ENDPOINT_ADDRESSES,
              'filter_sha256': sha(FILTER.encode()),
              'start_ticks': record['start_ticks'], 'invocation_id': record['invocation_id'],
              'netns_dev': record['netns_dev'], 'netns_inode': record['netns_inode'],
              'lo_ifindex': record['lo_ifindex'], 'eth0_ifindex': record['eth0_ifindex'],
              'physical_interface_name': record['physical_interface_name'],
              'started_before': record['started_before'], 'started_after': record['started_after'],
              'drained_before': drained_before,
              'stopped_before': stopped_before, 'stopped_after': stopped_after,
              'pcap_sha256': sha(raw), 'pcap_bytes': len(raw), 'pcap_packets': packets,
              'tcpdump_counters': counters, 'tcpdump_stderr_sha256':
              sha(protected(ROOT / 'tcpdump.stderr', 0o600, 65536)),
              'inactive_and_no_jobs': True, 'accepted_cells': 0}
    write_once(ROOT / 'sealed.json', result)
    print(json.dumps({'status': 'observer_sealed', 'sealed_sha256':
                      sha(protected(ROOT / 'sealed.json', 0o600, 8192))},
                     sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('start', 'seal', 'run-capture'))
    parser.add_argument('--role', choices=('client', 'server'), required=True)
    parser.add_argument('--label', required=True)
    parser.add_argument('--ready', type=Path, required=True)
    parser.add_argument('--uplink', default='eth0')
    args = parser.parse_args()
    os.umask(0o077)
    configure(args.label, args.ready, args.uplink)
    if args.action == 'start':
        start(args.role)
    elif args.action == 'run-capture':
        run_capture_once()
    else:
        seal(args.role)
