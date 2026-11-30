#!/usr/bin/python3
"""Read-only, source-bound liveness sample for the B03 fixture.

Take distinct samples before baseline and after the product probe interval.
This records candidate evidence only; packet and clock seals must compare them.
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import socket
import stat
import subprocess
import time

ROOT = Path('/root/b03-fixture-r4')
SOURCE_ROOT = Path('/root/b03-ops-fixture-r4')
FIXTURE = SOURCE_ROOT / 'controlled_endpoint_fixture.py'
OPERATOR = SOURCE_ROOT / 'fixture_operator.py'
SOURCE = SOURCE_ROOT / 'fixture_liveness.py'
FIXTURE_SHA = '3ed256c279b603afff00bb2e1ec95e6facaa98ba09c129e52dceb7f4ed54c74f'
OPERATOR_SHA = '1ff78a0265a8bfcd4bafd70d122191997457380af064ed047e55edf3027fc408'
UNIT = 'aegis-b03-fixture-r4-echo.service'
FIELDS = ('Id', 'LoadState', 'ActiveState', 'SubState', 'MainPID', 'ControlPID',
          'ControlGroup', 'InvocationID', 'NFileDescriptorStore', 'NeedDaemonReload')
REFUSED_ADDRESS_FLAGS = {'tentative', 'dadfailed', 'optimistic'}


def public_binding_from_raw(ipv4, ipv6, raw):
    addresses = (ipaddress.ip_address(ipv4), ipaddress.ip_address(ipv6))
    require(addresses[0].version == 4 and addresses[1].version == 6 and
            all(address.is_global and not address.is_multicast and
                not address.is_unspecified and not address.is_loopback and
                not address.is_reserved and getattr(address, 'scope_id', None) is None
                for address in addresses), 'public_address_refused')
    rows = json.loads(raw)
    require(type(rows) is list and len(rows) == 1 and type(rows[0]) is dict and
            rows[0].get('ifname') == 'eth0' and
            type(rows[0].get('ifindex')) is int and rows[0]['ifindex'] > 0 and
            type(rows[0].get('addr_info')) is list, 'public_interface_refused')
    row = rows[0]
    bound = {}
    for family, address in ((4, addresses[0]), (6, addresses[1])):
        matches = []
        for item in row['addr_info']:
            if item == {}:
                continue
            require(type(item) is dict and item.get('family') in ('inet', 'inet6'),
                    'public_address_shape_refused')
            try:
                local = ipaddress.ip_address(item['local'])
            except (KeyError, ValueError, TypeError):
                raise RuntimeError('public_address_shape_refused') from None
            flags = item.get('flags', [])
            state = {name: item.get(name, False) for name in REFUSED_ADDRESS_FLAGS}
            require(type(flags) is list and
                    all(type(flag) is str for flag in flags) and
                    all(type(value) is bool for value in state.values()),
                    'public_address_shape_refused')
            if local != address or local.version != family:
                continue
            require(not any(state.values()) and
                    item['family'] == ('inet' if family == 4 else 'inet6') and
                    not REFUSED_ADDRESS_FLAGS.intersection(flag.lower() for flag in flags) and
                    item.get('scope') == 'global' and
                    type(item.get('prefixlen')) is int and
                    1 <= item['prefixlen'] <= (32 if family == 4 else 128),
                    'public_address_state_refused')
            matches.append({'family': str(family), 'ifname': 'eth0',
                            'ifindex': row['ifindex'], 'address': str(address),
                            'prefixlen': item['prefixlen'], 'scope': 'global',
                            'flags': sorted(flags), 'state': state})
        require(len(matches) == 1, 'public_address_unique_refused')
        bound[str(family)] = matches[0]
    return {'kind': 'public', 'addresses': bound}


def current_public_binding(binding):
    require(type(binding) is dict and binding.get('kind') == 'public' and
            type(binding.get('addresses')) is dict and
            set(binding['addresses']) == {'4', '6'}, 'public_binding_record_refused')
    addresses = binding['addresses']
    require(type(addresses['4']) is dict and type(addresses['6']) is dict,
            'public_binding_record_refused')
    result = subprocess.run(['/usr/sbin/ip', '-j', 'address', 'show', 'dev', 'eth0'],
                            stdin=subprocess.DEVNULL, capture_output=True,
                            timeout=10, check=False)
    require(result.returncode == 0 and not result.stderr and
            0 < len(result.stdout) <= 131072, 'public_address_readback_failed')
    return public_binding_from_raw(addresses['4'].get('address'),
                                   addresses['6'].get('address'), result.stdout)


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def interface_anchor():
    """Name the interface whose index the historical eth0_ifindex key carries.

    The fixture's public binding is read back from eth0 only, so the receipt
    measures that interface and states its name, as packet_observer does.
    """
    return {'lo_ifindex': socket.if_nametoindex('lo'),
            'eth0_ifindex': socket.if_nametoindex('eth0'),
            'physical_interface_name': 'eth0'}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def directory(path):
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0 and
                    not stat.S_IMODE(info.st_mode) & 0o022, 'ancestor_changed')
        info = os.fstat(fd)
        require(stat.S_IMODE(info.st_mode) == 0o700, 'private_directory_changed')
    finally:
        os.close(fd)


def protected(path, limit=16384):
    directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == before.st_gid == 0
                and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o600
                and 0 < before.st_size <= limit, 'protected_file_changed')
        raw = os.read(fd, limit + 1)
        after = os.fstat(fd)
        keys = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink',
                'st_size', 'st_mtime_ns', 'st_ctime_ns')
        require(len(raw) == before.st_size and
                all(getattr(before, key) == getattr(after, key) for key in keys),
                'protected_file_raced')
        return raw
    finally:
        os.close(fd)


def object_from(raw, schema):
    def unique(pairs):
        value = dict(pairs)
        require(len(value) == len(pairs), 'duplicate_json_key')
        return value
    value = json.loads(raw, object_pairs_hook=unique)
    require(type(value) is dict and value.get('schema') == schema, 'record_shape_changed')
    return value


def tick(pid):
    raw = bounded_proc(Path(f'/proc/{pid}/stat'), 4096).decode('ascii')
    tail = raw[raw.rfind(')') + 2:].split()
    require(len(tail) > 19, 'process_stat_changed')
    return int(tail[19])


def bounded_proc(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        raw = os.read(fd, limit + 1)
        require(0 < len(raw) <= limit, 'process_readback_size_refused')
        return raw
    finally:
        os.close(fd)


def boot():
    raw = Path('/proc/sys/kernel/random/boot_id').read_text()
    require(re.fullmatch(r'[0-9a-f-]{36}\n', raw), 'boot_readback_changed')
    return raw[:-1]


def unit_state():
    argv = ['/usr/bin/systemctl', 'show', UNIT, '--no-pager']
    for field in FIELDS:
        argv.extend(('-p', field))
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                            timeout=10, check=False)
    require(result.returncode == 0 and not result.stderr and
            0 < len(result.stdout) <= 8192, 'pid1_readback_failed')
    rows = result.stdout.decode('ascii').splitlines()
    fields = dict(row.split('=', 1) for row in rows)
    require(len(rows) == len(fields) and set(fields) == set(FIELDS), 'pid1_shape_changed')
    return fields


def same_identity(intent, state, launch, child, ready, facts, process, now):
    """Pure cross-record admission; independent PIDFD and file checks surround it."""
    require(intent['source_path'] == str(FIXTURE) and
            intent['source_sha256'] == FIXTURE_SHA and
            state['source_sha256'] == FIXTURE_SHA and
            intent['boot_id'] == state['boot_id'] == ready['boot_id'] == now['boot_id'],
            'fixture_source_or_boot_changed')
    require(type(state.get('children')) is list and len(state['children']) == 1 and
            state['children'][0].get('role') == 'echo' and
            type(ready.get('started_unix')) is int and
            type(ready.get('expires_unix')) is int and
            ready['started_unix'] <= now['wall_ns'] // 10**9 < ready['expires_unix'],
            'fixture_record_interval_changed')
    expected_aliases = [{'family': '-4', 'cidr': '192.0.2.210/32'},
                        {'family': '-6', 'cidr': '2001:db8:ae63::10/128'}]
    binding = intent.get('binding')
    if binding == {'kind': 'vm'}:
        require(state.get('binding') == binding and
                intent.get('aliases') == state.get('aliases') == expected_aliases,
                'fixture_vm_binding_changed')
        fixture_addresses = {'4': '192.0.2.210', '6': '2001:db8:ae63::10'}
    else:
        require(type(binding) is dict and binding.get('kind') == 'public' and
                state.get('binding') == binding and
                intent.get('aliases') == state.get('aliases') == [] and
                type(binding.get('addresses')) is dict and
                set(binding['addresses']) == {'4', '6'},
                'fixture_public_binding_changed')
        addresses = binding['addresses']
        require(type(addresses['4']) is dict and type(addresses['6']) is dict,
                'fixture_public_binding_changed')
        fixture_addresses = {family: addresses[family]['address'] for family in ('4', '6')}
        require(state.get('server_sources') == fixture_addresses,
                'fixture_public_server_sources_changed')
    require(
            intent.get('client_sources') == state.get('client_sources') and
            type(state.get('server_sources')) is dict and
            set(state['server_sources']) == {'4', '6'} and
            set(state['client_sources']) == {'4', '6'} and
            ready.get('allowed_sources') == {
                family: list(dict.fromkeys((state['server_sources'][family],
                                            state['client_sources'][family])))
                for family in ('4', '6')}, 'fixture_sources_or_aliases_changed')
    probes = ready.get('probes')
    dns_tcp = ready.get('dns_tcp')
    require(type(probes) is dict and set(probes) ==
            {'tcp4', 'tcp6', 'udp4', 'udp6', 'dns4', 'dns6'} and
            type(dns_tcp) is dict and set(dns_tcp) == {'dns_tcp4', 'dns_tcp6'},
            'fixture_endpoint_shape_changed')
    for key, endpoint in (probes | dns_tcp).items():
        family = key[-1]
        address = fixture_addresses[family]
        require(type(endpoint) is dict and set(endpoint) == {'address', 'port'} and
                endpoint['address'] == address and type(endpoint['port']) is int and
                0 < endpoint['port'] <= 65535 and
                (endpoint['port'] == 53 if key.startswith('dns') else True),
                'fixture_endpoint_changed')
    require(launch['unit'] == UNIT and type(launch['argv']) is list and
            launch['argv'][:2] == ['/usr/bin/python3', str(FIXTURE)] and
            len(launch['argv']) <= 32 and
            all(type(arg) is str and len(arg) <= 512 for arg in launch['argv']) and
            '--ready' in launch['argv'] and
            launch['argv'][launch['argv'].index('--ready') + 1] ==
            str(ROOT / 'echo-ready.json'), 'fixture_launch_changed')
    command = ('\0'.join(launch['argv']) + '\0').encode()
    require(child['argv_sha256'] == digest(command) and
            process['cmdline'] == command and process['uid'] == 0 and
            child['pid'] == state['children'][0]['pid'] == ready['pid'] ==
            process['pid'] and facts['MainPID'] == str(process['pid']) and
            child['birth'] == state['children'][0]['birth'] ==
            ready['start_ticks'] == process['birth'], 'fixture_process_changed')
    require(facts['Id'] == UNIT and facts['LoadState'] == 'loaded' and
            facts['ActiveState'] == 'active' and facts['SubState'] == 'running' and
            facts['ControlPID'] == '0' and facts['NFileDescriptorStore'] == '0' and
            facts['NeedDaemonReload'] == 'no' and
            facts['ControlGroup'] == '/system.slice/' + UNIT and
            re.fullmatch(r'[0-9a-fA-F]{32}', facts['InvocationID']) and
            facts['InvocationID'].lower() != '0' * 32 and
            process['cgroup'] == '0::/system.slice/' + UNIT + '\n' and
            ready['operator_compatible'] is True and
            ready['fixture_only'] is True and
            ready['expires_unix'] > now['wall_ns'] // 10**9,
            'fixture_lease_changed')
    return {'pid': process['pid'], 'birth': process['birth'],
            'invocation_id': facts['InvocationID'],
            'unit': UNIT, 'cmdline_sha256': digest(command)}


def continuous_pair(prior, current):
    """Require one source, lease and live PID1 incarnation bracketing a phase."""
    keys = ('source_sha256', 'fixture_source_sha256', 'fixture_operator_sha256', 'boot_id',
            'netns_dev', 'netns_inode', 'lo_ifindex', 'eth0_ifindex',
            'physical_interface_name',
            'identity', 'record_sha256', 'ready_expires_unix', 'binding')
    require(prior.get('schema') == current.get('schema') ==
            'aegis_b03_fixture_liveness_v1' and
            all(prior.get(key) == current.get(key) for key in keys) and
            prior.get('label') != current.get('label') and
            prior['before']['monotonic_ns'] < prior['after']['monotonic_ns'] <
            current['before']['monotonic_ns'] < current['after']['monotonic_ns'] and
            prior['before']['wall_ns'] < prior['after']['wall_ns'] <
            current['before']['wall_ns'] < current['after']['wall_ns'] <
            current['ready_expires_unix'] * 10**9,
            'fixture_phase_continuity_refused')
    return True


def sample(label, prior_label=None):
    require(os.geteuid() == 0 and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,39}', label),
            'operator_or_label_refused')
    require(prior_label is None or
            (re.fullmatch(r'[a-z0-9][a-z0-9-]{0,39}', prior_label) and
             prior_label != label), 'prior_label_refused')
    directory(ROOT)
    directory(SOURCE_ROOT)
    require(os.path.abspath(__file__) == str(SOURCE) and
            not os.path.islink(__file__), 'collector_source_path_changed')
    source_sha = digest(protected(SOURCE, 1 << 20))
    require(digest(protected(FIXTURE, 1 << 20)) == FIXTURE_SHA and
            digest(protected(OPERATOR, 1 << 20)) == OPERATOR_SHA,
            'staged_source_changed')
    records = [(name, schema) for name, schema in (
        ('fixture-intent.json', 'aegis_b03_fixture_intent_v1'),
        ('fixture-state.json', 'aegis_b03_fixture_operator_v1'),
        ('echo-launch.json', 'aegis_b03_fixture_launch_v1'),
        ('echo-child.json', 'aegis_b03_fixture_child_v1'),
        ('echo-ready.json', 'aegis_b03_six_endpoint_fixture_v1'))]
    raw = {name: protected(ROOT / name) for name, _ in records}
    intent, state, launch, child, ready = (
        object_from(raw[name], schema) for name, schema in records)
    require(not (ROOT / 'fixture-rollback.json').exists() and
            not (ROOT / 'fixture-stop.json').exists(), 'fixture_already_stopped')
    before = {'wall_ns': time.time_ns(), 'monotonic_ns': time.monotonic_ns()}
    binding = intent.get('binding')
    if binding != {'kind': 'vm'}:
        require(current_public_binding(binding) == binding,
                'fixture_public_binding_before_changed')
    pid = child['pid']
    require(type(pid) is int and 1 < pid <= 4194304, 'fixture_pid_changed')
    handle = os.pidfd_open(pid, 0)
    try:
        poller = select.poll()
        poller.register(handle, select.POLLIN | select.POLLHUP | select.POLLERR)
        require(not poller.poll(0), 'fixture_pid_dead')
        facts = unit_state()
        proc = Path(f'/proc/{pid}')
        process = {'pid': pid, 'birth': tick(pid),
                   'uid': proc.stat().st_uid,
                   'cmdline': bounded_proc(proc / 'cmdline', 16384),
                   'cgroup': bounded_proc(proc / 'cgroup', 4096).decode('ascii')}
        netns = os.stat('/proc/self/ns/net')
        process_netns = proc.joinpath('ns/net').stat()
        require((netns.st_dev, netns.st_ino) ==
                (process_netns.st_dev, process_netns.st_ino),
                'fixture_netns_changed')
        require(os.readlink(proc / 'exe') == os.path.realpath('/usr/bin/python3'),
                'fixture_executable_changed')
        now = {'boot_id': boot(), 'wall_ns': time.time_ns()}
        admitted = same_identity(intent, state, launch, child, ready, facts, process, now)
        require(not poller.poll(0) and unit_state() == facts and
                tick(pid) == admitted['birth'] and
                (binding == {'kind': 'vm'} or current_public_binding(binding) == binding) and
                {name: protected(ROOT / name) for name, _ in records} == raw and
                digest(protected(SOURCE, 1 << 20)) == source_sha and
                digest(protected(FIXTURE, 1 << 20)) == FIXTURE_SHA and
                digest(protected(OPERATOR, 1 << 20)) == OPERATOR_SHA,
                'fixture_identity_raced')
    finally:
        os.close(handle)
    after = {'wall_ns': time.time_ns(), 'monotonic_ns': time.monotonic_ns()}
    require(before['wall_ns'] < after['wall_ns'] and
            before['monotonic_ns'] < after['monotonic_ns'], 'fixture_clock_changed')
    require(after['wall_ns'] // 10**9 < ready['expires_unix'], 'fixture_expired_during_readback')
    receipt = {'schema': 'aegis_b03_fixture_liveness_v1', 'label': label,
               'source': 'independent_fixture_pid1_pidfd_readback',
               'accepted_cells': 0, 'fixture_source_sha256': FIXTURE_SHA,
               'fixture_operator_sha256': OPERATOR_SHA,
               'source_sha256': source_sha,
               'boot_id': now['boot_id'], 'netns_dev': netns.st_dev,
               'netns_inode': netns.st_ino,
               **interface_anchor(),
               'identity': admitted,
               'binding': binding,
               'record_sha256': {name: digest(value) for name, value in raw.items()},
               'before': before, 'after': after,
               'ready_expires_unix': ready['expires_unix']}
    if prior_label is not None:
        prior_bytes = protected(ROOT / ('fixture-liveness-' + prior_label + '.json'))
        prior = object_from(prior_bytes, 'aegis_b03_fixture_liveness_v1')
        continuous_pair(prior, receipt)
        receipt['prior_liveness_sha256'] = digest(prior_bytes)
    destination = ROOT / ('fixture-liveness-' + label + '.json')
    payload = (json.dumps(receipt, sort_keys=True, separators=(',', ':')) + '\n').encode()
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, payload)
        os.fsync(fd)
    finally:
        os.close(fd)
    parent = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    require(protected(destination) == payload, 'liveness_receipt_changed')
    print(json.dumps({'receipt': destination.name, 'sha256': digest(payload),
                      'accepted_cells': 0}, sort_keys=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=('sample',))
    parser.add_argument('--label', required=True)
    parser.add_argument('--prior-label')
    args = parser.parse_args()
    sample(args.label, args.prior_label)
