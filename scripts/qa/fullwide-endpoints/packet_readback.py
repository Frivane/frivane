#!/usr/bin/python3
"""Private read-only pcap observations; independent review grants acceptance.

Read Linux any-interface SLL2 pcap without external libraries.
Only endpoint TCP/UDP flows are retained. No TLS decryption or token reading.
"""
import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import stat
import struct

OBSERVER_SOURCE_SHA256 = '97b6d30bcd69ccaff2ac047062c30b2c83a798ff620f97ee8b630de67f688cae'
PROBE_SOURCE_SHA256 = 'e205082fca50aac484d1e95babeedc93f13dced5cf154a6d626a3344d8313e4e'
CLOCK_SOURCE_SHA256 = 'aaaf964ece6ef14ccd7873d3bd7ebc7deddd7b5f22c8455d515a08621c5dc314'
CLOCK_GUEST_CODE_SHA256 = '322abb5e433ba0f97ecd8bbd952b88ac67af6ce743d1c26990aaf9baf416548c'
CLOCK_SSH_WRAPPER_SHA256 = 'c198127fc58e020d6032947075de04eddfe75dcc6742d43dcc66c4ba776173e1'
FIXTURE_LIVENESS_SHA256 = 'abeed8e32191f45e41a4307398c5159405eb2558c2cae9e8e277f88a6a5a94da'
FIXTURE_OPERATOR_SHA256 = '1ff78a0265a8bfcd4bafd70d122191997457380af064ed047e55edf3027fc408'
FIXTURE_SOURCE_SHA256 = '3ed256c279b603afff00bb2e1ec95e6facaa98ba09c129e52dceb7f4ed54c74f'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def private_ready(path):
    assert path.is_absolute() and '..' not in path.parts
    directory = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=directory)
            os.close(directory)
            directory = child
        parent = os.fstat(directory)
        assert parent.st_uid == os.geteuid() and stat.S_IMODE(parent.st_mode) == 0o700
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=directory)
        try:
            before = os.fstat(fd)
            assert (stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid() and
                    before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o600 and
                    0 < before.st_size <= 65536)
            raw = os.read(fd, 65537)
            after = os.fstat(fd)
            keys = ('st_dev', 'st_ino', 'st_uid', 'st_gid', 'st_mode', 'st_nlink',
                    'st_size', 'st_mtime_ns', 'st_ctime_ns')
            assert len(raw) == before.st_size and all(
                getattr(before, key) == getattr(after, key) for key in keys)
            return raw
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def public_binding(raw):
    ready = json.loads(raw)
    assert ready['schema'] == 'aegis_b03_six_endpoint_fixture_v1'
    assert ready['fixture_only'] is True and ready['operator_compatible'] is True
    assert set(ready['probes']) == {'tcp4', 'tcp6', 'udp4', 'udp6', 'dns4', 'dns6'}
    assert set(ready['dns_tcp']) == {'dns_tcp4', 'dns_tcp6'}
    addresses, ports = set(), set()
    for family in (4, 6):
        family_addresses = set()
        for key in ('tcp', 'udp', 'dns', 'dns_tcp'):
            endpoint = ready['dns_tcp' if key == 'dns_tcp' else 'probes'][key + str(family)]
            assert set(endpoint) == {'address', 'port'}
            address = ipaddress.ip_address(endpoint['address'])
            assert (address.version == family and address.is_global and
                    not address.is_multicast and not address.is_unspecified and
                    not address.is_loopback and not address.is_reserved and
                    getattr(address, 'scope_id', None) is None)
            assert type(endpoint['port']) is int and 1 <= endpoint['port'] <= 65535
            assert key not in ('dns', 'dns_tcp') or endpoint['port'] == 53
            family_addresses.add(str(address))
            ports.add(endpoint['port'])
        assert len(family_addresses) == 1
        addresses.update(family_addresses)
    host_terms = ' or '.join('host ' + address for address in sorted(addresses))
    port_terms = ' or '.join('port ' + str(port) for port in sorted(ports))
    capture_filter = '((' + host_terms + ') and (' + port_terms + '))'
    return ready, addresses, sha(capture_filter.encode())


def packets(raw, endpoints):
    assert 24 <= len(raw) <= 128*1024*1024, 'pcap_size_refused'
    magic = raw[:4]
    formats = {b'\xd4\xc3\xb2\xa1': ('<', 1000), b'\xa1\xb2\xc3\xd4': ('>', 1000),
               b'\x4d\x3c\xb2\xa1': ('<', 1), b'\xa1\xb2\x3c\x4d': ('>', 1)}
    assert magic in formats, 'pcap_format_refused'
    endian, scale = formats[magic]
    major, minor, _zone, _sig, snaplen, link = struct.unpack(endian+'HHIIII', raw[4:24])
    # Interface and direction attribution are required even when the capture
    # contains no endpoint packets. Other link types cannot prove absence.
    assert (major, minor) == (2, 4) and link == 276 and 64 <= snaplen <= 262144
    offset = 24
    while offset < len(raw):
        assert offset+16 <= len(raw), 'pcap_truncated_record'
        sec, part, size, original = struct.unpack(endian+'IIII', raw[offset:offset+16])
        offset += 16
        assert size <= snaplen and size == original and offset+size <= len(raw), 'pcap_truncated_frame'
        frame = raw[offset:offset+size]; offset += size
        assert part < (1000000 if scale == 1000 else 1000000000), 'pcap_timestamp_refused'
        assert len(frame) >= 20
        proto = int.from_bytes(frame[:2], 'big')
        ifindex = int.from_bytes(frame[4:8], 'big')
        assert ifindex > 0 and frame[10] in range(5), 'sll2_identity_refused'
        outgoing = frame[10] == 4
        body = frame[20:]
        # A tagged packet might contain an endpoint flow; skipping it could
        # make an absence candidate appear to pass.
        assert proto not in (0x8100, 0x88a8, 0x9100), 'vlan_unreviewed'
        if proto == 0x0800:
            assert len(body) >= 20 and body[0] >> 4 == 4
            ihl = (body[0] & 15)*4
            length = int.from_bytes(body[2:4], 'big')
            assert 20 <= ihl <= length <= len(body)
            # Endpoint QA packets are small. Fragmentation is unreviewed,
            # never silently reconstructed or counted as a complete exchange.
            assert int.from_bytes(body[6:8], 'big') & 0x3fff == 0, 'ipv4_fragment_refused'
            src, dst = str(ipaddress.ip_address(body[12:16])), str(ipaddress.ip_address(body[16:20]))
            transport, data = body[9], body[ihl:length]
        elif proto == 0x86dd:
            assert len(body) >= 40 and body[0] >> 4 == 6
            length = 40+int.from_bytes(body[4:6], 'big')
            assert length <= len(body)
            src, dst = str(ipaddress.ip_address(body[8:24])), str(ipaddress.ip_address(body[24:40]))
            transport, data = body[6], body[40:length]
            assert transport not in (0, 43, 44, 50, 51, 60), 'ipv6_extension_unreviewed'
        else:
            continue
        if not ({src, dst} & endpoints) or transport not in (6, 17):
            continue
        assert len(data) >= (20 if transport == 6 else 8)
        sport, dport = struct.unpack('!HH', data[:4])
        if transport == 6:
            header = (data[12] >> 4)*4
            assert 20 <= header <= len(data)
            seq = int.from_bytes(data[4:8], 'big')
            payload = data[header:]
        else:
            length = int.from_bytes(data[4:6], 'big')
            assert 8 <= length <= len(data)
            seq, payload = None, data[8:length]
        yield dict(unix_ns=sec*1000000000+part*scale, ifindex=ifindex,
                   outgoing=outgoing, src=src, dst=dst, sport=sport, dport=dport,
                   transport='tcp' if transport == 6 else 'udp', seq=seq, payload=payload)


def streams(rows):
    """Reassemble payloads with the first observed time of each byte."""
    flows = {}
    for packet in rows:
        payload = packet['payload']
        if not payload:
            continue
        if packet['transport'] == 'udp':
            yield packet, payload, [packet['unix_ns']]*len(payload)
            continue
        key = tuple(packet[k] for k in ('src', 'dst', 'sport', 'dport', 'ifindex', 'outgoing'))
        flow = flows.setdefault(key, [packet, {}])
        assert len(flows) <= 1024
        assert len(payload) <= 65536
        for offset, value in enumerate(payload):
            seq = (packet['seq']+offset) & 0xffffffff
            assert seq not in flow[1] or flow[1][seq][0] == value, 'tcp_overlap_changed'
            if seq not in flow[1]:
                flow[1][seq] = (value, packet['unix_ns'])
        assert len(flow[1]) <= 262144, 'tcp_flow_budget'
    for first, data in flows.values():
        order = sorted(data)
        chunks = []
        times = []
        previous = None
        for seq in order:
            if previous is not None and seq != previous+1:
                yield first, bytes(chunks), times
                chunks, times = [], []
            value, seen = data[seq]
            chunks.append(value); times.append(seen); previous = seq
        if chunks:
            yield first, bytes(chunks), times


def matches(rows, check, interface, request_direction=None, reply_direction=None):
    """Return matched request/response intervals on one exact interface."""
    destination, port, transport = check['address'], check['port'], check['transport']
    request = base64.b64decode(check['request_base64'], validate=True)
    assert 0 < len(request) <= 4096 and sha(request) == check['request_sha256']
    wire = len(request).to_bytes(2, 'big')+request if transport == 'tcp' and check['label'].startswith('dns-') else request
    requests, replies = [], []
    for packet, data, times in streams(rows):
        if packet['ifindex'] != interface or packet['transport'] != transport:
            continue
        if (packet['dst'] == destination and packet['dport'] == port and
                (request_direction is None or packet['outgoing'] == request_direction)):
            start = 0
            while (start := data.find(wire, start)) != -1:
                requests.append((packet, min(times[start:start+len(wire)]),
                                 max(times[start:start+len(wire)])))
                start += 1
        if (packet['src'] != destination or packet['sport'] != port or
                (reply_direction is not None and packet['outgoing'] != reply_direction)):
            continue
        if transport == 'tcp' and check['label'].startswith('dns-'):
            position = 0
            while position+2 <= len(data):
                size = int.from_bytes(data[position:position+2], 'big')
                if not size or position+2+size > len(data):
                    break
                if sha(data[position+2:position+2+size]) == check.get('response_sha256'):
                    span = times[position:position+2+size]
                    replies.append((packet, min(span), max(span)))
                position += 2+size
        elif sha(data) == check.get('response_sha256'):
            replies.append((packet, min(times), max(times)))
    return requests, replies


def reverse_match(requests, replies):
    return any(a['src'] == b['dst'] and a['dst'] == b['src'] and
               a['sport'] == b['dport'] and a['dport'] == b['sport'] and
               completed <= started
               for a, _begin, completed in requests for b, started, _end in replies)


def baseline_observe(result, client, server, client_uplink, server_uplink):
    assert result['mode'] == 'baseline'
    rows = []
    for check in result['checks']:
        start, end = check['start_unix_ns'], check['end_unix_ns']
        window = lambda p: start-250000000 <= p['unix_ns'] <= end+250000000
        client_rows = [p for p in client if window(p)]
        server_rows = [p for p in server if window(p)]
        cr, cp = matches(client_rows, check, client_uplink, True, False)
        sr, sp = matches(server_rows, check, server_uplink, False, True)
        carried = reverse_match(cr, cp) and reverse_match(sr, sp)
        assert carried, 'baseline_direct_exchange_missing'
        rows.append(dict(label=check['label'], direct_client_request=len(cr),
                         direct_client_response=len(cp), direct_server_request=len(sr),
                         direct_server_response=len(sp), accepted_cell=False))
    return rows


def designed_expectation(mode, family, label):
    """Independent copy of the probe's designed outcome (mode_probes.expected).

    wide-redirect-safe (Limited) carries IPv4 TCP only and blocks IPv6 and every
    direct UDP datagram (DNS to a remote resolver included) fail-closed;
    full-wide-tun REDIRECTs external UDP, DNS included, to the UDP carry proxy
    (981), so a direct UDP/53 query is carried; socks-only carries everything.
    """
    udp = label.startswith('udp') or label.endswith('-udp')
    if mode == 'wide-redirect-safe' and (family == 6 or udp):
        return 'candidate_block'
    return 'response'


DESIGNED_OUTCOME = {'response': 'carried', 'candidate_block': 'fail_closed_blocked',
                    'local_preview': 'local_preview'}


def outcome_counts(rows):
    """Two separate columns; a blocked check is never counted as carried."""
    carried = sum(row['carried_column'] is True for row in rows)
    blocked = sum(row['fail_closed_blocked_column'] is True for row in rows)
    assert not any(row['carried_column'] is True and row['fail_closed_blocked_column'] is True
                   for row in rows)
    return {'carried': carried, 'fail_closed_blocked': blocked,
            'unsatisfied': len(rows) - carried - blocked}


def observe(result, client, server, client_uplink, server_loopback):
    assert result['mode'] in ('baseline', 'socks-only', 'wide-redirect-safe', 'full-wide-tun')
    rows = []
    for check in result['checks']:
        start, end = check['start_unix_ns'], check['end_unix_ns']
        # The caller must independently bind both guest clocks within 250 ms.
        window = lambda p: start-250000000 <= p['unix_ns'] <= end+250000000
        client_rows = [p for p in client if window(p)]
        server_rows = [p for p in server if window(p)]
        destination = check['address']; port = check['port']; transport = check['transport']
        expected = check['expected']
        assert expected in ('response', 'local_preview', 'candidate_block')
        physical = [p for p in client_rows if p['ifindex'] == client_uplink and
                    p['transport'] == transport and
                    ((p['dst'] == destination and p['dport'] == port) or
                     (p['src'] == destination and p['sport'] == port))]
        endpoint_replies = [p for p in server_rows if p['src'] == destination and
                            p['sport'] == port and p['transport'] == transport]
        arrival, replies = matches(server_rows, check, server_loopback)
        is_preview = expected == 'local_preview'
        if expected == 'candidate_block':
            assert check['response_received'] is False and check['candidate_block_observed'] is True
        else:
            assert check['response_received'] is True and check['application_policy_check'] is True
            assert len(check['response_sha256']) == 64
            if is_preview:
                assert check['local_preview_only'] is True
        carried = reverse_match(arrival, replies) and not physical
        observation = dict(label=check['label'], physical_endpoint_packets=len(physical),
                           endpoint_request_observations=len(arrival), endpoint_response_observations=len(replies),
                           carried_observed=carried, local_preview_requires_policy_review=is_preview,
                           block_no_endpoint_arrival_observed=not arrival and not endpoint_replies and not physical,
                           accepted_cell=False)
        if expected == 'candidate_block':
            observation['packet_candidate_satisfies_policy'] = not arrival and not endpoint_replies and not physical
        elif is_preview:
            observation['packet_candidate_satisfies_policy'] = not arrival and not endpoint_replies and not physical
        else:
            observation['packet_candidate_satisfies_policy'] = carried
        absent = not arrival and not endpoint_replies and not physical
        observation.update(designed_outcome=DESIGNED_OUTCOME[expected],
                           carried_column=expected == 'response' and carried,
                           fail_closed_blocked_column=expected == 'candidate_block' and absent)
        rows.append(observation)
    return rows


def pcap_count(raw):
    endian = '<' if raw[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    offset, count = 24, 0
    while offset < len(raw):
        assert offset+16 <= len(raw)
        size = struct.unpack(endian+'I', raw[offset+8:offset+12])[0]
        offset += 16+size; count += 1
    assert offset == len(raw) and count > 0
    return count


def capture_admits(role, observer_raw, seal_raw, pcap_raw, before, after, checks,
                   ready_sha, ready_expires, endpoint_addresses, filter_sha):
    observer, seal = json.loads(observer_raw), json.loads(seal_raw)
    assert observer['schema'] == 'aegis_b03_packet_observer_start_v2'
    assert seal['schema'] == 'aegis_b03_packet_observer_seal_v2'
    assert observer['role'] == seal['role'] == role
    assert observer['source_sha256'] == OBSERVER_SOURCE_SHA256
    assert observer['runtime_max_seconds'] == 1200 and seal['observer_sha256'] == sha(observer_raw)
    assert observer['ready_sha256'] == seal['ready_sha256'] == ready_sha
    assert observer['ready_expires_unix'] == seal['ready_expires_unix'] == ready_expires
    assert observer['endpoint_addresses'] == seal['endpoint_addresses'] == endpoint_addresses
    assert observer['filter_sha256'] == seal['filter_sha256'] == filter_sha
    for key in ('boot_id', 'pid', 'start_ticks', 'invocation_id', 'netns_dev',
                'netns_inode', 'lo_ifindex', 'eth0_ifindex', 'physical_interface_name', 'started_before', 'started_after'):
        assert observer[key] == seal[key]
    for clock in (before, after):
        anchor = clock['roles'][role]
        assert anchor['boot_id'] == observer['boot_id'] and anchor['netns_ino'] == observer['netns_inode']
        assert anchor['interfaces'] == {'lo':observer['lo_ifindex'], observer['physical_interface_name']:observer['eth0_ifindex']}
    assert observer['lo_ifindex'] > 0 and observer['eth0_ifindex'] > 0
    assert observer['lo_ifindex'] != observer['eth0_ifindex']
    assert seal['inactive_and_no_jobs'] is True
    assert seal['pcap_sha256'] == sha(pcap_raw) and seal['pcap_bytes'] == len(pcap_raw)
    counters = seal['tcpdump_counters']
    assert counters['captured'] == seal['pcap_packets'] == pcap_count(pcap_raw)
    assert counters['captured'] > 0 and counters['received_by_filter'] >= counters['captured']
    assert counters['dropped_by_kernel'] == 0
    first, last = min(c['start_unix_ns'] for c in checks), max(c['end_unix_ns'] for c in checks)
    tolerance = 0 if role == 'client' else 250000000
    assert observer['started_after']['wall_ns']+tolerance < first
    assert seal['stopped_before']['wall_ns']-tolerance > last
    return observer


def clocks_admit(before, after, checks):
    for clock in (before, after):
        assert clock['schema'] == 'aegis_b03_bound_guest_clock_readback_v1'
        assert clock['source'] == 'independently_executed_bound_guest_clock_readback'
        assert clock['source_sha256'] == CLOCK_SOURCE_SHA256
        assert clock['guest_code_sha256'] == CLOCK_GUEST_CODE_SHA256
        assert clock['accepted_cells'] == 0
        if clock.get('transport') == 'ssh-public':
            assert clock['transport_wrapper_sha256'] == CLOCK_SSH_WRAPPER_SHA256
            assert type(clock['ssh_config_sha256']) is str and len(clock['ssh_config_sha256']) == 64
            assert all(char in '0123456789abcdef' for char in clock['ssh_config_sha256'])
        else:
            assert 'transport' not in clock and 'transport_wrapper_sha256' not in clock
            assert 'ssh_config_sha256' not in clock
        assert set(clock['roles']) == {'client', 'server'}
        assert clock['roles']['client']['boot_id'] != clock['roles']['server']['boot_id']
        if clock.get('transport') == 'ssh-public':
            assert clock['roles']['client']['ssh_alias'] != clock['roles']['server']['ssh_alias']
        # The parser's fixed 250 ms window must cover both guest offsets.
        assert sum(clock['roles'][role]['maximum_absolute_guest_clock_offset_ms']
                   for role in ('client', 'server')) <= 250
        for role in ('client', 'server'):
            anchor = clock['roles'][role]
            assert len(anchor['samples']) == 3
            if clock.get('transport') == 'ssh-public':
                assert [sample['ordinal'] for sample in anchor['samples']] == [0, 1, 2]
                assert len({sample['nonce'] for sample in anchor['samples']}) == 3
                assert all(type(sample['nonce']) is str and len(sample['nonce']) == 32 and
                           all(char in '0123456789abcdef' for char in sample['nonce']) and
                           sample['transport_wrapper_sha256'] == CLOCK_SSH_WRAPPER_SHA256
                           for sample in anchor['samples'])
            assert all(0 <= s['maximum_absolute_clock_offset_ms'] <= 250 for s in anchor['samples'])
            for sample in anchor['samples']:
                guest = sample['guest']
                left, right = sample['host_before_ns'], sample['host_after_ns']
                assert 0 < left <= right and 0 < guest['unix_ns']
                assert sample['maximum_absolute_clock_offset_ms'] == round(
                    max(abs(guest['unix_ns']-left), abs(guest['unix_ns']-right))/1000000, 6)
            assert anchor['maximum_absolute_guest_clock_offset_ms'] == max(
                s['maximum_absolute_clock_offset_ms'] for s in anchor['samples'])
        assert clock['maximum_absolute_guest_clock_offset_ms'] == max(
            anchor['maximum_absolute_guest_clock_offset_ms'] for anchor in clock['roles'].values())
    first, last = min(c['start_unix_ns'] for c in checks), max(c['end_unix_ns'] for c in checks)
    for role in ('client', 'server'):
        assert before.get('transport') == after.get('transport')
        if before.get('transport') == 'ssh-public':
            assert before['ssh_config_sha256'] == after['ssh_config_sha256']
        a, b = before['roles'][role], after['roles'][role]
        if before.get('transport') == 'ssh-public':
            assert a['ssh_alias'] == b['ssh_alias']
        assert all(a[k] == b[k] for k in ('boot_id', 'netns_ino', 'interfaces', 'identity_sha256'))
        for x, y in zip(a['samples'], b['samples']):
            gx, gy = x['guest'], y['guest']
            assert gy['monotonic_ns'] > gx['monotonic_ns']
            assert abs((gy['unix_ns']-gx['unix_ns'])-(gy['monotonic_ns']-gx['monotonic_ns'])) <= 10000000
        assert max(s['host_after_ns'] for s in a['samples'])+250000000 < first
        assert min(s['host_before_ns'] for s in b['samples'])-250000000 > last


def fixture_admits(before_raw, after_raw, baseline_checks, product_checks,
                   ready_sha, server_anchor, clock_before, clock_after):
    before, after = json.loads(before_raw), json.loads(after_raw)
    required_records = {'fixture-intent.json', 'fixture-state.json', 'echo-launch.json',
                        'echo-child.json', 'echo-ready.json'}
    for record in (before, after):
        assert record['schema'] == 'aegis_b03_fixture_liveness_v1'
        assert record['source'] == 'independent_fixture_pid1_pidfd_readback'
        assert record['accepted_cells'] == 0
        assert record['source_sha256'] == FIXTURE_LIVENESS_SHA256
        assert record['fixture_operator_sha256'] == FIXTURE_OPERATOR_SHA256
        assert record['fixture_source_sha256'] == FIXTURE_SOURCE_SHA256
        assert set(record['record_sha256']) == required_records
        assert all(type(value) is str and len(value) == 64 and
                   all(char in '0123456789abcdef' for char in value)
                   for value in record['record_sha256'].values())
        assert record['record_sha256']['echo-ready.json'] == ready_sha
        assert record['boot_id'] == server_anchor['boot_id']
        assert (record['netns_dev'], record['netns_inode']) == (
            server_anchor['netns_dev'], server_anchor['netns_inode'])
        assert (record['lo_ifindex'], record['eth0_ifindex'], record['physical_interface_name']) == (
            server_anchor['lo_ifindex'], server_anchor['eth0_ifindex'],
            server_anchor['physical_interface_name'])
        assert record['identity']['unit'] == 'aegis-b03-fixture-r4-echo.service'
        assert type(record['identity']['pid']) is int and record['identity']['pid'] > 1
        assert type(record['identity']['birth']) is int and record['identity']['birth'] > 0
        assert type(record['identity']['invocation_id']) is str and len(record['identity']['invocation_id']) == 32
        assert record['identity']['invocation_id'] != '0'*32
        assert type(record['identity']['cmdline_sha256']) is str and len(record['identity']['cmdline_sha256']) == 64
        assert all(char in '0123456789abcdef' for char in
                   record['identity']['invocation_id'].lower()+record['identity']['cmdline_sha256'])
        assert type(record['ready_expires_unix']) is int and 0 < record['ready_expires_unix'] < 2**63
        assert all(type(record[side][field]) is int and 0 < record[side][field] < 2**63
                   for side in ('before', 'after') for field in ('wall_ns', 'monotonic_ns'))
        assert record['ready_expires_unix']*1000000000 > record['after']['wall_ns']
        for clock in (clock_before, clock_after):
            anchor = clock['roles']['server']
            assert record['boot_id'] == anchor['boot_id']
            assert record['netns_inode'] == anchor['netns_ino']
            assert anchor['interfaces'] == {'lo':record['lo_ifindex'], record['physical_interface_name']:record['eth0_ifindex']}
    keys = ('source_sha256', 'fixture_source_sha256', 'fixture_operator_sha256',
            'boot_id', 'netns_dev', 'netns_inode', 'lo_ifindex', 'eth0_ifindex',
            'physical_interface_name',
            'identity', 'record_sha256', 'ready_expires_unix', 'binding')
    assert all(before[key] == after[key] for key in keys)
    assert before['label'] != after['label']
    assert after['prior_liveness_sha256'] == sha(before_raw)
    assert before['before']['wall_ns'] < before['after']['wall_ns'] < after['before']['wall_ns'] < after['after']['wall_ns']
    assert before['before']['monotonic_ns'] < before['after']['monotonic_ns'] < after['before']['monotonic_ns'] < after['after']['monotonic_ns']
    assert before['after']['wall_ns'] + 250000000 < min(c['start_unix_ns'] for c in baseline_checks)
    assert after['before']['wall_ns'] - 250000000 > max(c['end_unix_ns'] for c in product_checks)
    return dict(before_sha256=sha(before_raw), after_sha256=sha(after_raw))


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--ready', type=Path, required=True)
    p.add_argument('--probes', type=Path, required=True)
    p.add_argument('--client-pcap', type=Path, required=True)
    p.add_argument('--server-pcap', type=Path, required=True)
    p.add_argument('--client-observer', type=Path, required=True)
    p.add_argument('--server-observer', type=Path, required=True)
    p.add_argument('--client-seal', type=Path, required=True)
    p.add_argument('--server-seal', type=Path, required=True)
    p.add_argument('--clock-before', type=Path, required=True)
    p.add_argument('--clock-after', type=Path, required=True)
    p.add_argument('--baseline', type=Path, required=True)
    p.add_argument('--fixture-before', type=Path, required=True)
    p.add_argument('--fixture-after', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    ready_raw = private_ready(a.ready)
    ready, endpoints, filter_sha = public_binding(ready_raw)
    ready_sha = sha(ready_raw)
    endpoint_addresses = sorted(endpoints)
    before_raw, after_raw = a.clock_before.read_bytes(), a.clock_after.read_bytes()
    before, after = json.loads(before_raw), json.loads(after_raw)
    client_raw, server_raw = a.client_pcap.read_bytes(), a.server_pcap.read_bytes()
    client, server = list(packets(client_raw, endpoints)), list(packets(server_raw, endpoints))
    # SLL2 is mandatory for interface and outgoing attribution.
    assert all(p['ifindex'] is not None and p['outgoing'] is not None for p in client+server)
    probes_raw = a.probes.read_bytes(); probes = json.loads(probes_raw)
    baseline_raw = a.baseline.read_bytes(); baseline = json.loads(baseline_raw)
    assert probes['source_sha256'] == baseline['source_sha256'] == PROBE_SOURCE_SHA256
    assert probes['schema'] == baseline['schema'] == 'aegis_b03_mode_application_probes_v1'
    assert probes['mode'] in ('socks-only', 'wide-redirect-safe', 'full-wide-tun')
    assert baseline['mode'] == 'baseline' and baseline['ready_sha256'] == probes['ready_sha256'] == ready_sha
    assert baseline['ready_expires_unix'] == probes['ready_expires_unix'] == ready['expires_unix']
    assert baseline['endpoint_addresses'] == probes['endpoint_addresses'] == endpoint_addresses
    assert probes['accepted_cells'] == baseline['accepted_cells'] == 0
    assert probes['independent_packet_endpoint_review_required'] is True
    assert baseline['independent_packet_endpoint_review_required'] is True
    assert probes['total_checks'] == probes['observed_expected_cases'] == 12
    assert baseline['observed_expected_cases'] == 12
    assert baseline['total_checks'] == baseline['passed_application_policy_checks'] == 12
    assert len(probes['checks']) == len(baseline['checks']) == 12
    assert len({c['label'] for c in baseline['checks']}) == 12
    assert {c['label'] for c in baseline['checks']} == {c['label'] for c in probes['checks']}
    expected_labels = {}
    for family in (4, 6):
        for transport in ('tcp', 'udp'):
            expected_labels[f'{transport}{family}'] = (family, transport, False)
            expected_labels[f'dns-fixture{family}-{transport}'] = (family, transport, True)
            expected_labels[f'dns-real-AAAA{family}-{transport}'] = (family, transport, True)
    assert {c['label'] for c in probes['checks']} == set(expected_labels)
    for check in probes['checks']:
        family, transport, dns = expected_labels[check['label']]
        assert check['address'] in endpoints and ipaddress.ip_address(check['address']).version == family
        endpoint_key = ('dns' if dns else check['label'].split(str(family))[0]) + str(family)
        assert check['address'] == ready['probes'][endpoint_key]['address']
        assert check['port'] == ready['probes'][endpoint_key]['port']
        assert check['transport'] == transport and type(check['port']) is int
        assert (check['port'] == 53 if dns else 0 < check['port'] <= 65535)
        assert check['start_unix_ns'] < check['end_unix_ns']
        assert check['expected'] == designed_expectation(probes['mode'], family, check['label'])
    assert all(c['application_policy_check'] is True and c['response_received'] is True
               and c['expected'] == 'response' and c['start_unix_ns'] < c['end_unix_ns']
               for c in baseline['checks'])
    probe_by_label = {c['label']: c for c in probes['checks']}
    assert all((c['address'], c['port'], c['transport']) ==
               tuple(probe_by_label[c['label']][key] for key in ('address', 'port', 'transport'))
               for c in baseline['checks'])
    baseline_end = max(c['end_unix_ns'] for c in baseline['checks'])
    product_start = min(c['start_unix_ns'] for c in probes['checks'])
    assert 0 < product_start-baseline_end <= 900000000000, 'baseline_not_fresh'
    fixture_before_raw, fixture_after_raw = a.fixture_before.read_bytes(), a.fixture_after.read_bytes()
    all_checks = baseline['checks'] + probes['checks']
    clocks_admit(before, after, all_checks)
    capture_refs = {}
    anchors = {}
    for role, raw in (('client', client_raw), ('server', server_raw)):
        obs_raw = getattr(a, role+'_observer').read_bytes()
        seal_raw = getattr(a, role+'_seal').read_bytes()
        anchors[role] = capture_admits(role, obs_raw, seal_raw, raw, before, after, all_checks,
                                      ready_sha, ready['expires_unix'], endpoint_addresses, filter_sha)
        capture_refs[role] = dict(observer_sha256=sha(obs_raw), seal_sha256=sha(seal_raw))
    fixture_refs = fixture_admits(fixture_before_raw, fixture_after_raw,
                                  baseline['checks'], probes['checks'], probes['ready_sha256'],
                                  anchors['server'], before, after)
    baseline_observations = baseline_observe(
        baseline, client, server, anchors['client']['eth0_ifindex'],
        anchors['server']['eth0_ifindex'])
    observations = observe(probes, client, server, anchors['client']['eth0_ifindex'], anchors['server']['lo_ifindex'])
    result = dict(schema='aegis_b03_packet_observations_v1',
                  source_sha256=sha(Path(__file__).read_bytes()), probes_sha256=sha(probes_raw),
                  ready_sha256=ready_sha, ready_expires_unix=ready['expires_unix'],
                  endpoint_addresses=endpoint_addresses,
                  filter_sha256=filter_sha,
                  client_pcap_sha256=sha(client_raw), server_pcap_sha256=sha(server_raw),
                  clock_before_sha256=sha(before_raw), clock_after_sha256=sha(after_raw),
                  fixture_refs=fixture_refs,
                  capture_refs=capture_refs, baseline_sha256=sha(baseline_raw),
                  baseline_observations=baseline_observations, observations=observations,
                  outcome_counts=outcome_counts(observations),
                  accepted_cells=0, independent_review_required=True)
    with a.output.open('x') as stream:
        json.dump(result, stream, sort_keys=True); stream.write('\n')
    print(json.dumps({k:v for k,v in result.items() if k != 'observations'}, sort_keys=True))


if __name__ == '__main__':
    main()
