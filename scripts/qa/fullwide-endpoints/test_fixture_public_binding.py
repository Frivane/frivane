#!/usr/bin/env python3
"""Inert public fixture binding and capture-seal controls; no sockets, units or host changes."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import struct
import tempfile
from types import SimpleNamespace
import time
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
OPERATOR = runpy.run_path(str(HERE / 'fixture_operator.py'))
LIVENESS = runpy.run_path(str(HERE / 'fixture_liveness.py'))
PROBES = runpy.run_path(str(HERE / 'mode_probes.py'))
OBSERVER = runpy.run_path(str(HERE / 'packet_observer.py'))
READBACK = runpy.run_path(str(HERE / 'packet_readback.py'))
CLOCK = runpy.run_path(str(HERE / 'clock_readback.py'))
V4 = '8.8.8.8'
V6 = '2001:4860:4860::8888'
CLIENT4 = '9.9.9.9'
CLIENT6 = '2606:4700:4700::1111'
SERVER_BOOT = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
SLL2_HEADER = bytes.fromhex('d4c3b2a10200040000000000000000000000040014010000')
TCPDUMP_STATS = (b'%d packets captured\n%d packets received by filter\n'
                 b'%d packets dropped by kernel\n')


def ip_rows():
    return [{'ifname': 'eth0', 'ifindex': 7, 'addr_info': [
        {'family': 'inet', 'local': V4, 'prefixlen': 32, 'scope': 'global', 'flags': []},
        {'family': 'inet6', 'local': V6, 'prefixlen': 64, 'scope': 'global', 'flags': []},
        {},
    ]}]


def public_ready():
    return {'schema': 'aegis_b03_six_endpoint_fixture_v1',
            'fixture_only': True, 'operator_compatible': True,
            'expires_unix': int(time.time()) + 120,
            'probes': {name: {'address': V4 if name.endswith('4') else V6,
                              'port': 53 if name.startswith('dns') else 12000}
                       for name in ('tcp4', 'tcp6', 'udp4', 'udp6', 'dns4', 'dns6')},
            'dns_tcp': {name: {'address': V4 if name.endswith('4') else V6,
                               'port': 53} for name in ('dns_tcp4', 'dns_tcp6')}}


def identity_records(binding):
    source_sha = LIVENESS['FIXTURE_SHA']
    fixture = str(LIVENESS['FIXTURE'])
    root = LIVENESS['ROOT']
    argv = ['/usr/bin/python3', fixture, '--ready', str(root / 'echo-ready.json')]
    command = ('\0'.join(argv) + '\0').encode()
    unit = LIVENESS['UNIT']
    boot = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
    sources = {'4': V4, '6': V6}
    clients = {'4': CLIENT4, '6': CLIENT6}
    intent = {'source_path': fixture, 'source_sha256': source_sha, 'boot_id': boot,
              'binding': binding, 'aliases': [], 'client_sources': clients}
    state = {'source_sha256': source_sha, 'boot_id': boot, 'binding': binding,
             'aliases': [], 'client_sources': clients, 'server_sources': sources,
             'children': [{'role': 'echo', 'pid': 1234, 'birth': 5678}]}
    ready = {'boot_id': boot, 'started_unix': 100, 'expires_unix': 200,
             'pid': 1234, 'start_ticks': 5678, 'operator_compatible': True,
             'fixture_only': True,
             'allowed_sources': {f: [sources[f], clients[f]] for f in ('4', '6')},
             'probes': {name: {'address': sources[name[-1]],
                               'port': 53 if name.startswith('dns') else 12000}
                        for name in ('tcp4', 'tcp6', 'udp4', 'udp6', 'dns4', 'dns6')},
             'dns_tcp': {name: {'address': sources[name[-1]], 'port': 53}
                         for name in ('dns_tcp4', 'dns_tcp6')}}
    facts = {'MainPID': '1234', 'Id': unit, 'LoadState': 'loaded',
             'ActiveState': 'active', 'SubState': 'running', 'ControlPID': '0',
             'NFileDescriptorStore': '0', 'NeedDaemonReload': 'no',
             'ControlGroup': '/system.slice/' + unit,
             'InvocationID': 'a' * 32}
    process = {'pid': 1234, 'birth': 5678, 'uid': 0, 'cmdline': command,
               'cgroup': '0::/system.slice/' + unit + '\n'}
    return intent, state, {'unit': unit, 'argv': argv}, ready, facts, process, {
        'boot_id': boot, 'wall_ns': 150 * 10**9}


def liveness_window(anchor, clock_interfaces=None, observer_name='eth0'):
    """Synthetic before/after liveness receipts bracketing one probe interval."""
    t0 = 1800000000 * 10**9
    ready_sha = hashlib.sha256(b'echo-ready').hexdigest()
    names = ('fixture-intent.json', 'fixture-state.json', 'echo-launch.json',
             'echo-child.json', 'echo-ready.json')
    common = {'schema': 'aegis_b03_fixture_liveness_v1',
              'source': 'independent_fixture_pid1_pidfd_readback', 'accepted_cells': 0,
              'source_sha256': READBACK['FIXTURE_LIVENESS_SHA256'],
              'fixture_operator_sha256': READBACK['FIXTURE_OPERATOR_SHA256'],
              'fixture_source_sha256': READBACK['FIXTURE_SOURCE_SHA256'],
              'record_sha256': {name: (ready_sha if name == 'echo-ready.json' else
                                       hashlib.sha256(name.encode()).hexdigest())
                                for name in names},
              'boot_id': SERVER_BOOT, 'netns_dev': 3, 'netns_inode': 4026531840,
              'identity': {'unit': LIVENESS['UNIT'], 'pid': 1234, 'birth': 5678,
                           'invocation_id': 'a' * 32, 'cmdline_sha256': 'b' * 64},
              'binding': {'kind': 'public', 'addresses': {}},
              'ready_expires_unix': 1800000100, **anchor}
    before = dict(common, label='before',
                  before={'wall_ns': t0, 'monotonic_ns': 1000},
                  after={'wall_ns': t0 + 10**6, 'monotonic_ns': 2000})
    before_raw = json.dumps(before, sort_keys=True).encode()
    after = dict(common, label='after',
                 before={'wall_ns': t0 + 5 * 10**9, 'monotonic_ns': 3000},
                 after={'wall_ns': t0 + 5 * 10**9 + 10**6, 'monotonic_ns': 4000},
                 prior_liveness_sha256=hashlib.sha256(before_raw).hexdigest())
    server_anchor = {'boot_id': SERVER_BOOT, 'netns_dev': 3, 'netns_inode': 4026531840,
                     'lo_ifindex': 1, 'eth0_ifindex': 2,
                     'physical_interface_name': observer_name}
    interfaces = clock_interfaces or {'lo': 1, 'eth0': 2}
    clock = {'roles': {'server': {'boot_id': SERVER_BOOT, 'netns_ino': 4026531840,
                                  'interfaces': interfaces}}}
    baseline = [{'start_unix_ns': t0 + 10**9, 'end_unix_ns': t0 + 2 * 10**9}]
    product = [{'start_unix_ns': t0 + 3 * 10**9, 'end_unix_ns': t0 + 4 * 10**9}]
    return (before_raw, json.dumps(after, sort_keys=True).encode(),
            (baseline, product, ready_sha, server_anchor, clock, clock), before, after)


def sll2_record(size=20):
    return struct.pack('<IIII', 1800000000, 0, size, size) + b'\0' * size


class PublicBindingControls(unittest.TestCase):
    def test_fixture_timer_disarm_only_after_verified_inverse(self):
        calls = []
        state = {'LoadState': 'loaded', 'ActiveState': 'active'}
        def fake_run(argv, timeout=10):
            calls.append(tuple(argv))
            if argv[1] == 'show':
                return '\n'.join(f'{key}={value}' for key, value in state.items()) + '\n'
            self.assertEqual(argv[1], 'stop')
            state.update(LoadState='not-found', ActiveState='inactive')
            return ''
        target = OPERATOR['disarm_timer_after_inverse']
        with patch.dict(target.__globals__, {'run': fake_run}):
            target('aegis-b03-fixture-r4-expire')
        self.assertEqual([call[1] for call in calls], ['show', 'stop', 'show'])
        calls.clear()
        with patch.dict(target.__globals__, {'run': fake_run}):
            target('aegis-b03-fixture-r4-expire')
        self.assertEqual([call[1] for call in calls], ['show'])

    def test_same_exact_global_pair(self):
        raw = json.dumps(ip_rows())
        first = OPERATOR['public_binding'](V4, V6, raw)
        self.assertEqual(first, LIVENESS['public_binding_from_raw'](V4, V6, raw))
        self.assertEqual(first['addresses']['4']['ifindex'], 7)
        self.assertEqual(first['addresses']['6']['prefixlen'], 64)

    def test_mutated_ip_readbacks_fail(self):
        baseline = OPERATOR['public_binding'](V4, V6, json.dumps(ip_rows()))
        mutations = []
        for field, value in [('ifindex', 8), ('ifname', 'lo')]:
            rows = ip_rows(); rows[0][field] = value; mutations.append(rows)
        for family_index, field, value in [(0, 'prefixlen', 24),
                                           (1, 'scope', 'link'),
                                           (1, 'flags', ['tentative']),
                                           (1, 'tentative', True),
                                           (1, 'dadfailed', True),
                                           (1, 'optimistic', True),
                                           (1, 'tentative', 'false'),
                                           (0, 'local', CLIENT4),
                                           (0, 'family', 'inet6')]:
            rows = ip_rows(); rows[0]['addr_info'][family_index][field] = value
            mutations.append(rows)
        rows = ip_rows(); rows[0]['addr_info'][-1] = {'unexpected': 'shape'}
        mutations.append(rows)
        rows = ip_rows(); rows[0]['addr_info'].insert(-1, {
            'family': 'inet', 'local': CLIENT4, 'prefixlen': 32,
            'scope': 'global', 'flags': [], 'tentative': 'false'})
        mutations.append(rows)
        for rows in mutations:
            raw = json.dumps(rows)
            for parser in (OPERATOR['public_binding'],
                           LIVENESS['public_binding_from_raw']):
                try:
                    self.assertNotEqual(parser(V4, V6, raw), baseline)
                except RuntimeError:
                    pass

    def test_all_five_parsers_reject_multicast_scoped_and_nonglobal(self):
        baseline = public_ready()
        parsers = (lambda raw: PROBES['public_ready'](raw),
                   lambda raw: OBSERVER['parse_ready'](raw),
                   lambda raw: READBACK['public_binding'](raw))
        for parser in parsers:
            parser(json.dumps(baseline).encode())
        for value in ('203.0.113.231', 'ff02::1', 'ff0e::1',
                      'fe80::1%eth0', '127.0.0.1'):
            family = '6' if ':' in value else '4'
            altered = copy.deepcopy(baseline)
            for group in ('probes', 'dns_tcp'):
                for name in altered[group]:
                    if name.endswith(family):
                        altered[group][name]['address'] = value
            for parser in parsers:
                with self.assertRaises((AssertionError, RuntimeError, ValueError)):
                    parser(json.dumps(altered).encode())
        for v4, v6 in (('203.0.113.231', V6), (V4, 'ff0e::1'),
                       (V4, 'fe80::1%eth0')):
            for parser in (OPERATOR['public_binding'],
                           LIVENESS['public_binding_from_raw']):
                with self.assertRaises((RuntimeError, ValueError)):
                    parser(v4, v6, json.dumps(ip_rows()))

    def test_bpf_binds_owned_endpoints_without_shared_relay_capture(self):
        raw = json.dumps(public_ready()).encode()
        observer_filter = OBSERVER['parse_ready'](raw)[3]
        readback_filter = READBACK['public_binding'](raw)[2]
        self.assertEqual(hashlib.sha256(observer_filter.encode()).hexdigest(),
                         readback_filter)
        self.assertNotIn(' or port 443', observer_filter)
        self.assertNotIn(' or port 2443', observer_filter)
        self.assertIn(') and (', observer_filter)

    def test_only_readonly_ip_commands(self):
        raw = json.dumps(ip_rows()).encode()
        binding = OPERATOR['public_binding'](V4, V6, raw)
        calls = []
        def operator_ip(argv):
            calls.append(argv)
            return raw.decode()
        with patch.dict(OPERATOR['current_public_binding'].__globals__,
                        {'run': operator_ip}):
            self.assertEqual(OPERATOR['current_public_binding'](V4, V6), binding)
        self.assertEqual(calls, [['/usr/sbin/ip', '-j', 'address', 'show',
                                  'dev', 'eth0']])
        with patch.dict(LIVENESS['current_public_binding'].__globals__,
                        {'subprocess': SimpleNamespace(DEVNULL=-1,
                            run=lambda argv, **_kwargs: (
                                calls.append(argv) or SimpleNamespace(
                                    returncode=0, stderr=b'', stdout=raw)))}):
            self.assertEqual(LIVENESS['current_public_binding'](binding), binding)
        self.assertEqual(calls[-1], ['/usr/sbin/ip', '-j', 'address', 'show',
                                     'dev', 'eth0'])

    def test_public_record_and_identity_refusals(self):
        binding = OPERATOR['public_binding'](V4, V6, json.dumps(ip_rows()))
        intent, state, launch, ready, facts, process, now = identity_records(binding)
        admit = LIVENESS['same_identity']
        with patch.dict(admit.__globals__, {'current_public_binding': lambda _b: binding}):
            self.assertEqual(admit(intent, state, launch, {'argv_sha256':
                hashlib.sha256(process['cmdline']).hexdigest(), 'pid': 1234,
                'birth': 5678}, ready, facts, process, now)['unit'],
                LIVENESS['UNIT'])
            child = {'argv_sha256': hashlib.sha256(process['cmdline']).hexdigest(),
                     'pid': 1234, 'birth': 5678}
            changes = []
            for field, value in [('ifindex', 8), ('prefixlen', 24),
                                 ('scope', 'link'), ('flags', ['tentative'])]:
                altered = copy.deepcopy(state)
                altered['binding']['addresses']['4'][field] = value
                changes.append((intent, altered, child, ready, facts, process))
            altered = copy.deepcopy(state); altered['server_sources']['4'] = CLIENT4
            changes.append((intent, altered, child, ready, facts, process))
            altered = copy.deepcopy(process); altered['cmdline'] += b'x'
            changes.append((intent, state, child, ready, facts, altered))
            for candidate in changes:
                with self.assertRaises(RuntimeError):
                    admit(candidate[0], candidate[1], launch, candidate[2],
                          candidate[3], candidate[4], candidate[5], now)


class LivenessReadbackAgreement(unittest.TestCase):
    def test_liveness_receipt_names_the_uplink_its_ifindex_measures(self):
        target = LIVENESS['interface_anchor']
        indexes = {'lo': 1, 'eth0': 2}
        with patch.dict(target.__globals__, {'socket': SimpleNamespace(
                if_nametoindex=indexes.__getitem__)}):
            anchor = target()
        self.assertEqual(anchor, {'lo_ifindex': 1, 'eth0_ifindex': 2,
                                  'physical_interface_name': 'eth0'})
        before_raw, after_raw, args, _before, _after = liveness_window(anchor)
        refs = READBACK['fixture_admits'](before_raw, after_raw, *args)
        self.assertEqual(refs, {'before_sha256': hashlib.sha256(before_raw).hexdigest(),
                                'after_sha256': hashlib.sha256(after_raw).hexdigest()})

    def test_readback_binds_liveness_name_to_observer_and_clock_anchor(self):
        anchor = {'lo_ifindex': 1, 'eth0_ifindex': 2, 'physical_interface_name': 'eth0'}
        refused = [liveness_window(anchor, observer_name='ens3'),
                   liveness_window(anchor, clock_interfaces={'lo': 1, 'ens3': 2}),
                   liveness_window(anchor, clock_interfaces={'lo': 1, 'eth0': 3}),
                   liveness_window({'lo_ifindex': 1, 'eth0_ifindex': 2})]
        for before_raw, after_raw, args, _before, _after in refused:
            with self.subTest(args=args[3:]), self.assertRaises((AssertionError, KeyError)):
                READBACK['fixture_admits'](before_raw, after_raw, *args)

    def test_liveness_continuity_includes_the_interface_name(self):
        anchor = {'lo_ifindex': 1, 'eth0_ifindex': 2, 'physical_interface_name': 'eth0'}
        _b, _a, _args, before, after = liveness_window(anchor)
        self.assertTrue(LIVENESS['continuous_pair'](before, after))
        with self.assertRaises(RuntimeError):
            LIVENESS['continuous_pair'](before, dict(after, physical_interface_name='ens3'))

    def test_readback_pins_current_tracked_sources(self):
        def digest(name):
            return hashlib.sha256((HERE / name).read_bytes()).hexdigest()
        self.assertEqual(READBACK['OBSERVER_SOURCE_SHA256'], digest('packet_observer.py'))
        self.assertEqual(READBACK['PROBE_SOURCE_SHA256'], digest('mode_probes.py'))
        self.assertEqual(READBACK['CLOCK_SOURCE_SHA256'], digest('clock_readback.py'))
        self.assertEqual(READBACK['CLOCK_GUEST_CODE_SHA256'],
                         hashlib.sha256(CLOCK['CODE'].encode()).hexdigest())
        self.assertEqual(READBACK['CLOCK_SSH_WRAPPER_SHA256'],
                         hashlib.sha256(CLOCK['WRAPPER'].encode()).hexdigest())
        self.assertEqual(READBACK['FIXTURE_LIVENESS_SHA256'], digest('fixture_liveness.py'))
        self.assertEqual(READBACK['FIXTURE_OPERATOR_SHA256'], digest('fixture_operator.py'))
        self.assertEqual(READBACK['FIXTURE_SOURCE_SHA256'],
                         digest('controlled_endpoint_fixture.py'))
        self.assertEqual(LIVENESS['OPERATOR_SHA'], digest('fixture_operator.py'))
        self.assertEqual(LIVENESS['FIXTURE_SHA'], digest('controlled_endpoint_fixture.py'))


class CaptureSealControls(unittest.TestCase):
    def test_header_only_capture_seals_as_zero_packets(self):
        self.assertEqual(OBSERVER['parse_pcap'](SLL2_HEADER), 0)
        self.assertEqual(OBSERVER['stats'](TCPDUMP_STATS % (0, 0, 0)),
                         {'captured': 0, 'received_by_filter': 0, 'dropped_by_kernel': 0})
        self.assertEqual(OBSERVER['parse_pcap'](SLL2_HEADER + sll2_record()), 1)
        self.assertEqual(OBSERVER['stats'](TCPDUMP_STATS % (1, 3, 0))['captured'], 1)
        self.assertNotEqual(OBSERVER['parse_pcap'](SLL2_HEADER),
                            OBSERVER['stats'](TCPDUMP_STATS % (1, 1, 0))['captured'])

    def test_missing_truncated_or_foreign_capture_still_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(FileNotFoundError):
                OBSERVER['protected'](Path(temporary) / 'traffic.pcap', 0o600, 67108864)
        record = sll2_record()
        for raw in (b'', SLL2_HEADER[:23],
                    SLL2_HEADER[:20] + struct.pack('<I', 1),
                    SLL2_HEADER[:20] + struct.pack('<I', 113),
                    bytes.fromhex('a1b2c3d4') + SLL2_HEADER[4:],
                    bytes.fromhex('4d3cb2a1') + SLL2_HEADER[4:],
                    SLL2_HEADER[:16] + struct.pack('<I', 65535) + SLL2_HEADER[20:],
                    SLL2_HEADER + record[:15],
                    SLL2_HEADER + record[:-1],
                    SLL2_HEADER + struct.pack('<IIII', 1, 0, 0, 0),
                    SLL2_HEADER + record + b'\0'):
            with self.subTest(raw=raw[:40].hex()), self.assertRaises(RuntimeError):
                OBSERVER['parse_pcap'](raw)
        for text in (b'', TCPDUMP_STATS % (0, 0, 1), TCPDUMP_STATS % (2, 1, 0),
                     TCPDUMP_STATS.split(b'\n', 1)[1] % (0, 0),
                     TCPDUMP_STATS % (0, 0, 0) + b'0 packets captured\n'):
            with self.subTest(text=text), self.assertRaises(RuntimeError):
                OBSERVER['stats'](text)


if __name__ == '__main__':
    unittest.main()
