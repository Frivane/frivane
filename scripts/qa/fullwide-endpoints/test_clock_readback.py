#!/usr/bin/env python3
"""Inert SSH clock adapter controls; starts only local pipe-backed Python mocks."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
SOURCE = HERE / 'clock_readback.py'
SPEC = importlib.util.spec_from_file_location('aegis_clock_readback', SOURCE)
clock = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(clock)
BOOT = '11111111-2222-3333-4444-555555555555'
SERVER_BOOT = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'

MOCK = r'''import json,sys,time
print(json.dumps({'ready':'aegis-clock-v1'}),flush=True)
for line in sys.stdin:
 req=json.loads(line)
 guest={'unix_ns':time.time_ns(),'monotonic_ns':time.monotonic_ns(),
        'boot_id':'11111111-2222-3333-4444-555555555555','netns_ino':123,
        'uplink':'eth0','interfaces':{'lo':1,'eth0':2}}
 if sys.argv[1]=='stale': req['nonce']='0'*32
 if sys.argv[1]=='boot': guest['boot_id']='00000000-0000-0000-0000-000000000000'
 if sys.argv[1]=='shape': guest.update(json.loads(sys.argv[2]))
 print(json.dumps({'nonce':req['nonce'],'ordinal':req['ordinal'],'guest':guest}),flush=True)
'''
ROUTE_HEADER = 'Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n'


def launch(kind, shape=None):
    def start(_argv, **kwargs):
        extra = [] if shape is None else [json.dumps(shape)]
        return subprocess.Popen([sys.executable, '-I', '-B', '-u', '-c', MOCK, kind, *extra],
                                **kwargs)
    return start


def route(name, destination, gateway, flags, mask, metric=100):
    return '\t'.join((name, destination, gateway, flags, '0', '0', str(metric), mask,
                      '0', '0', '0')) + '\n'


def run_guest_code(route_table, indexes):
    """Execute the byte-exact guest code against inert /proc and ifindex fakes."""
    files = {'/proc/net/route': route_table, '/proc/sys/kernel/random/boot_id': BOOT + '\n'}

    class GuestPath:
        def __init__(self, path):
            self.path = str(path)

        def read_text(self):
            return files[self.path]

    fake_pathlib = ModuleType('pathlib')
    fake_pathlib.Path = GuestPath
    real_stat = os.stat

    def guest_stat(path, *args, **kwargs):
        if path == '/proc/self/ns/net':
            return SimpleNamespace(st_ino=4026531840)
        return real_stat(path, *args, **kwargs)

    def index(name):
        if name not in indexes:
            raise OSError('no such device')
        return indexes[name]

    output = io.StringIO()
    with mock.patch.dict(sys.modules, {'pathlib': fake_pathlib}), \
            mock.patch.object(os, 'geteuid', return_value=0), \
            mock.patch.object(os, 'stat', guest_stat), \
            mock.patch.object(socket, 'if_nametoindex', index), \
            contextlib.redirect_stdout(output):
        exec(compile(clock.CODE, '<aegis-clock-code>', 'exec'), {})
    return json.loads(output.getvalue())


class ClockAdapterControls(unittest.TestCase):
    def test_existing_guest_code_is_byte_exact_and_ssh_options_are_nonmultiplexed(self):
        self.assertEqual(clock.sha(clock.CODE.encode()),
                         '322abb5e433ba0f97ecd8bbd952b88ac67af6ce743d1c26990aaf9baf416548c')
        argv = clock.ssh_argv('fixture-role', Path('/private/config'))
        joined = ' '.join(argv)
        for option in ('StrictHostKeyChecking=yes', 'BatchMode=yes', 'IdentitiesOnly=yes',
                       'ConnectTimeout=12', 'ControlMaster=no', 'ControlPath=none',
                       'ControlPersist=no'):
            self.assertIn(option, joined)
        self.assertNotIn('@', argv[-2])
        self.assertNotIn('token', joined.lower())

    def test_fresh_local_pipe_challenges_cover_three_complete_round_trips(self):
        identity = {'ssh_alias':'fixture-role', 'expected_boot':BOOT}
        samples = clock.ssh_samples(identity, Path('/inert/config'), BOOT, launch('good'))
        self.assertEqual(len(samples), 3)
        self.assertEqual(len({sample['nonce'] for sample in samples}), 3)
        self.assertEqual([sample['ordinal'] for sample in samples], [0,1,2])
        self.assertTrue(all(sample['host_before_ns'] <= sample['guest']['unix_ns'] <=
                            sample['host_after_ns'] for sample in samples))
        self.assertTrue(all(sample['maximum_absolute_clock_offset_ms'] <= 250 for sample in samples))
        self.assertEqual(clock.check_samples(samples),
                         max(sample['maximum_absolute_clock_offset_ms'] for sample in samples))
        self.assertTrue(all(sample['transport_wrapper_sha256'] ==
                            hashlib.sha256(clock.WRAPPER.encode()).hexdigest() for sample in samples))

    def test_guest_code_records_main_table_default_route_uplink(self):
        kvm = (ROUTE_HEADER +
               route('enp0s1', '00000000', '0202000A', '0003', '00000000') +
               route('enp0s1', '00000000', '0202000A', '0003', '00000000', metric=200) +
               route('enp0s1', '0002000A', '00000000', '0001', '00FFFFFF'))
        guest = run_guest_code(kvm, {'lo': 1, 'enp0s1': 2})
        self.assertEqual(guest['uplink'], 'enp0s1')
        self.assertEqual(guest['interfaces'], {'lo': 1, 'enp0s1': 2})
        self.assertEqual(guest['boot_id'], BOOT)
        public = ROUTE_HEADER + route('eth0', '00000000', '0101A8C0', '0003', '00000000')
        self.assertEqual(run_guest_code(public, {'lo': 1, 'eth0': 7})['interfaces'],
                         {'lo': 1, 'eth0': 7})
        for table in (ROUTE_HEADER + route('enp0s1', '0002000A', '00000000', '0001', '00FFFFFF'),
                      kvm + route('eth1', '00000000', '0103000A', '0003', '00000000')):
            with self.subTest(table=table), self.assertRaises(AssertionError):
                run_guest_code(table, {'lo': 1, 'enp0s1': 2, 'eth1': 3})

    def test_detected_kvm_uplink_is_recorded_and_bound(self):
        identity = {'ssh_alias':'fixture-role', 'expected_boot':BOOT}
        shape = {'uplink':'enp0s1', 'interfaces':{'lo':1, 'enp0s1':2}}
        samples = clock.ssh_samples(identity, Path('/inert/config'), BOOT, launch('shape', shape))
        self.assertEqual([sample['guest']['uplink'] for sample in samples], ['enp0s1']*3)
        self.assertEqual(samples[0]['guest']['interfaces'], {'lo':1, 'enp0s1':2})
        clock.check_samples(samples)
        changed = [dict(sample, guest=dict(sample['guest'])) for sample in samples]
        changed[2]['guest'].update(uplink='eth0', interfaces={'lo':1, 'eth0':2})
        with self.assertRaises(AssertionError):
            clock.check_samples(changed)

    def test_interfaces_must_be_lo_plus_one_distinct_admitted_uplink(self):
        identity = {'ssh_alias':'fixture-role', 'expected_boot':BOOT}
        for shape in ({'interfaces':{'lo':1, 'eth0':2, 'enp0s1':3}},
                      {'uplink':'enp0s1'},
                      {'uplink':'enp0s1', 'interfaces':{'enp0s1':2}},
                      {'interfaces':{'lo':2, 'eth0':2}},
                      {'interfaces':{'lo':1, 'eth0':0}},
                      {'interfaces':{'lo':1, 'eth0':True}},
                      {'uplink':'lo', 'interfaces':{'lo':1}},
                      {'uplink':'aegis0', 'interfaces':{'lo':1, 'aegis0':2}},
                      {'uplink':'tun0', 'interfaces':{'lo':1, 'tun0':2}},
                      {'uplink':None}):
            with self.subTest(shape=shape), self.assertRaises(AssertionError):
                clock.ssh_samples(identity, Path('/inert/config'), BOOT, launch('shape', shape))

    def test_stale_nonce_and_wrong_boot_refused(self):
        identity = {'ssh_alias':'fixture-role', 'expected_boot':BOOT}
        for kind in ('stale', 'boot'):
            with self.subTest(kind=kind), self.assertRaises(AssertionError):
                clock.ssh_samples(identity, Path('/inert/config'), BOOT, launch(kind))

    def test_operator_owned_private_identity_and_config_custody(self):
        with tempfile.TemporaryDirectory(dir=HERE) as temporary:
            base = Path(temporary)
            base.chmod(0o700)
            role = base / 'client'
            role.mkdir(mode=0o700)
            config = base / 'ssh-config'
            config.write_text('Host fixture-role\n  HostName example.invalid\n')
            config.chmod(0o600)
            digest = clock.sha(config.read_bytes())
            identity = {'role':'client', 'ssh_alias':'fixture-role',
                        'ssh_config_sha256':digest, 'expected_boot':BOOT}
            path = role / 'host-identity.json'
            path.write_text(json.dumps(identity))
            path.chmod(0o600)
            raw, actual = clock.read_host_identity(base, 'client', config, digest)
            self.assertEqual(json.loads(raw), actual)
            self.assertEqual(path.stat().st_uid, os.getuid())
            with mock.patch.object(clock.os, 'getuid', return_value=os.getuid()+1):
                with self.assertRaises(AssertionError):
                    clock.read_host_identity(base, 'client', config, digest)
            config.write_text('Host fixture-role\n  HostName changed.invalid\n')
            with self.assertRaises(AssertionError):
                clock.read_host_identity(base, 'client', config, digest)

    def test_safe_ssh_config_directives_and_distinct_roles_before_launch(self):
        safe = b'''Host client-role
  HostName client.example.invalid
  User root
  IdentityFile ~/.ssh/id_ed25519
  BatchMode yes
  ConnectTimeout 12
  ControlMaster no
  ControlPath none
  IdentitiesOnly yes
  KbdInteractiveAuthentication no
  PasswordAuthentication no
  PreferredAuthentications publickey
  StrictHostKeyChecking yes
Host server-role
  HostName server.example.invalid
  User root
'''
        identities = {'client': (b'client', {'ssh_alias':'client-role',
                        'expected_boot':BOOT}),
                      'server': (b'server', {'ssh_alias':'server-role',
                        'expected_boot':SERVER_BOOT})}
        clock.admit_public_roles(identities, safe, BOOT, SERVER_BOOT)
        for directive in ('Include other.conf', 'Match exec true', 'ProxyCommand true',
                          'ProxyJump jump', 'KnownHostsCommand true', 'LocalCommand true',
                          'RemoteForward 1 localhost:2', 'SendEnv SECRET', 'SetEnv X=1',
                          'PKCS11Provider /tmp/provider'):
            with self.subTest(directive=directive), self.assertRaises(AssertionError):
                clock.admit_public_roles(identities, safe + directive.encode() + b'\n',
                                         BOOT, SERVER_BOOT)
        duplicate_alias = {**identities, 'server': (b'server',
                           {'ssh_alias':'client-role','expected_boot':SERVER_BOOT})}
        with self.assertRaises(AssertionError):
            clock.admit_public_roles(duplicate_alias, safe, BOOT, SERVER_BOOT)
        duplicate_boot = {**identities, 'server': (b'server',
                          {'ssh_alias':'server-role','expected_boot':BOOT})}
        with self.assertRaises(AssertionError):
            clock.admit_public_roles(duplicate_boot, safe, BOOT, BOOT)

    def test_bindaddress_selects_only_a_literal_local_source(self):
        config = b'''Host client-role
  HostName 127.0.0.2
  Port 2222
  BindAddress 127.0.0.2
  StrictHostKeyChecking yes
Host server-role
  HostName server.example.invalid
  BindAddress ::1
'''
        aliases = ['client-role', 'server-role']
        clock.admit_ssh_config(config, aliases)
        for directive in (b'  BindAddress client.example.invalid\n',
                          b'  BindAddress 127.0.0.2 127.0.0.3\n',
                          b'  BindInterface lo\n'):
            with self.subTest(directive=directive), self.assertRaises(AssertionError):
                clock.admit_ssh_config(config + directive, aliases)


if __name__ == '__main__':
    unittest.main()
