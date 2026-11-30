#!/usr/bin/env python3
"""Inert source controls for privileged B-14 FD broker admission."""
import importlib.util
import ipaddress
import socket
import stat
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

SOURCE = Path(__file__).parent / 'lib/aegis_gateway_socket_broker.py'
sys.path.insert(0, str(SOURCE.parent))
spec = importlib.util.spec_from_file_location('aegis_gateway_socket_broker', SOURCE)
broker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(broker)


class BrokerAdmission(unittest.TestCase):
    def setUp(self):
        self.cfg = {'schema': 1, 'status': 'closed', 'listen_port': 15080,
                    'lan': [{'interface': 'lan0', 'client_cidrs': ['10.20.30.0/24']}],
                    'lease_boot_id': 'boot', 'lease_until_monotonic_ns': 1_400_000_000}
        self.listener = b'{"schema":1,"action":"listener","transport":"tcp","listen":{"ip":"0.0.0.0","port":15080}}'
        self.reply = b'{"schema":1,"action":"reply","transport":"udp","bind":{"ip":"198.51.100.10","port":53},"peer":{"ip":"10.20.30.2","port":51000}}'

    def test_exact_closed_listener_and_no_reply_before_ack(self):
        request = broker.request_shape(self.listener)
        broker.admit_request(request, self.cfg, 1_000_000_000, 'boot')
        with self.assertRaises(broker.Refused):
            broker.admit_request(broker.request_shape(self.reply), self.cfg,
                                 1_000_000_000, 'boot')

    def test_reply_requires_current_same_boot_bounded_ack_and_scope(self):
        request = broker.request_shape(self.reply)
        cfg = dict(self.cfg, status='active')
        broker.admit_request(request, cfg, 1_000_000_000, 'boot')
        for now, boot in ((1_400_000_000, 'boot'),
                          (1_000_000_000, 'different'),
                          (0, 'boot')):
            with self.subTest(now=now, boot=boot), self.assertRaises(broker.Refused):
                broker.admit_request(request, cfg, now, boot)
        outside = broker.request_shape(self.reply.replace(b'10.20.30.2', b'10.20.31.2'))
        with self.assertRaises(broker.Refused):
            broker.admit_request(outside, cfg, 1_000_000_000, 'boot')
        assert ipaddress.ip_address('10.20.30.2') in ipaddress.ip_network('10.20.30.0/24')

    def test_duplicate_oversize_dns_or_raw_request_refuses(self):
        for raw in (self.listener.replace(b'"schema":1', b'"schema":1,"schema":1'),
                    self.listener + b' ' * 1024,
                    self.listener.replace(b'"tcp"', b'"raw"'),
                    self.reply.replace(b'"udp"', b'"tcp"'),
                    self.reply.replace(b'198.51.100.10', b'localhost'),
                    self.reply.replace(b'198.51.100.10', b'203.0.113.231')):
            with self.subTest(raw=raw[:80]), self.assertRaises(broker.Refused):
                broker.request_shape(raw)

    def test_listener_port_and_target_mutants_refuse(self):
        for raw in (self.listener.replace(b'15080', b'15081'),
                    self.listener.replace(b'0.0.0.0', b'127.0.0.1')):
            with self.assertRaises(broker.Refused):
                broker.admit_request(broker.request_shape(raw), self.cfg,
                                     1_000_000_000, 'boot')

    def test_privileged_client_or_regain_attempt_refuses_before_fd_handoff(self):
        status = ('Uid:\t997\t997\t997\t997\nGid:\t997\t997\t997\t997\nGroups:\t997\n' +
                  ''.join(f'{name}:\t0000000000000000\n' for name in
                          ('CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb')) +
                  'NoNewPrivs:\t1\n')
        broker.gateway.require_capless_client_status(status, 997, 997)
        for mutated in (status.replace('CapEff:\t0000000000000000',
                                       'CapEff:\t0000000000001000'),
                        status.replace('CapBnd:\t0000000000000000',
                                       'CapBnd:\t0000000000001000'),
                        status.replace('NoNewPrivs:\t1', 'NoNewPrivs:\t0'),
                        status.replace('Uid:\t997\t997\t997\t997', 'Uid:\t0\t0\t0\t0'),
                        status.replace('Gid:\t997\t997\t997\t997', 'Gid:\t0\t0\t0\t0'),
                        status.replace('Groups:\t997', 'Groups:\t0'),
                        status + 'CapEff:\t0000000000000000\n'):
            with self.subTest(mutated=mutated[-80:]), self.assertRaises(
                    broker.gateway.Refused):
                broker.gateway.require_capless_client_status(mutated, 997, 997)

    def test_private_socket_publication_requires_root_parent_and_exact_client_owner(self):
        # Published without CAP_CHOWN: the helper runs with Group=aegis-gateway,
        # so the kernel creates root:aegis-gateway; chmod 0660 by its owner.
        gw = broker.gateway
        account = SimpleNamespace(pw_uid=997, pw_gid=997)
        group = SimpleNamespace(gr_mem=[])
        # Hermetic account database: only the data account has primary gid 997.
        own = [SimpleNamespace(pw_name=gw.DATA_USER, pw_gid=997),
               SimpleNamespace(pw_name='root', pw_gid=0)]
        primary_intruder = own + [SimpleNamespace(pw_name='intruder', pw_gid=997)]
        parent = SimpleNamespace(st_mode=stat.S_IFDIR | 0o710, st_uid=0, st_gid=997)
        fresh = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o700, st_uid=0,
                                st_gid=997, st_dev=7, st_ino=13, st_nlink=1)
        published = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o660, st_uid=0,
                                    st_gid=997, st_dev=7, st_ino=13, st_nlink=1)
        path = Path('/run/aegis-auto-gateway/fd.sock')
        with mock.patch.object(gw.pwd, 'getpwnam', return_value=account), \
             mock.patch.object(gw.pwd, 'getpwall', return_value=own), \
             mock.patch.object(gw.grp, 'getgrgid', return_value=group), \
             mock.patch.object(gw.os, 'getegid', return_value=997), \
             mock.patch.object(Path, 'lstat', side_effect=[parent, fresh, published]), \
             mock.patch.object(gw.os, 'chown') as chown, \
             mock.patch.object(gw.os, 'chmod') as chmod:
            gw.publish_private_client_socket(path)
            chown.assert_not_called()
            chmod.assert_called_once_with(path, 0o660)
        for egid, members, accounts, parent_row, leaf in (
                (0, [], own, parent, fresh),
                (997, ['intruder'], own, parent, fresh),
                (997, [], primary_intruder, parent, fresh),
                (997, [], own, SimpleNamespace(st_mode=stat.S_IFDIR | 0o730, st_uid=0, st_gid=997),
                 fresh),
                (997, [], own, parent, SimpleNamespace(st_mode=stat.S_IFSOCK | 0o700, st_uid=0,
                                                       st_gid=0, st_dev=7, st_ino=13, st_nlink=1))):
            with self.subTest(egid=egid, members=members, accounts=len(accounts)), \
                 mock.patch.object(gw.pwd, 'getpwnam', return_value=account), \
                 mock.patch.object(gw.pwd, 'getpwall', return_value=accounts), \
                 mock.patch.object(gw.grp, 'getgrgid', return_value=SimpleNamespace(gr_mem=members)), \
                 mock.patch.object(gw.os, 'getegid', return_value=egid), \
                 mock.patch.object(Path, 'lstat', side_effect=[parent_row, leaf]), \
                 mock.patch.object(gw.os, 'chmod') as chmod:
                with self.assertRaises(gw.Refused):
                    gw.publish_private_client_socket(path)
                chmod.assert_not_called()

    def test_private_socket_actor_requires_exact_pid1_invocation_and_cgroup(self):
        gw = broker.gateway
        cgroup = '/aegisgateway.slice/aegis-auto-gateway-sockets.service'
        unit = Path('/etc/systemd/system/aegis-auto-gateway-sockets.service')
        invocation = 'a' * 32
        expected = (f'ActiveState=active\nMainPID={gw.os.getpid()}\n'
                    f'ControlGroup={cgroup}\nFragmentPath={unit}\n'
                    f'InvocationID={invocation}\n')
        with mock.patch.dict(gw.os.environ, {'INVOCATION_ID': invocation}), \
             mock.patch.object(gw, 'run', return_value=expected) as run, \
             mock.patch.object(gw, 'read_root_file', return_value=b'source') as source, \
             mock.patch.object(Path, 'read_text', return_value=f'0::{cgroup}\n'):
            gw.own_pid1_actor('aegis-auto-gateway-sockets.service', unit, cgroup)
            source.assert_called_once_with(unit, 65536)
            for changed in (expected.replace('ActiveState=active', 'ActiveState=activating'),
                            expected.replace(f'MainPID={gw.os.getpid()}', 'MainPID=0'),
                            expected.replace(f'ControlGroup={cgroup}',
                                             'ControlGroup=/system.slice/forged.service'),
                            expected.replace(f'InvocationID={invocation}',
                                             f'InvocationID={"b" * 32}')):
                run.return_value = changed
                with self.subTest(changed=changed), self.assertRaises(gw.Refused):
                    gw.own_pid1_actor('aegis-auto-gateway-sockets.service', unit, cgroup)


class DeadBrokerSocket(unittest.TestCase):
    def test_sigkill_leaves_a_socket_the_next_broker_replaces(self):
        with tempfile.TemporaryDirectory() as temporary:
            dead = Path(temporary) / 'fd.sock'
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            listener.bind(str(dead))
            listener.listen(1)
            listener.close()
            self.assertTrue(broker.reclaim_dead_broker_socket(dead))
            self.assertFalse(dead.exists())

    def test_a_live_listener_and_a_symlink_stay(self):
        with tempfile.TemporaryDirectory() as temporary:
            live = Path(temporary) / 'fd.sock'
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            listener.bind(str(live))
            listener.listen(1)
            try:
                with self.assertRaises(broker.Refused):
                    broker.reclaim_dead_broker_socket(live)
                self.assertTrue(live.exists())
            finally:
                listener.close()
                live.unlink(missing_ok=True)
            link = Path(temporary) / 'fd.sock'
            target = Path(temporary) / 'other'
            target.write_text('x')
            link.symlink_to(target)
            with self.assertRaises(broker.Refused):
                broker.reclaim_dead_broker_socket(link)
            self.assertTrue(link.is_symlink())


if __name__ == '__main__':
    unittest.main()
