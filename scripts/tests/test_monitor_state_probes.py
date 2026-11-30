#!/usr/bin/env python3
"""Пробы состояний NP1 и NP4 без root и без управления службами.

NP4 восстановлен по двум длительностям чтения из квитанции 19.11.2026.
Проба --pending-policy запускается отдельно: это красное требование к решению
владельца, а не разрешение менять липкость или сроки в продукте.
"""
import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
import aegis_auto_foreign_monitor as monitor



def foreign_nat_rules():
    return {'nftables': [
        {'table': {'family': 'inet', 'name': 'policy_probe'}},
        {'chain': {'family': 'inet', 'table': 'policy_probe', 'name': 'out',
                   'type': 'nat', 'hook': 'output', 'prio': -100, 'policy': 'accept'}},
    ]}

def removal_timeouts(directory, *, unsafe=False):
    """Настоящие stable_assessment, event loop, revoke и запись drift.

    Подменены только часы, чтения гостя, замок и системные действия.
    Вход armed=1, стабильные поколения и отсутствие чужого изменения
    соответствуют завершённой установке перед verify/purge.
    """
    clock = [0.0]
    reads = []
    drift = Path(directory) / 'foreign-policy-drift.json'
    read_text = Path.read_text
    boot_path = Path('/proc/sys/kernel/random/boot_id')
    boot_id = '11111111-1111-4111-8111-111111111111'

    def fixture_text(path, *args, **kwargs):
        if path == boot_path:
            return boot_id + '\n'
        return read_text(path, *args, **kwargs)

    def assess(*args, **kwargs):
        if not kwargs.get('require_guard'):
            raise AssertionError('Проверка обязана требовать защиту')
        reads.append(getattr(monitor._foreign_policy._PREFETCH, 'budget', None))
        if unsafe:
            return monitor._foreign_policy.assess_rules(foreign_nat_rules(), {'ip': b'', 'ip6': b''}, [b'', b''])
        clock[0] += (5.289402550, 12.008561600)[len(reads) - 1]
        raise subprocess.TimeoutExpired(monitor._foreign_policy.UFW_UNIT, 3.0)

    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(Path, 'read_text', autospec=True, side_effect=fixture_text))
        for name, value in (
            ('DRIFT', drift),
            ('guard_lock', lambda **_: contextlib.nullcontext(9)),
            ('state', lambda: (b'', {'armed': '1', 'uplink': 'eth0'})),
            ('get_generation', lambda _: 7),
            ('link_identities', lambda: frozenset()),
            ('assessment_options', lambda _: {}),
            ('assess_foreign_policy', assess),
            ('_quiet_snapshot', lambda _: {}),
            ('shutdown_freeze', lambda _: ('ordinary', False)),
            ('ufw_table_status', lambda: 'present'),
        ):
            stack.enter_context(mock.patch.object(monitor, name, value))
        stack.enter_context(mock.patch.object(monitor.time, 'monotonic', side_effect=lambda: clock[0]))
        stack.enter_context(mock.patch.object(monitor.time, 'monotonic_ns', side_effect=lambda: int(clock[0] * 10**9)))
        stack.enter_context(mock.patch.object(monitor.select, 'select', return_value=([], [], [])))
        block = stack.enter_context(mock.patch.object(monitor.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)))
        stop = stack.enter_context(mock.patch.object(monitor, 'stop_owned_units', return_value=True))
        output = io.StringIO()
        stack.enter_context(contextlib.redirect_stdout(output))
        stack.enter_context(contextlib.redirect_stderr(output))
        result = monitor._monitor_events(1, 2, 3, [4], 5)
        block.assert_called_once()
        assert block.call_args.args[0] == ['/bin/bash', monitor.HELPER, 'block']
        assert block.call_args.kwargs['pass_fds'] == (9,)
        stop.assert_called_once_with({'aegis-client.service', 'aegis-auto@*.service', 'aegis-auto-config.service'})
        return result, json.loads(drift.read_bytes()), reads, output.getvalue()


class StateProbes(unittest.TestCase):
    def test_np4_two_receipt_timeouts_keep_deny_and_publish_sticky(self):
        with tempfile.TemporaryDirectory() as directory:
            result, drift, reads, output = removal_timeouts(directory)
        self.assertEqual(result, 'sticky')
        self.assertEqual(drift['reason'], 'foreign_policy_drift')
        self.assertEqual(drift['boot_id'], '11111111-1111-4111-8111-111111111111')
        self.assertTrue(drift['leak_possible'])
        self.assertEqual(len(reads), 2)
        self.assertIsNone(reads[0])
        self.assertEqual(reads[1], (6.0, 17.289402550))
        self.assertEqual(output.count('"read_timeout": true'), 2)
        self.assertIn('"guard_block_verified": true', output)

    def test_real_foreign_nat_refuses_immediately_and_closes_network(self):
        with self.assertRaisesRegex(monitor.ForeignPolicyRefused, 'non-filter foreign chain'):
            monitor._foreign_policy.assess_rules(foreign_nat_rules(), {'ip': b'', 'ip6': b''}, [b'', b''])
        with tempfile.TemporaryDirectory() as directory:
            result, drift, reads, output = removal_timeouts(directory, unsafe=True)
        self.assertEqual(result, 'sticky')
        self.assertTrue(drift['leak_possible'])
        self.assertEqual(len(reads), 1)
        self.assertNotIn('foreign_policy_retry', output)
        self.assertIn('"source": "foreign_policy"', output)
        self.assertIn('"guard_block_verified": true', output)

    def writer(self, directory, *, unit='aegis-device-guard-block.service',
               action='block', replacement=None, uid=0, cgroup=None, alive=True):
        root = Path(directory)
        proc = root / '99'
        (proc / 'ns').mkdir(parents=True)
        (root / '1/ns').mkdir(parents=True)
        namespace = root / 'namespace'
        namespace.touch()
        (proc / 'ns/net').symlink_to(namespace)
        (root / '1/ns/net').symlink_to(namespace)
        argv = replacement or ['/bin/bash', monitor.HELPER, action]
        (proc / 'cmdline').write_bytes(b'\0'.join(item.encode() for item in argv) + b'\0')
        (proc / 'cgroup').write_text('0::/system.slice/' + (cgroup or unit) + '\n')
        (proc / 'status').write_text(f'Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n')

        def show(*argv):
            key = argv[4]
            pid = 99 if argv[2] == unit and alive else 0
            return (f'{key}={pid}\nControlGroup=/system.slice/{argv[2]}\n'
                    'ActiveState=activating\n').encode()

        with mock.patch.object(monitor, 'PROC', root), \
             mock.patch.object(monitor, 'trusted_read', return_value=b'schema=aegis_device_guard_v2\n'), \
             mock.patch.object(monitor, 'state', return_value=(b'', {'manager': 'systemd-networkd.service'})), \
             mock.patch.object(monitor, 'run', side_effect=show):
            return monitor._ordinary_v1_writer_alive()

    def test_np1_existing_pid1_block_writer_is_already_recognized(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertTrue(self.writer(directory))

    def test_foreign_installer_is_not_an_admitted_writer(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertFalse(self.writer(directory, unit='aegis-install.service'))

    def test_substituted_command_cgroup_and_uid_are_refused(self):
        for values in (
            {'replacement': ['/bin/bash', '/tmp/unknown-helper', 'block']},
            {'replacement': ['/bin/bash', monitor.HELPER, 'block', 'extra']},
            {'cgroup': 'aegis-install.service'},
            {'uid': 1000},
            {'action': 'recover'},
            {'alive': False},
        ):
            with self.subTest(values=values), tempfile.TemporaryDirectory() as directory:
                self.assertFalse(self.writer(directory, **values))

    def held_lock(self, directory):
        path = Path(directory) / 'guard.lock'
        held = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        contender = os.open(path, os.O_RDONLY)
        self.addCleanup(os.close, held)
        self.addCleanup(os.close, contender)
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return path, held, contender, os.fstat(held)

    def test_unknown_lock_holder_never_lends_a_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            path, _, contender, original = self.held_lock(directory)
            with mock.patch.object(monitor, 'LOCK', path), \
                 mock.patch.object(monitor, '_ordinary_v1_without_auto_lease', return_value=False), \
                 mock.patch.object(monitor, '_ordinary_v1_writer_alive', return_value=False):
                with self.assertRaisesRegex(ValueError, 'unrecognized or timed-out'):
                    monitor._wait_ordinary_v1_writer(contender, original)

    def test_recognized_writer_still_expires_at_100_seconds(self):
        with tempfile.TemporaryDirectory() as directory:
            path, _, contender, original = self.held_lock(directory)
            with mock.patch.object(monitor, 'LOCK', path), \
                 mock.patch.object(monitor, '_ordinary_v1_without_auto_lease', return_value=False), \
                 mock.patch.object(monitor, '_ordinary_v1_writer_alive', return_value=True), \
                 mock.patch.object(monitor.time, 'monotonic', side_effect=[0.0, 100.001]):
                with self.assertRaisesRegex(ValueError, 'unrecognized or timed-out'):
                    monitor._wait_ordinary_v1_writer(contender, original)

    def test_replaced_lock_inode_is_refused_after_writer_release(self):
        with tempfile.TemporaryDirectory() as directory:
            path, held, contender, original = self.held_lock(directory)
            fcntl.flock(held, fcntl.LOCK_UN)
            path.rename(path.with_suffix('.original'))
            path.touch(mode=0o600)
            with mock.patch.object(monitor, 'LOCK', path), \
                 mock.patch.object(monitor, '_ordinary_v1_without_auto_lease', return_value=False):
                with self.assertRaisesRegex(ValueError, 'lock changed'):
                    monitor._wait_ordinary_v1_writer(contender, original)


def pending_policy_probe():
    with tempfile.TemporaryDirectory() as directory:
        result, _, _, _ = removal_timeouts(directory)
    if result == 'sticky':
        raise AssertionError('REQUEST: два таймаута без доказанного изменения ведут в липкий отказ; '
                             'изменение липкости требует решения владельца')


if __name__ == '__main__':
    # Красное требование политики не входит в штатное обнаружение тестов.
    if sys.argv[1:] == ['--pending-policy']:
        suite = unittest.TestSuite([unittest.FunctionTestCase(pending_policy_probe)])
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        raise SystemExit(not result.wasSuccessful())
    unittest.main(verbosity=2)
