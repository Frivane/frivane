#!/usr/bin/env python3
"""systemctl stop during client start must not become sticky foreign drift.

The start hook can die after the client marker is in the kernel and before
its receipt exists. That one marker is deferred while the unit is still in
the owned transition. A different rule, a live intruder, a running client
or a finished unit still refuses, and the network stays closed.
"""
import contextlib
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/lib'))
sys.path.insert(0, str(ROOT / 'scripts/tests'))
import aegis_auto_foreign_monitor as monitor
import aegis_auto_foreign_policy as foreign
import aegis_auto_guard_policy as policy
from test_auto_guard_policy import BOOT_ID, STATE

HELPER = ROOT / 'scripts/aegis-device-egress-guard.sh'
INVENTORY = 'binding marker inventory changed'
RENDER = 'kernel guard differs from trusted v2 renderer'
GROUP = '/system.slice/aegis-client.service'


def refusal(message):
    error = foreign.ForeignPolicyRefused(message)
    error.inner = message
    return error


def task(pid, state='R', ppid=1):
    return '%s (bash) %s %s\n' % (pid, state, ppid)


class StartStopMarker(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.state = self.dir / 'device-guard.conf'
        self.state.write_bytes(STATE)
        self.boot = self.dir / 'boot_id'
        self.boot.write_text(BOOT_ID + '\n')
        self.cgroup_root = self.dir / 'cgroup'
        self.cgroup = self.cgroup_root / 'system.slice/aegis-client.service'
        self.cgroup.mkdir(parents=True)
        (self.cgroup / 'cgroup.procs').write_text('')
        self.proc = self.dir / 'proc'
        self.proc.mkdir()
        monitor._START_SINCE = monitor._START_KEY = None
        self.clock = {'now': 100.0}
        self.show = self.unit()
        self.calls = []

    def tearDown(self):
        monitor._START_SINCE = monitor._START_KEY = None
        self.tmp.cleanup()

    def unit(self, **over):
        fields = {
            'ActiveState': 'deactivating', 'SubState': 'stop-sigterm',
            'MainPID': '0', 'ControlPID': '0', 'ControlGroup': GROUP,
            'InvocationID': 'a' * 32, 'Result': 'success',
            'ExecMainCode': '0', 'ExecMainStatus': '0',
        }
        fields.update(over)
        return ''.join('%s=%s\n' % item for item in fields.items()).encode()

    def pin(self, pid, state='R', ppid=1):
        folder = self.proc / str(pid)
        folder.mkdir(parents=True)
        (folder / 'stat').write_text(task(pid, state, ppid))

    def members(self, text):
        (self.cgroup / 'cgroup.procs').write_text(text)

    def receipt(self, role, body):
        path = Path(str(self.state) + '.' + role + '-binding')
        if body is None:
            path.symlink_to(self.dir / 'missing-target')
        else:
            path.write_bytes(body)
        return path

    def read(self, path, limit=1 << 20, sync=False):
        raw = Path(path).read_bytes()
        if len(raw) > limit:
            raise ValueError('limit')
        return raw

    def systemctl(self, *args):
        self.assertEqual(args[:3], ('systemctl', 'show', 'aegis-client.service'))
        return self.show

    def world(self):
        return (
            mock.patch.object(monitor, 'STATE', self.state),
            mock.patch.object(monitor, 'trusted_read', self.read),
            mock.patch.object(monitor, 'BOOT_ID_PATH', self.boot),
            mock.patch.object(monitor, '_START_CGROUP', self.cgroup_root),
            mock.patch.object(monitor, 'PROC', self.proc),
            mock.patch.object(monitor, 'run', self.systemctl),
            mock.patch.object(monitor.time, 'monotonic', lambda: self.clock['now']),
        )

    def inflight(self, message=INVENTORY):
        with contextlib.ExitStack() as stack:
            for item in self.world():
                stack.enter_context(item)
            return monitor._start_inflight(refusal(message))

    def drive(self, message=INVENTORY, *, accept=None, second=None):
        def policy_call(*_args, **kwargs):
            self.calls.append(kwargs)
            if accept is not None and accept(kwargs):
                if second is not None:
                    raise second
                return {'foreign_projection_sha256': 'e' * 64}
            raise refusal(message)
        refresh = mock.Mock()
        with contextlib.ExitStack() as stack:
            for item in self.world():
                stack.enter_context(item)
            stack.enter_context(mock.patch.object(
                monitor, 'guard_lock', side_effect=lambda **_k: contextlib.nullcontext()))
            stack.enter_context(mock.patch.object(monitor, 'get_generation', return_value=5))
            stack.enter_context(mock.patch.object(monitor, 'assess_foreign_policy', side_effect=policy_call))
            stack.enter_context(mock.patch.object(
                monitor, 'cgroup_members', side_effect=ValueError('census replaced')))
            stack.enter_context(mock.patch.object(monitor, '_ruleset_capture', return_value=contextlib.nullcontext([])))
            stack.enter_context(mock.patch.object(monitor, '_refresh_baseline', refresh))
            stack.enter_context(mock.patch.object(monitor, 'link_identities', return_value=frozenset({(1, 'lo')})))
            try:
                result = monitor.stable_assessment(object())
            except (ValueError, OSError) as error:
                self.assertEqual(refresh.call_count, 0)
                return 'refused: %s' % error
        self.assertEqual(refresh.call_count, 0)
        return 'deferred' if result is monitor.DEFERRED else 'proof'

    def test_stop_during_start_defers_the_unpublished_client_marker(self):
        def accept(kwargs):
            pairs = kwargs.get('binding_candidates') or []
            return pairs and pairs[-1]['client']['invocation'] == 'a' * 32 and pairs[-1]['manager'] is None
        self.assertEqual(self.drive(accept=accept), 'deferred')
        self.assertEqual(len(self.calls), 2)
        self.assertNotIn('binding_candidates', self.calls[0])
        self.assertFalse(self.calls[1].get('pending_capture'))

    def test_candidate_binds_the_live_cgroup_and_state(self):
        manager = b'{"schema":"manager-bytes"}'
        self.receipt('manager', manager)
        spec = self.inflight()
        self.assertEqual(spec['mode'], 'marker')
        self.assertEqual(spec['manager'], manager)
        client = spec['client']
        self.assertEqual(client['inode'], str(self.cgroup.lstat().st_ino))
        self.assertEqual(client['path'], 'system.slice/aegis-client.service')
        self.assertEqual(client['state_sha256'], hashlib.sha256(STATE.rstrip(b'\n')).hexdigest())
        self.assertEqual(client['boot_id'], BOOT_ID)
        self.assertEqual(client['invocation'], 'a' * 32)

    def test_start_pre_with_a_dead_control_process_defers(self):
        self.show = self.unit(ActiveState='activating', SubState='start-pre')
        self.assertEqual(self.drive(accept=lambda kw: bool(kw.get('binding_candidates'))), 'deferred')

    def test_start_post_without_the_capture_accept_defers(self):
        self.show = self.unit(ActiveState='activating', SubState='start-post')
        self.receipt('client', b'{"client":true}')
        self.receipt('capture', b'{"ifindex":7}')
        self.assertEqual(self.drive(RENDER, accept=lambda kw: kw.get('pending_capture') is True), 'deferred')
        self.assertNotIn('binding_candidates', self.calls[1])

    def test_reproof_refusal_stays_a_refusal(self):
        result = self.drive(accept=lambda kw: bool(kw.get('binding_candidates')),
                            second=refusal('foreign rule'))
        self.assertEqual(result, 'refused: foreign rule')

    def test_running_client_is_not_an_owned_stop(self):
        self.show = self.unit(ActiveState='active', SubState='running', MainPID='40', ControlPID='0')
        self.pin(40)
        self.assertIsNone(self.inflight())
        self.assertTrue(self.drive().startswith('refused: ' + INVENTORY))
        self.assertEqual(len(self.calls), 1)

    def test_inactive_unit_is_not_an_owned_stop(self):
        self.show = self.unit(ActiveState='inactive', SubState='dead')
        self.assertIsNone(self.inflight())
        self.assertTrue(self.drive().startswith('refused:'))

    def test_auto_restart_is_not_an_owned_stop(self):
        self.show = self.unit(ActiveState='activating', SubState='auto-restart')
        self.assertIsNone(self.inflight())

    def test_live_start_hook_is_not_an_owned_stop(self):
        self.show = self.unit(ActiveState='activating', SubState='start-pre', ControlPID='77')
        self.pin(77)
        self.assertIsNone(self.inflight())

    def test_failed_without_a_signal_is_not_an_owned_stop(self):
        self.show = self.unit(ActiveState='failed', SubState='failed', Result='exit-code', ExecMainCode='1')
        self.assertIsNone(self.inflight())

    def test_failed_by_signal_defers_the_same_marker(self):
        self.show = self.unit(ActiveState='failed', SubState='failed', Result='signal', ExecMainCode='killed')
        self.assertEqual(self.drive(accept=lambda kw: bool(kw.get('binding_candidates'))), 'deferred')

    def test_durable_client_receipt_is_not_replaced(self):
        self.receipt('client', b'{"durable":true}')
        self.assertIsNone(self.inflight())
        self.assertTrue(self.drive().startswith('refused:'))
        self.assertEqual(len(self.calls), 1)

    def test_symlink_receipt_refuses(self):
        self.receipt('client', None)
        self.assertIsNone(self.inflight())

    def test_capture_receipt_absent_does_not_use_capture_mode(self):
        self.assertIsNone(self.inflight(RENDER))

    def test_other_refusal_is_unchanged(self):
        self.assertIsNone(self.inflight('non-filter foreign chain'))

    def test_window_expires_and_a_new_invocation_starts_another(self):
        self.assertIsNotNone(self.inflight())
        self.clock['now'] = 129.0
        self.assertIsNotNone(self.inflight())
        self.clock['now'] = 130.0
        self.assertIsNone(self.inflight())
        self.show = self.unit(InvocationID='b' * 32)
        self.assertEqual(self.inflight()['client']['invocation'], 'b' * 32)

    def test_live_intruder_refuses_and_a_control_descendant_does_not(self):
        self.members('99\n')
        self.pin(99, ppid=1)
        self.assertTrue(self.drive(accept=lambda kw: bool(kw.get('binding_candidates'))).startswith(
            'refused: unexpected client cgroup process'))
        self.calls.clear()
        self.members('50\n51\n')
        self.pin(50, ppid=1)
        self.pin(51, ppid=50)
        self.show = self.unit(ControlPID='50')
        self.assertEqual(self.drive(accept=lambda kw: bool(kw.get('binding_candidates'))), 'deferred')

    def test_zombie_is_not_an_intruder(self):
        self.members('99\n')
        self.pin(99, state='Z', ppid=1)
        self.assertEqual(self.drive(accept=lambda kw: bool(kw.get('binding_candidates'))), 'deferred')

    def test_missing_cgroup_during_stop_has_nobody_to_egress(self):
        (self.cgroup / 'cgroup.procs').unlink()
        self.cgroup.rmdir()
        self.cgroup.parent.rmdir()
        self.assertTrue(policy.start_stop_quiet(
            {'ControlGroup': GROUP, 'ActiveState': 'deactivating', 'MainPID': '0', 'ControlPID': '0'},
            self.cgroup_root, self.proc))
        self.assertFalse(policy.start_stop_quiet(
            {'ControlGroup': GROUP, 'ActiveState': 'activating', 'MainPID': '0', 'ControlPID': '0'},
            self.cgroup_root, self.proc))

    def test_wrong_unit_cgroup_is_not_ours(self):
        self.show = self.unit(ControlGroup='/system.slice/other.service')
        self.assertIsNone(self.inflight())


class PendingCapture(unittest.TestCase):
    def test_flag_skips_the_capture_receipt_and_requires_the_closed_table(self):
        reads, seen = [], {}

        def read(path, limit=4096, sync=False):
            reads.append(str(path))
            if str(path).endswith('device-guard.conf'):
                return b'schema=aegis_device_guard_v2\n'
            if str(path).endswith('.capture-binding'):
                return b'{"ifindex":7}'
            raise FileNotFoundError(path)

        def verify(*_args, **kwargs):
            seen['capture'] = kwargs.get('capture_binding')
            return 'ok'

        nft = {'nftables': [{'table': {'family': 'inet', 'name': 'aegis_device_guard'}}]}
        original = Path.read_text

        def read_text(path, *args, **kwargs):
            if str(path) == '/proc/sys/kernel/random/boot_id':
                return BOOT_ID + '\n'
            return original(path, *args, **kwargs)

        patches = (
            mock.patch.object(foreign, 'trusted_read', side_effect=read),
            mock.patch.object(foreign, 'run', return_value=b'{}'),
            mock.patch.object(foreign, 'prefetch', return_value=contextlib.nullcontext()),
            mock.patch.object(foreign, 'interface_index', return_value=7),
            mock.patch.object(policy, 'verify_expected_policy', side_effect=verify),
            mock.patch.object(Path, 'read_text', read_text),
        )
        with contextlib.ExitStack() as stack:
            for item in patches:
                stack.enter_context(item)
            foreign.verified_owned_tables(nft, Path('/var/lib/aegis-install/client/device-guard.conf'),
                                          pending_capture=True)
        self.assertIsNone(seen['capture'])
        self.assertFalse(any(path.endswith('.capture-binding') for path in reads))
        reads.clear()
        seen.clear()
        with contextlib.ExitStack() as stack:
            for item in patches:
                stack.enter_context(item)
            foreign.verified_owned_tables(nft, Path('/var/lib/aegis-install/client/device-guard.conf'))
        self.assertEqual(seen['capture'], b'{"ifindex":7}')
        self.assertTrue(any(path.endswith('.capture-binding') for path in reads))


class StartHookTerm(unittest.TestCase):
    def test_term_during_start_reblocks_without_touching_the_manager_receipt(self):
        text = HELPER.read_text()
        body = text.split('owned_start_term() {', 1)[1].split('\n}', 1)[0]
        self.assertIn('trap - TERM', body)
        self.assertIn('aegis_root_remove "$STATE.client-binding"', body)
        self.assertIn('aegis_root_remove "$STATE.capture-binding"', body)
        self.assertNotIn('manager-binding', body)
        self.assertIn('render \'\' "${manager_path:-}"', body)
        self.assertIn('exit 143', body)
        legacy = text.split('  capture-bind-legacy)', 1)[1].split('\n  block|', 1)[0]
        mint = legacy.split('capture_binding_index_legacy mint', 1)[0]
        self.assertIn('trap owned_start_term TERM', mint)
        self.assertLess(legacy.index('trap owned_start_term TERM'), legacy.index('trap - TERM'))
        bind = text.split('private_bind_step rules_begin', 1)[1].split('apply_rules "$(render "$client_path"', 1)[0]
        self.assertIn('[[ "$ACTION" == bind || "$ACTION" == capture-bind ]]', bind)
        self.assertIn('trap owned_start_term TERM', bind)
        self.assertIn('trap - TERM', text.split('bind|bind-manager|capture-bind)', 1)[1].split('manager-ready)', 1)[0])


if __name__ == '__main__':
    unittest.main()
