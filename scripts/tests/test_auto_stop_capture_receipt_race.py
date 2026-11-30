"""Typed FullTun Stop vs. the foreign-policy monitor's complete snapshot.

native39 method 35 (r23k, r23l, r23r) failed at the full-wide-tun fresh Stop:
the guard helper's ``block`` revokes the capture and client receipts before
its kernel deny batch, and the monitor borrowed the guardian's original guard
OFD and took a snapshot in between. It saw the still-live numeric TUN grant
without its receipt, refused under an unchanged nft generation ("persistent
guard differs from every authenticated binding"), latched a sticky
foreign_policy_drift and the guardian then refused the Stop.

The interleaving is injected, never timed: the fake helper revokes the
receipts, starts exactly one monitor assessment and continues to its kernel
batch only after an event says that assessment either finished or is waiting
for the authenticated sidecar holder. No sleep decides an outcome.
"""
import contextlib
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

TESTS = Path(__file__).resolve().parent
LIB = TESTS.parent / 'lib'
HELPER = TESTS.parent / 'aegis-device-egress-guard.sh'
sys.path.insert(0, str(LIB))
sys.path.insert(0, str(TESTS))
import aegis_auto_foreign_policy as foreign  # noqa: E402
import aegis_auto_foreign_monitor as monitor  # noqa: E402
import aegis_auto_guard_policy as policy  # noqa: E402
import test_auto_guard_policy as rows  # noqa: E402  (reviewed kernel fixture renderer)

GUARDIAN_SPEC = importlib.util.spec_from_file_location(
    'aegis_stop_capture_race_guardian', LIB / 'aegis_auto_guardian.py')
GUARDIAN = importlib.util.module_from_spec(GUARDIAN_SPEC)
GUARDIAN_SPEC.loader.exec_module(GUARDIAN)

LINUX_ROOT = sys.platform == 'linux' and os.geteuid() == 0
BOOT = (Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        if sys.platform == 'linux' else '11111111-2222-4333-8444-555555555555')
PRIVATE = 'aegis-auto@' + 'a' * 64 + '.service'
INVOCATION = 'b' * 32
STATE = rows.STATE
STATE_SHA = hashlib.sha256(STATE.rstrip(b'\n')).hexdigest()
FIELDS = {'armed': '1', 'uplink': 'eth0', 'manager': 'systemd-networkd.service',
          'capture_interface': 'aegis-tun0'}
INDEXES = {'eth0': 3, 'aegis-tun0': 37}
CLIENT = {'schema': 'aegis_device_guard_binding_v1', 'boot_id': BOOT,
          'state_sha256': STATE_SHA, 'path': 'system.slice/' + PRIVATE,
          'inode': '1234', 'invocation': INVOCATION}
MANAGER = {'schema': 'aegis_device_guard_binding_v2', 'boot_id': BOOT,
           'state_sha256': STATE_SHA, 'path': 'system.slice/systemd-networkd.service',
           'inode': '12345', 'invocation': '2' * 32, 'ifindex': 3,
           'dhcp4_server': '10.77.0.1', 'dhcp6_server': None}
CAPTURE = {'schema': 'aegis_device_guard_capture_binding_v1', 'boot_id': BOOT,
           'netns_ino': 99, 'private_unit': PRIVATE, 'invocation_id': INVOCATION,
           'main_pid': 2345, 'ifindex': 37, 'worker_sha256': 'c' * 64,
           'client_path': CLIENT['path'], 'client_inode': CLIENT['inode'],
           'client_invocation': INVOCATION}
GRANTED = rows.kernel_rows(STATE, client=CLIENT, manager=MANAGER, capture_binding=CAPTURE)
DENIED = rows.kernel_rows(STATE, manager=MANAGER)
DEVICE_TABLES = {'nftables': [{'table': {'family': 'inet', 'name': 'aegis_device_guard'}}]}
REFUSAL = 'persistent guard differs from every authenticated binding'


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


class Kernel:
    """The owned inet table plus the netfilter generation a reader brackets."""

    def __init__(self):
        self.lock = threading.Lock()
        self.generation = 1
        self.table = GRANTED
        self.reads = []

    def deny(self):
        with self.lock:
            self.table = DENIED
            self.generation += 1

    def nft(self, *argv):
        with self.lock:
            if argv == foreign.GUARD_JSON:
                self.reads.append(self.generation)
                return rows.encoded(self.table)
            if argv == foreign.GUARD_TEXT:
                return rows.kernel_text(self.table)
        raise AssertionError('unreviewed policy read: ' + repr(argv))


class Receipts:
    """The guard state directory: state plus client/capture/manager receipts."""

    def __init__(self, root):
        self.state = root / 'device-guard.conf'
        self.state.write_bytes(STATE)
        for name, value in (('client', CLIENT), ('capture', CAPTURE),
                            ('manager', MANAGER)):
            self.path(name).write_bytes(encode(value))
        for path in root.iterdir():
            path.chmod(0o600)

    def path(self, role):
        return Path(str(self.state) + '.' + role + '-binding')

    def revoke_ahead_of_kernel(self):
        # aegis-device-egress-guard.sh block): "Durable revocation precedes
        # kernel removal" - capture receipt, then client receipt, then nft.
        self.path('capture').unlink()
        self.path('client').unlink()


def plain_read(path, limit=foreign.MAX_INPUT):
    raw = Path(path).read_bytes()  # FileNotFoundError exactly like production
    if len(raw) > limit:
        raise AssertionError('fixture bound')
    return raw


@contextlib.contextmanager
def policy_inputs(kernel, *, trusted=True):
    """Real verifier inputs: nft readback bytes, receipts, live ifindexes."""
    def index(name):
        if name not in INDEXES:
            raise OSError('no interface with this name')
        return INDEXES[name]
    original_text = Path.read_text

    def read_text(path, *args, **kwargs):
        if str(path) == '/proc/sys/kernel/random/boot_id':
            return BOOT + '\n'
        return original_text(path, *args, **kwargs)
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(foreign, 'run', side_effect=kernel.nft))
        stack.enter_context(mock.patch.object(
            foreign, 'prefetch', side_effect=lambda *_argv: contextlib.nullcontext()))
        stack.enter_context(mock.patch.object(socket, 'if_nametoindex', side_effect=index))
        if not trusted:
            stack.enter_context(mock.patch.object(foreign, 'trusted_read',
                                                  side_effect=plain_read))
        if sys.platform != 'linux':
            stack.enter_context(mock.patch.object(Path, 'read_text', read_text))
        yield


def device_guard_snapshot(receipts):
    """The monitor's device-guard proof, with its PID1 candidate provider.

    The private unit's Main stays alive throughout (active, then in its typed
    Stop): PID1 always yields that cgroup's grant as a client candidate, as
    the monitor's stopping reconstruction does. Only receipts are missing.
    """
    def provider():
        return monitor.candidate_pairs(dict(CLIENT), monitor.manager_candidates(
            json.loads(receipts.path('manager').read_bytes()), {}, FIELDS))
    return foreign.verified_owned_tables(DEVICE_TABLES, receipts.state,
                                         binding_candidates=[],
                                         binding_candidate_provider=provider)


class HelperRevokesReceiptsBeforeKernel(unittest.TestCase):
    """The premise: the reviewed helper's block publishes a receipt/kernel gap."""

    def test_block_revokes_capture_and_client_receipts_before_its_batch(self):
        text = HELPER.read_text(encoding='utf-8')
        case = text.index('  block|block-rotation|bind|bind-manager|capture-bind)\n')
        block = text.index('        block)\n', case)
        capture = text.index('aegis_root_remove "$STATE.capture-binding"', block)
        client = text.index('aegis_root_remove "$STATE.client-binding"', block)
        batch = text.index('apply_rules "$(render "$client_path" "$manager_path")"', block)
        self.assertLess(block, capture)
        self.assertLess(capture, client)
        self.assertLess(client, batch)


class HalfStateIsUnverifiable(unittest.TestCase):
    """The half-state has no candidate. Only serialization can avoid it."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.receipts = Receipts(Path(directory.name))
        self.kernel = Kernel()

    def snapshot(self):
        with policy_inputs(self.kernel, trusted=False):
            return device_guard_snapshot(self.receipts)

    def test_both_complete_states_are_admitted(self):
        self.assertEqual(self.snapshot(), {('inet', 'aegis_device_guard')})
        self.receipts.revoke_ahead_of_kernel()
        self.kernel.deny()
        self.assertEqual(self.snapshot(), {('inet', 'aegis_device_guard')})

    def test_revoked_receipts_with_the_live_tun_grant_refuse_as_in_native39(self):
        self.receipts.revoke_ahead_of_kernel()
        with self.assertRaisesRegex(foreign.ForeignPolicyRefused, re.escape(REFUSAL)):
            self.snapshot()


class GuardianStopSerialization(unittest.TestCase):
    """Portable order check of the guardian's typed Stop transaction."""

    def run_stop(self, phase, *, helper_error=None):
        events = []
        held = []

        def reservation(fd):
            self.assertEqual(fd, 9)
            descriptor = os.open(os.devnull, os.O_RDONLY)
            held.append(descriptor)
            events.append('reserve')
            return descriptor

        def helper(_path, action, fd):
            self.assertEqual((action, fd), ('block', 9))
            events.append('helper')
            if helper_error is not None:
                raise helper_error

        def held_lock(fd, path):
            if path == GUARDIAN.ASSESSMENT_LOCK:
                self.assertIn(fd, held)
                events.append('sidecar_held_after_helper')
            return (1, 2)
        original_close = os.close

        def close(fd):
            if fd in held:
                events.append('release')
            return original_close(fd)
        request = {'schema': 'aegis_auto_guardian_stop_v1', 'command': 'STOP_BEGIN',
                   'boot_id': BOOT, 'invocation_id': INVOCATION, 'unit': PRIVATE}
        peer = mock.Mock()
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            intent = Path(directory) / 'auto-stop-intent.json'
            intent.write_bytes(b'{}')
            patch = lambda name, **kw: stack.enter_context(
                mock.patch.object(GUARDIAN, name, **kw))
            patch('STOP_INTENT', new=intent)
            patch('GUARD_HELPER', new=Path(__file__))
            patch('_stop_request')
            patch('_stop_peer')
            patch('_private_stop_intent', return_value=phase)
            patch('_stop_assessment_reservation', side_effect=reservation)
            patch('_run_helper_in_cgroup', side_effect=helper)
            patch('_held_lock', side_effect=held_lock)
            patch('host_anchor', return_value={'netns_ino': 44})
            patch('_policy', return_value={'policy_sha256': GUARDIAN.digest(b'deny')})
            patch('verified_module', return_value=SimpleNamespace())
            patch('_semantic_policy_snapshot', return_value=(b'deny', None, None))
            patch('_no_client_grant', return_value=True)
            patch('_replace_stop_phase')
            patch('_pid_alive', return_value=True)
            stack.enter_context(mock.patch.object(GUARDIAN.os, 'close', side_effect=close))
            if helper_error is None:
                GUARDIAN._stop_effect(peer, 42, 5, request, (), 9, None)
                peer.sendall.assert_called_once()
            else:
                with self.assertRaises(type(helper_error)):
                    GUARDIAN._stop_effect(peer, 42, 5, request, (), 9, None)
                peer.sendall.assert_not_called()
        return events

    def test_pending_deny_helper_runs_inside_the_monitor_sidecar(self):
        self.assertEqual(self.run_stop('pending_deny'),
                         ['reserve', 'helper', 'sidecar_held_after_helper', 'release'])

    def test_failed_helper_still_releases_the_sidecar(self):
        self.assertEqual(self.run_stop('pending_deny',
                                       helper_error=GUARDIAN.Refused('guard_reblock_failed')),
                         ['reserve', 'helper', 'release'])

    def test_proven_deny_stop_post_has_no_half_state_and_no_wait(self):
        self.assertEqual(self.run_stop('deny_proven'), ['helper'])


class TypedStopHolderAuthentication(unittest.TestCase):
    """The monitor waits only for the exact guardian in an exact typed Stop."""

    source = Path('/usr/local/lib/aegis/helpers/lib/aegis_auto_guardian.py')
    unit_file = Path('/etc/systemd/system/aegis-auto-guardian.service')
    holder = [['1:', 'FLOCK', 'ADVISORY', 'WRITE', '4242', '00:00:17', '0', 'EOF']]

    def check(self, *, intent_change=None, unit_change=None, armed='1',
              row_sequence=None, slice_seconds=0.02):
        intent = {'schema': 'aegis_auto_stop_intent_v1', 'boot_id': BOOT,
                  'service': PRIVATE, 'invocation_id': INVOCATION,
                  'phase': 'pending_deny'}
        intent.update(intent_change or {})
        props = {'ActiveState': 'deactivating', 'SubState': 'stop', 'MainPID': '5000',
                 'ControlPID': '5001', 'InvocationID': INVOCATION}
        props.update(unit_change or {})
        installation = {'guardian_sha256': hashlib.sha256(b'source').hexdigest(),
                        'guardian_unit_sha256': hashlib.sha256(b'unit').hexdigest()}
        facts = {'MainPID': '4242', 'ControlPID': '0', 'ActiveState': 'active',
                 'InvocationID': 'd' * 32,
                 'ControlGroup': '/system.slice/aegis-auto-guardian.service'}
        intent_path = Path('/fixture/auto-stop-intent.json')
        actor = SimpleNamespace(STOP_INTENT=intent_path, JOURNAL=Path('/fixture/journal'),
                                PRIVATE=re.compile(r'aegis-auto@[0-9a-f]{64}\.service\Z'),
                                _alive=lambda _fd: True)
        queries = []

        def trusted(path, _limit):
            path = Path(path)
            if path.name == 'auto-guardian-install.json':
                return json.dumps(installation).encode()
            if path == self.source:
                return b'source'
            if path == self.unit_file:
                return b'unit'
            if path == intent_path:
                return json.dumps(intent).encode()
            raise AssertionError('unreviewed receipt path: ' + str(path))

        def text(path, *_args, **_kwargs):
            name = str(path)
            if name == '/proc/4242/cgroup':
                return '0::/system.slice/aegis-auto-guardian.service\n'
            if name == '/proc/4242/status':
                return 'Uid:\t0\t0\t0\t0\n'
            if name == '/proc/sys/kernel/random/boot_id':
                return BOOT + '\n'
            raise AssertionError(name)

        def raw(path):
            self.assertEqual(str(path), '/proc/4242/cmdline')
            return b'/usr/bin/python3\0-I\0-B\0' + str(self.source).encode() + b'\0serve\0'

        def query(*argv):
            queries.append(argv)
            self.assertEqual(argv[:3], ('systemctl', 'show', intent['service']))
            wanted = [argv[i + 1] for i, value in enumerate(argv) if value == '-p']
            return ''.join(k + '=' + props[k] + '\n' for k in wanted).encode()
        sequence = iter(row_sequence or ())

        def holder_rows(_identity):
            return next(sequence, self.holder)
        descriptor = os.open(os.devnull, os.O_RDONLY)
        try:
            with mock.patch.object(monitor, 'actor_module', return_value=actor), \
                 mock.patch.object(monitor, 'trusted_read', side_effect=trusted), \
                 mock.patch.object(monitor, '_assessment_holder_rows', side_effect=holder_rows), \
                 mock.patch.object(monitor, '_actor_facts', return_value=facts), \
                 mock.patch.object(monitor.os, 'pidfd_open', return_value=descriptor, create=True), \
                 mock.patch.object(monitor.os, 'stat', return_value=SimpleNamespace(st_ino=7)), \
                 mock.patch.object(monitor.os.path, 'samefile', return_value=True), \
                 mock.patch.object(Path, 'read_text', text), \
                 mock.patch.object(Path, 'read_bytes', raw), \
                 mock.patch.object(Path, 'exists', lambda path: path == intent_path), \
                 mock.patch.object(monitor, 'state', return_value=(b'', {'armed': armed})), \
                 mock.patch.object(monitor, 'run', side_effect=query), \
                 mock.patch.object(monitor, 'ASSESSMENT_STOP_HOLDER_SLICE', slice_seconds, create=True):
                result = monitor._authenticated_stopped_retirement_holder(
                    SimpleNamespace(), time.monotonic() + 10)
        finally:
            with contextlib.suppress(OSError):
                os.close(descriptor)
        return result, queries

    def test_exact_pending_stop_of_the_live_invocation_is_waited_for(self):
        for sub in ('stop', 'stop-post'):
            with self.subTest(sub=sub):
                result, queries = self.check(unit_change={'SubState': sub,
                                             'MainPID': '0' if sub == 'stop-post' else '5000'})
                self.assertIs(result, True)
                self.assertEqual(len(queries), 1)

    def test_any_other_private_unit_state_remains_refused(self):
        for change in ({'ActiveState': 'active', 'SubState': 'running', 'ControlPID': '0'},
                       {'ActiveState': 'inactive', 'SubState': 'dead', 'ControlPID': '0'},
                       {'ControlPID': '0'}, {'ControlPID': '1'},
                       {'SubState': 'stop-sigterm'}, {'SubState': 'final-sigterm'},
                       {'InvocationID': 'c' * 32}, {'InvocationID': ''}):
            with self.subTest(change=change), self.assertRaisesRegex(
                    ValueError, 'assessment guardian Stop private unit changed'):
                self.check(unit_change=change)

    def test_foreign_or_stale_intent_remains_refused(self):
        for change in ({'boot_id': '99999999-2222-4333-8444-555555555555'},
                       {'service': 'aegis-client.service'},
                       {'invocation_id': 'B' * 32}, {'schema': 'other'},
                       {'extra': True}):
            with self.subTest(change=change), self.assertRaisesRegex(
                    ValueError, 'assessment guardian Stop intent changed'):
                self.check(intent_change=change)
        with self.assertRaisesRegex(ValueError, 'assessment guardian Stop intent changed'):
            self.check(armed='0')

    def test_unknown_phase_keeps_the_existing_proven_deny_refusal(self):
        with self.assertRaisesRegex(ValueError, 'assessment guardian has no stopped deny'):
            self.check(intent_change={'phase': 'other'})

    def test_proven_deny_with_a_live_private_unit_is_not_newly_admitted(self):
        with mock.patch.object(monitor, '_witness_denied'), \
             self.assertRaisesRegex(ValueError, 'assessment holder private unit still live'):
            self.check(intent_change={'phase': 'deny_proven'})

    def test_released_or_replaced_holder_returns_to_a_fresh_flock(self):
        replacement = [['2:', 'FLOCK', 'ADVISORY', 'WRITE', '4343', '00:00:17', '0', 'EOF']]
        # Three exact holder reads in the walk, one unchanged poll, then a change.
        for later in ([], replacement):
            with self.subTest(later=later):
                result, _ = self.check(row_sequence=[self.holder] * 4 + [later],
                                       slice_seconds=5.0)
                self.assertIs(result, False)


@unittest.skipUnless(LINUX_ROOT, 'root Linux flock, /proc/locks and fdinfo required')
class StopMonitorInterleaving(unittest.TestCase):
    """Actual guardian _stop_effect, sidecar flocks, monitor and verifier."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='aegis-stop-race-', dir='/run')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.root.chmod(0o700)
        self.receipts = Receipts(self.root)
        self.kernel = Kernel()
        self.intent = self.root / 'auto-stop-intent.json'
        self.drift = self.root / 'foreign-policy-drift.json'
        self.guard_lock = self.root / 'device-guard.conf.lock'
        self.sidecar = self.root / 'device-guard.conf.assessment.lock'
        for lock in (self.guard_lock, self.sidecar):
            lock.touch(mode=0o600)
            lock.chmod(0o600)
        self.guard_fd = os.open(self.guard_lock, os.O_RDWR | os.O_CLOEXEC)
        self.addCleanup(os.close, self.guard_fd)
        fcntl.flock(self.guard_fd, fcntl.LOCK_EX)  # the original held Guard OFD

    def monitor_patches(self, stack, progressed, waits):
        actor = SimpleNamespace(
            STOP_INTENT=self.intent, JOURNAL=self.root / 'journal',
            PRIVATE=re.compile(r'aegis-auto@[0-9a-f]{64}\.service\Z'),
            _alive=lambda _fd: True,
            _exclusive_flock_fdinfo=GUARDIAN._exclusive_flock_fdinfo)
        pid = os.getpid()  # the guardian thread holds the sidecar in-process
        source = Path('/usr/local/lib/aegis/helpers/lib/aegis_auto_guardian.py')
        unit_file = Path('/etc/systemd/system/aegis-auto-guardian.service')
        installation = {'guardian_sha256': hashlib.sha256(b'source').hexdigest(),
                        'guardian_unit_sha256': hashlib.sha256(b'unit').hexdigest()}
        facts = {'MainPID': str(pid), 'ControlPID': '0', 'ActiveState': 'active',
                 'InvocationID': 'd' * 32,
                 'ControlGroup': '/system.slice/aegis-auto-guardian.service'}

        def trusted(path, _limit):
            path = Path(path)
            if path.name == 'auto-guardian-install.json':
                return json.dumps(installation).encode()
            if path == source:
                return b'source'
            if path == unit_file:
                return b'unit'
            if path == self.intent:
                return self.intent.read_bytes()
            raise AssertionError('unreviewed receipt path: ' + str(path))

        def actor_facts(unit):
            if unit != 'aegis-auto-guardian.service':
                raise ValueError('not the sidecar holder')
            return facts

        def private_unit(*argv):
            # PID1 during ExecStop of the original private invocation.
            if argv[:3] != ('systemctl', 'show', PRIVATE):
                raise AssertionError(argv)
            return (f'ActiveState=deactivating\nSubState=stop\nMainPID=2345\n'
                    f'ControlPID=2400\nInvocationID={INVOCATION}\n').encode()
        original_text, original_bytes = Path.read_text, Path.read_bytes

        def read_text(path, *args, **kwargs):
            if str(path) == f'/proc/{pid}/cgroup':
                return '0::/system.slice/aegis-auto-guardian.service\n'
            return original_text(path, *args, **kwargs)

        def read_bytes(path, *args, **kwargs):
            if str(path) == f'/proc/{pid}/cmdline':
                return b'/usr/bin/python3\0-I\0-B\0' + str(source).encode() + b'\0serve\0'
            return original_bytes(path, *args, **kwargs)
        real_holder = monitor._authenticated_stopped_retirement_holder

        def holder(identity, deadline):
            result = real_holder(identity, deadline)
            if result is True:
                waits.append(json.loads(self.intent.read_bytes())['phase'])
                progressed.set()
            return result

        @contextlib.contextmanager
        def guard_lock(*, reserve_assessment=False):
            # The borrowed original Guard OFD lends no exclusion against its
            # own owner; the sidecar reservation is the only serialization.
            self.assertTrue(reserve_assessment)
            fd = monitor._acquire_assessment_reservation()
            try:
                yield fd
            finally:
                os.close(fd)

        def assess(uplink, *, mode, require_guard, allow_stopped_local_display_transition):
            # The device-guard part of assess_foreign_policy, which refused in
            # native39; its PID1 candidates come from device_guard_snapshot.
            self.assertEqual((uplink, mode, require_guard, allow_stopped_local_display_transition),
                             ('eth0', 'full-wide-tun', True, True))
            return {'owned': sorted(device_guard_snapshot(self.receipts))}
        patch = lambda target, name, **kw: stack.enter_context(
            mock.patch.object(target, name, **kw))
        patch(monitor, 'ASSESSMENT_LOCK', new=self.sidecar)
        patch(monitor, 'STATE', new=self.receipts.state)
        patch(monitor, 'DRIFT', new=self.drift)
        patch(monitor, 'actor_module', return_value=actor)
        patch(monitor, 'trusted_read', side_effect=trusted)
        patch(monitor, '_actor_facts', side_effect=actor_facts)
        patch(monitor, 'run', side_effect=private_unit)
        patch(monitor, 'state', return_value=(STATE, FIELDS))
        patch(monitor, '_authenticated_stopped_retirement_holder', side_effect=holder)
        patch(monitor, 'guard_lock', side_effect=guard_lock)
        patch(monitor, 'assess_foreign_policy', side_effect=assess)
        patch(monitor, 'assessment_options', return_value={})
        patch(monitor, 'get_generation', side_effect=lambda _gen: self.kernel.generation)
        patch(monitor, 'link_identities',
              return_value=frozenset({(1, 'lo'), (3, 'eth0'), (37, 'aegis-tun0')}))
        patch(monitor, 'cgroup_members')
        patch(monitor, '_BORROW_CONTEXT', new=None)
        patch(monitor.os.path, 'samefile', return_value=True)
        patch(Path, 'read_text', new=read_text)
        patch(Path, 'read_bytes', new=read_bytes)

    def guardian_patches(self, stack, helper):
        patch = lambda name, **kw: stack.enter_context(mock.patch.object(GUARDIAN, name, **kw))
        patch('STOP_INTENT', new=self.intent)
        patch('GUARD_LOCK', new=self.guard_lock)
        patch('ASSESSMENT_LOCK', new=self.sidecar)
        patch('GUARD_HELPER', new=Path(__file__))
        patch('_stop_peer')
        patch('_run_helper_in_cgroup', side_effect=helper)
        patch('host_anchor', return_value={'netns_ino': 44})

        def guarded_policy(_request, _guard):
            # _policy refuses on the sticky record before any semantic read.
            if self.drift.exists():
                raise GUARDIAN.Refused('foreign_policy_drift')
            return {'policy_sha256': GUARDIAN.digest(b'deny')}
        patch('_policy', side_effect=guarded_policy)
        patch('verified_module', return_value=SimpleNamespace())
        patch('_semantic_policy_snapshot', return_value=(b'deny', None, None))
        patch('_no_client_grant', return_value=True)
        patch('_pid_alive', return_value=True)

    def test_fulltun_stop_receipt_revocation_is_never_a_monitor_snapshot(self):
        progressed = threading.Event()
        waits, outcome = [], {}

        def assessment():
            try:
                outcome['monitor'] = monitor.stable_assessment(object())
            except Exception as error:  # monitor(): every exception revokes
                outcome['monitor'] = error
                monitor.publish_drift(True)
            finally:
                progressed.set()
        reader = threading.Thread(target=assessment, daemon=True)

        def helper(_path, action, fd):
            self.assertEqual((action, fd), ('block', self.guard_fd))
            self.receipts.revoke_ahead_of_kernel()
            reader.start()
            self.assertTrue(progressed.wait(timeout=30),
                            'monitor neither assessed nor waited for the Stop holder')
            self.kernel.deny()
        request = {'schema': 'aegis_auto_guardian_stop_v1', 'command': 'STOP_BEGIN',
                   'boot_id': BOOT, 'invocation_id': INVOCATION, 'unit': PRIVATE}
        peer = mock.Mock()
        with contextlib.ExitStack() as stack:
            stack.enter_context(policy_inputs(self.kernel))
            self.monitor_patches(stack, progressed, waits)
            self.guardian_patches(stack, helper)
            # Steady FullTun grant before the Stop: complete and admitted.
            self.assertEqual(monitor.stable_assessment(object()),
                             {'owned': [('inet', 'aegis_device_guard')]})
            self.kernel.reads.clear()
            try:
                GUARDIAN._stop_effect(peer, 42, 5, request, (), self.guard_fd, None)
            except GUARDIAN.Refused as error:
                outcome['stop'] = error
            reader.join(timeout=30)
            self.assertFalse(reader.is_alive())
        result = outcome['monitor']
        self.assertNotIsInstance(
            result, Exception, f'monitor snapshot inside the typed Stop refused: {result!r}')
        self.assertEqual(result, {'owned': [('inet', 'aegis_device_guard')]})
        self.assertEqual(self.kernel.reads, [2], 'monitor read the receipt/kernel half-state')
        # Only the exact pending typed Stop was ever accepted as a holder.
        self.assertTrue(waits)
        self.assertEqual(set(waits), {'pending_deny'})
        self.assertFalse(self.drift.exists())
        self.assertNotIn('stop', outcome)
        self.assertEqual(json.loads(self.intent.read_bytes())['phase'], 'deny_proven')
        peer.sendall.assert_called_once()


if __name__ == '__main__':
    unittest.main()
