#!/usr/bin/env python3
"""O1: a periodic full proof must leave the lease and the client up.

An 800 ms proof on the blocking path outlives the client's 750 ms ALIVE wait
and the 500 ms kernel lease. These tests fail on that path: the periodic
proof runs aside the heartbeat, an event stops cheap renewals until a
blocking proof, a refusal or a 2 s deadline closes, revocation still closes
within 3 s, and none of those closes install an emergency table.
"""

import contextlib
import importlib.util
import inspect
import os
import stat
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "scripts/lib/aegis_gateway_control.py"
SPEC = importlib.util.spec_from_file_location("aegis_gateway_control_periodic", SOURCE)
gw = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gw)


class Kernel:
    """One ruleset generation. Each nft batch is one commit."""

    def __init__(self, generation=10):
        self.gen = generation
        self.batches = []

    def run(self, text):
        self.batches.append(text)
        self.gen = (self.gen + 1) & 0xffffffff

    def read(self):
        return self.gen


class Events:
    def __init__(self):
        self.flag = False

    def pending(self, cfg=None):
        self.last_cfg = cfg
        seen = self.flag
        self.flag = False
        return seen


def cfg():
    return {"lan": [{"interface": "b14lan"}],
            "generations": {"b14lan": {"ifindex": 9}}}


class LeaseFixture(unittest.TestCase):
    def setUp(self):
        self.kernel = Kernel()
        self.events = Events()
        self.cfg = cfg()
        self.lock = threading.Lock()
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(mock.patch.object(gw, "lease_lock", side_effect=self._locked))
        self.stack.enter_context(mock.patch.object(gw, "write_state"))
        self.stack.enter_context(mock.patch.object(
            gw, "checked_ack_deadline", return_value=500))
        self.stack.enter_context(mock.patch.object(
            gw, "emergency_rules", side_effect=AssertionError("emergency table")))
        self.stack.enter_context(mock.patch.object(
            gw, "assessment_lock_present", return_value=False, create=True))
        self.addCleanup(self.stack.close)
        self.addCleanup(self._stop_proof)
        self.lease = None

    @contextlib.contextmanager
    def _locked(self, _state):
        with self.lock:
            yield

    def _stop_proof(self):
        lease = self.lease
        if lease is None:
            return
        lease.supersede()
        thread = lease.proof_thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2)

    def hb(self):
        return {"boot_id": "fixture-boot", "deadline_monotonic_ns": 1}

    def start(self, checks, generation=10, *, periodic=True):
        self.kernel.gen = generation
        lease = gw.HeartbeatLease(
            Path("/state"), self.cfg, self.kernel, self.kernel, self.events, checks=checks)
        lease.activate(generation)
        if periodic:
            lease.full_at = 0.0
        self.lease = lease
        return lease

    def test_an_800ms_periodic_proof_keeps_the_lease_and_the_client(self):
        def checks(*_args):
            time.sleep(0.8)

        lease = self.start(checks)
        durations = []
        for _ in range(2):
            started = time.monotonic()
            self.assertEqual(lease.handle(self.hb()), "ALIVE")
            durations.append(time.monotonic() - started)
            self.assertTrue(lease.proof_thread.is_alive())
        self.assertTrue(all(duration < 0.75 for duration in durations))
        self.assertGreaterEqual(len(self.kernel.batches), 2)
        lease.proof_thread.join(timeout=2)
        self.assertFalse(lease.proof_thread.is_alive())
        self.assertEqual(lease.account.result, ("ok", self.kernel.gen))
        self.assertEqual(self.kernel.gen, (10 + lease.account.commits) & 0xffffffff)
        # The client heartbeat after the proof still receives ALIVE.
        self.assertEqual(lease.handle(self.hb()), "ALIVE")
        self.assertEqual(lease.expected_generation, self.kernel.gen)

    def test_event_during_async_proof_stops_renewals_until_blocking_proof(self):
        def checks(*_args):
            time.sleep(2)

        lease = self.start(checks)
        trace = []

        def blocking(*_args, **_kwargs):
            trace.append("block")
            time.sleep(0.2)
            return 77

        with mock.patch.object(gw, "full_renewal", side_effect=blocking):
            started = time.monotonic()
            self.assertEqual(lease.handle(self.hb()), "ALIVE")
            self.assertLess(time.monotonic() - started, 0.75)
            self.assertTrue(lease.proof_thread.is_alive())
            committed = len(self.kernel.batches)
            self.events.flag = True
            started = time.monotonic()
            self.assertEqual(lease.handle(self.hb()), "ALIVE")
            self.assertGreaterEqual(time.monotonic() - started, 0.2)
        self.assertEqual(trace, ["block"])
        self.assertEqual(len(self.kernel.batches), committed)
        self.assertEqual(lease.account.commits, 1)
        lease.proof_thread.join(timeout=2)
        self.assertIsNone(lease.account.result)

    def test_event_and_foreign_commit_stay_blocking_outside_a_periodic_proof(self):
        lease = self.start(lambda *_args: None, periodic=False)
        lease.full_at = time.monotonic()
        trace = []

        def blocking(*_args, **_kwargs):
            trace.append("block")
            time.sleep(0.1)
            return 4

        with mock.patch.object(gw, "full_renewal", side_effect=blocking):
            self.events.flag = True
            self.assertEqual(lease.handle(self.hb()), "ALIVE")
            self.kernel.gen = 14
            lease.expected_generation = 10
            self.assertEqual(lease.handle(self.hb()), "ALIVE")
        self.assertEqual(trace, ["block", "block"])
        self.assertEqual(self.kernel.batches, [])
        self.assertIsNone(lease.proof_thread)

    def test_proof_refusal_closes_the_lease(self):
        started = threading.Event()
        go = threading.Event()

        def checks(*_args):
            started.set()
            go.wait(5)
            raise gw.Refused("gateway interface generation changed")

        lease = self.start(checks)
        self.addCleanup(go.set)
        self.assertEqual(lease.handle(self.hb()), "ALIVE")
        self.assertTrue(started.wait(1))
        committed = len(self.kernel.batches)
        go.set()
        lease.proof_thread.join(timeout=2)
        with self.assertRaisesRegex(gw.Refused, "generation changed"):
            lease.handle(self.hb())
        self.assertEqual(len(self.kernel.batches), committed)
        self.assertTrue(lease.proof_closed)

    def test_a_foreign_commit_during_async_proof_closes(self):
        def checks(*_args):
            time.sleep(2)

        lease = self.start(checks)
        self.assertEqual(lease.handle(self.hb()), "ALIVE")
        with self.lock:
            self.kernel.gen += 1
        committed = len(self.kernel.batches)
        with self.assertRaisesRegex(gw.Refused, "ruleset changed"):
            lease.handle(self.hb())
        self.assertEqual(len(self.kernel.batches), committed)

    def test_proof_timeout_closes_the_lease(self):
        release = threading.Event()

        def checks(*_args):
            release.wait(30)

        self.assertEqual(gw.PROOF_DEADLINE_SECONDS, 2.0)
        lease = self.start(checks)
        self.addCleanup(release.set)
        opened = time.monotonic()
        self.assertEqual(lease.handle(self.hb()), "ALIVE")
        time.sleep(gw.PROOF_DEADLINE_SECONDS + 0.2)
        committed = len(self.kernel.batches)
        with self.assertRaisesRegex(gw.Refused, "deadline"):
            lease.handle(self.hb())
        self.assertEqual(len(self.kernel.batches), committed)
        self.assertLess(time.monotonic() - opened, gw.PROOF_DEADLINE_SECONDS + 1.0)
        self.assertTrue(lease.proof_closed)

    def test_serve_replies_alive_from_the_heartbeat_lease(self):
        source = inspect.getsource(gw.serve)
        self.assertIn("HeartbeatLease", source)
        self.assertIn("lease.handle(heartbeat)", source)
        handle = inspect.getsource(gw.HeartbeatLease.handle)
        self.assertIn("accounted_renewal", handle)
        self.assertIn("full_renewal", handle)
        self.assertIn("after = full_proof(state, cfg, generation_reader, after)", handle)
        self.assertNotIn("emergency_rules", handle)
        proof = inspect.getsource(gw.periodic_proof_checks)
        self.assertIn("emergency=False", proof)
        self.assertNotIn("emergency_rules", proof)


class RevocationDuringProof(unittest.TestCase):
    def setUp(self):
        self.kernel = Kernel()
        self.events = Events()
        self.lock = threading.Lock()
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(mock.patch.object(gw, "lease_lock", side_effect=self._locked))
        self.stack.enter_context(mock.patch.object(gw, "write_state"))
        self.stack.enter_context(mock.patch.object(
            gw, "emergency_rules", side_effect=AssertionError("emergency table")))
        self.stack.enter_context(mock.patch.object(
            gw, "assessment_lock_present", return_value=False, create=True))
        self.addCleanup(self.stack.close)
        self.lease = None
        self.addCleanup(self._stop_proof)

    @contextlib.contextmanager
    def _locked(self, _state):
        with self.lock:
            yield

    def _stop_proof(self):
        if self.lease is not None:
            self.lease.supersede()
            thread = self.lease.proof_thread
            if thread is not None:
                thread.join(timeout=2)

    def test_revocation_during_async_proof_closes_within_three_seconds(self):
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        release = threading.Event()

        def checks(*_args):
            release.wait(5)

        self.addCleanup(release.set)
        deadline = time.monotonic_ns() + 2_500_000_000
        heartbeat = {"boot_id": boot, "deadline_monotonic_ns": deadline}
        lease = gw.HeartbeatLease(
            Path("/state"), cfg(), self.kernel, self.kernel, self.events, checks=checks)
        lease.activate(10)
        lease.full_at = 0.0
        self.lease = lease
        opened = time.monotonic()
        self.assertEqual(lease.handle(heartbeat), "ALIVE")
        self.assertIn("timeout 500ms", self.kernel.batches[-1])
        self.assertTrue(lease.proof_thread.is_alive())
        # The ACK floor refuses once less than one second remains. Land at
        # 0.85 s left: that is inside the three-second revocation bound and
        # still under the two-second periodic-proof deadline, so the close
        # is the ACK and not the proof deadline. The proof thread is still
        # blocked in its wait.
        pause = (deadline - 850_000_000 - time.monotonic_ns()) / 1_000_000_000
        if pause > 0:
            time.sleep(pause)
        committed = len(self.kernel.batches)
        with self.assertRaisesRegex(gw.Refused, "expired, near, or unbounded"):
            lease.handle(heartbeat)
        self.assertEqual(len(self.kernel.batches), committed)
        self.assertLess(time.monotonic() - opened, 3.0)
        self.assertTrue(lease.proof_thread.is_alive())


class EmergencyTableStaysOnTheBlockingDriftPath(unittest.TestCase):
    def test_periodic_policy_failure_does_not_install_an_emergency_table(self):
        state = {"policy_sha256": "ab" * 32, "source_hashes": {}, "lan": [],
                 "port_guard_sha256": "cd" * 32}
        with mock.patch.object(gw, "emergency_rules",
                               side_effect=AssertionError("emergency table")) as rules, \
                mock.patch.object(gw, "live_source_hashes",
                                  side_effect=gw.Refused("gateway source generation changed")):
            with self.assertRaisesRegex(gw.Refused, "source generation changed"):
                gw.verify_owned_policy(state, allow_changed_generation=True, emergency=False)
        rules.assert_not_called()

    def test_blocking_policy_failure_still_requests_emergency_deny(self):
        state = {"policy_sha256": "ab" * 32, "source_hashes": {}, "lan": [],
                 "port_guard_sha256": "cd" * 32}
        with mock.patch.object(gw, "emergency_rules", return_value="table") as rules, \
                mock.patch.object(gw, "run", return_value=""), \
                mock.patch.object(gw, "live_source_hashes",
                                  side_effect=gw.Refused("gateway source generation changed")):
            with self.assertRaisesRegex(gw.Refused, "emergency deny"):
                gw.verify_owned_policy(state, allow_changed_generation=True)
        rules.assert_called_once()

    def test_close_after_periodic_refusal_passes_emergency_false(self):
        seen = {}

        def verify(_cfg, **kwargs):
            seen.update(kwargs)
            raise gw.Refused("gateway source generation changed")

        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "gateway-b14.json"
            state.write_text('{"status":"active","lan":[{"interface":"b14lan"}]}')
            with mock.patch.object(gw, "read_root_file", return_value=state.read_bytes()), \
                 mock.patch.object(gw, "table_exists", return_value=True), \
                 mock.patch.object(gw, "verify_owned_policy", side_effect=verify), \
                 mock.patch.object(gw, "emergency_rules",
                                   side_effect=AssertionError("emergency table")):
                with self.assertRaisesRegex(gw.Refused, "source generation"):
                    gw.close(state, emergency=False)
        self.assertIs(seen.get("emergency"), False)
        source = inspect.getsource(gw.serve)
        self.assertIn("emergency=not periodic_close", source)


class ForeignCommitDoesNotRenewFirst(LeaseFixture):
    def test_a_foreign_commit_does_not_extend_the_lease_before_the_proof(self):
        lease = self.start(lambda *_args: None, periodic=False)
        lease.full_at = time.monotonic()
        lease.expected_generation = 10
        self.kernel.gen = 14
        seen = []

        def proof(*_args, **_kwargs):
            seen.append(len(self.kernel.batches))
            raise gw.Refused("gateway source generation changed")

        with mock.patch.object(gw, "full_proof", side_effect=proof), \
             mock.patch.object(gw, "table_exists", return_value=False):
            with self.assertRaisesRegex(gw.Refused, "source generation"):
                lease.handle(self.hb())
        self.assertEqual(seen, [0])
        self.assertEqual(self.kernel.batches, [])


def _root_stat(info):
    class Stat:
        st_mode = stat.S_IFREG | 0o600
        st_uid = 0
        st_gid = 0
        st_nlink = 1
    copied = Stat()
    copied.st_dev = info.st_dev
    copied.st_ino = info.st_ino
    copied.st_size = info.st_size
    return copied


class RealFlockBetweenHeartbeatAndWorker(unittest.TestCase):
    """The production lease lock, not a threading.Lock stand-in.

    Heartbeat and the proof worker open the state lock separately. LOCK_NB
    used to turn that overlap into a policy refusal. The waiter must block
    and then take the same flock.
    """

    def test_two_threads_wait_on_the_real_flock(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "gateway-b14.json"
            state.write_text("{}\n")
            lock = state.with_suffix(".lock")
            fd = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
            os.close(fd)
            real_fstat = os.fstat
            real_lstat = Path.lstat

            def fstat(owned):
                return _root_stat(real_fstat(owned))

            def lstat(path):
                return _root_stat(real_lstat(path))

            held = threading.Event()
            release = threading.Event()
            waiting = threading.Event()
            errors = []

            def holder():
                with gw.lease_lock(state):
                    held.set()
                    release.wait(5)

            def waiter():
                self.assertTrue(held.wait(2))
                waiting.set()
                try:
                    with gw.lease_lock(state):
                        errors.append("acquired")
                except Exception as error:
                    errors.append(type(error).__name__)

            with mock.patch.object(os, "fstat", side_effect=fstat), \
                 mock.patch.object(Path, "lstat", new=lstat):
                first = threading.Thread(target=holder)
                second = threading.Thread(target=waiter)
                first.start()
                second.start()
                self.assertTrue(waiting.wait(2))
                time.sleep(0.15)
                self.assertEqual(errors, [])
                release.set()
                second.join(2)
                first.join(2)
            self.assertFalse(first.is_alive())
            self.assertFalse(second.is_alive())
            self.assertEqual(errors, ["acquired"])

    def test_stalled_real_flock_refuses_before_heartbeat_deadline(self):
        self.assertLessEqual(gw.LEASE_LOCK_WAIT_SECONDS, 0.5)
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "gateway-b14.json"
            state.write_text("{}\n")
            lock = state.with_suffix(".lock")
            fd = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
            os.close(fd)
            real_fstat = os.fstat
            real_lstat = Path.lstat

            def fstat(owned):
                return _root_stat(real_fstat(owned))

            def lstat(path):
                return _root_stat(real_lstat(path))

            held = threading.Event()
            release = threading.Event()
            done = threading.Event()
            results = []

            def holder():
                with gw.lease_lock(state):
                    held.set()
                    release.wait(3)

            def waiter():
                if not held.wait(2):
                    results.append("holder_not_ready")
                    done.set()
                    return
                started = time.monotonic()
                try:
                    with gw.lease_lock(state):
                        results.append("acquired")
                except gw.Refused as error:
                    results.append(str(error))
                finally:
                    results.append(time.monotonic() - started)
                    done.set()

            with mock.patch.object(os, "fstat", side_effect=fstat), \
                 mock.patch.object(Path, "lstat", new=lstat), \
                 mock.patch.object(gw, "LEASE_LOCK_WAIT_SECONDS", 0.05):
                first = threading.Thread(target=holder)
                second = threading.Thread(target=waiter)
                first.start()
                second.start()
                completed_while_held = done.wait(0.8)
                release.set()
                second.join(2)
                first.join(2)
            self.assertFalse(first.is_alive())
            self.assertFalse(second.is_alive())
            self.assertTrue(completed_while_held, results)
            self.assertEqual(results[0], "gateway lease lock wait exceeded")
            self.assertLess(results[1], 0.7)


def _attr(kind, payload):
    raw_len = 4 + len(payload)
    pad = (4 - (raw_len & 3)) & 3
    return struct.pack("=HH", raw_len, kind) + payload + (b"\0" * pad)


def _nl(kind, payload):
    return struct.pack("=IHHII", 16 + len(payload), kind, 0, 0, 0) + payload


def _link(ifindex, name=None):
    body = struct.pack("=BBHiII", 0, 0, 0, ifindex, 0, 0)
    if name is not None:
        body += _attr(3, name.encode("ascii") + b"\0")
    return _nl(16, body)


def _addr(ifindex, label=None):
    body = struct.pack("=BBBBI", 2, 32, 0, 0, ifindex)
    if label is not None:
        body += _attr(3, label.encode("ascii") + b"\0")
    return _nl(20, body)


def _route(oif=None, *, table=0, dst_len=0, rta_table=None, kind=24):
    body = struct.pack("=BBBBBBBBI", 2, dst_len, 0, 0, table & 0xff, 0, 0, 0, 0)
    if rta_table is not None:
        body += _attr(15, struct.pack("=I", rta_table) if rta_table != "short" else b"\x16")
    if oif is not None:
        body += _attr(4, struct.pack("=I", oif))
    return _nl(kind, body)


def _rule(iifname=None):
    body = struct.pack("=BBBBBBBBI", 2, 0, 0, 0, 0, 0, 0, 0, 0)
    if iifname is not None:
        body += _attr(3, iifname.encode("ascii") + b"\0")
    return _nl(32, body)


class GatewayInterfaceEvents(unittest.TestCase):
    def setUp(self):
        self.scope = ({"b14lan", "lan1", "lo"}, {9, 8, 1})

    def test_events_outside_the_lan_bridge_are_not_admissions(self):
        relevant = gw.route_datagram_relevant
        self.assertFalse(relevant(_link(3, "wan0"), self.scope))
        self.assertFalse(relevant(_addr(3, "wan0"), self.scope))
        self.assertFalse(relevant(_route(3), self.scope))
        self.assertFalse(relevant(_rule("wan0"), self.scope))
        self.assertTrue(relevant(_link(9, "b14lan"), self.scope))
        self.assertTrue(relevant(_link(8, "lan1"), self.scope))
        self.assertTrue(relevant(_addr(9), self.scope))
        self.assertTrue(relevant(_route(1), self.scope))
        self.assertTrue(relevant(_route(), self.scope))
        self.assertTrue(relevant(_rule(), self.scope))
        self.assertTrue(relevant(b"\x01\x00", self.scope))

    def test_owned_table_and_main_default_stay_admissions_off_the_lan(self):
        # Table 45014 is the TPROXY local route. The main default is the
        # uplink. Neither is attributable by ifindex: a WAN device is outside
        # the gateway scope, and ignoring the event keeps cheap renewal going.
        relevant = gw.route_datagram_relevant
        wan = 3
        owned = (
            _route(wan, table=252, rta_table=45014),
            _route(wan, table=0, rta_table=45014),
            _route(wan, table=252, rta_table=45014, dst_len=32),
            _route(wan, table=252, rta_table=45014, kind=25),
            _route(wan, table=254),
            _route(wan, table=0, rta_table=254),
            _route(wan, table=254, kind=25),
            _route(wan, table=254, rta_table=100),
            _route(wan, table=252),
            _route(wan, table=252, rta_table="short"),
            _route(wan) + _route(wan, table=252, rta_table=45014),
        )
        for datagram in owned:
            self.assertTrue(relevant(datagram, self.scope), datagram.hex())
        # A non-default main route, a default in some other table, and the
        # pre-existing table-0 fixture stay off the admission path.
        self.assertFalse(relevant(_route(wan, table=254, dst_len=24), self.scope))
        self.assertFalse(relevant(_route(wan, table=100), self.scope))
        self.assertFalse(relevant(_route(wan, table=100, rta_table=100, kind=25), self.scope))
        self.assertFalse(relevant(_route(wan), self.scope))

    def test_scope_is_the_bridge_its_members_and_lo(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def add(name, index, members=()):
                node = root / name
                node.mkdir()
                (node / "ifindex").write_text(f"{index}\n")
                if members:
                    bridge = node / "brif"
                    bridge.mkdir()
                    for member in members:
                        (bridge / member).mkdir()

            add("lo", 1)
            add("b14lan", 9, ["lan1"])
            add("lan1", 8)
            add("wan0", 3)
            cfg = {"lan": [{"interface": "b14lan",
                            "port_scopes": [{"port": "lan1"}]}],
                   "generations": {"b14lan": {"ifindex": 9}}}
            with mock.patch.object(gw, "SYS_CLASS_NET", root):
                names, indexes = gw.gateway_event_scope(cfg)
        self.assertEqual(names, {"lo", "b14lan", "lan1"})
        self.assertEqual(indexes, {1, 9, 8})

    def test_pending_drops_a_foreign_link_when_the_scope_is_known(self):
        events = gw.RouteEvents.__new__(gw.RouteEvents)
        queue = [_link(3, "wan0"), BlockingIOError()]

        class Sock:
            def recv(self, _size):
                item = queue.pop(0)
                if isinstance(item, BaseException):
                    raise item
                return item

        events.sock = Sock()
        cfg = {"lan": [{"interface": "b14lan"}]}
        with mock.patch.object(gw, "gateway_event_scope",
                               return_value=({"b14lan", "lo"}, {9, 1})):
            self.assertFalse(events.pending(cfg))
        queue.append(_link(9, "b14lan"))
        queue.append(BlockingIOError())
        with mock.patch.object(gw, "gateway_event_scope",
                               return_value=({"b14lan", "lo"}, {9, 1})):
            self.assertTrue(events.pending(cfg))


if __name__ == "__main__":
    unittest.main()
