"""Adversarial source checks for the native AUTO deny witness.

These fixtures do not claim installed Linux packet evidence.  Native proof
requires a live nft trace and a receiver in a separate network namespace.
"""
import hashlib
import json
import os
import selectors
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
sys.path.insert(0, str(ROOT / "qa" / "auto-native"))

import aegis_auto_native_witness as witness
from aegis_auto_native_witness import (Challenge, NativeWitnessRefused,
                                       _checksum, _l2_frame, _trace_drop,
                                       policy_projection)
from native_guard_readback import _projection, _read


def table(output=4, forward=2, accept="lo"):
    return {"nftables": [
        {"metainfo": {"version": "1.0.9"}},
        {"table": {"family": "inet", "name": "aegis_device_guard", "handle": 1}},
        {"chain": {"family": "inet", "table": "aegis_device_guard", "name": "incoming", "hook": "prerouting", "prio": -190, "policy": "accept", "handle": 2}},
        {"chain": {"family": "inet", "table": "aegis_device_guard", "name": "output", "hook": "output", "prio": 2147483647, "policy": "drop", "handle": 3}},
        {"chain": {"family": "inet", "table": "aegis_device_guard", "name": "forward", "hook": "forward", "prio": 10, "policy": "drop", "handle": 4}},
        {"rule": {"family": "inet", "table": "aegis_device_guard", "chain": "output", "expr": [{"match": {"left": "oifname", "right": accept}}, {"accept": None}], "handle": 5}},
        {"rule": {"family": "inet", "table": "aegis_device_guard", "chain": "output", "expr": [{"counter": {"packets": output, "bytes": output * 60}}, {"drop": None}], "handle": 6}},
        {"rule": {"family": "inet", "table": "aegis_device_guard", "chain": "forward", "expr": [{"counter": {"packets": forward, "bytes": forward * 60}}, {"drop": None}], "handle": 7}},
        {"chain": {"family": "inet", "table": "aegis_device_guard", "name": "postroute", "hook": "postrouting", "prio": 2147483647, "policy": "drop", "handle": 8}},
        {"rule": {"family": "inet", "table": "aegis_device_guard", "chain": "postroute", "expr": [{"counter": {"packets": 0, "bytes": 0}}, {"drop": None}], "handle": 9}},
    ]}


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode()


def trace_episode(challenge, ident="abc", *, own=True, guard=True,
                  drop=True, handle=6, source_ipv4="198.51.100.1"):
    body = (f'packet: oif "{challenge.egress_interface}" '
            f'ip saddr {source_ipv4} ip daddr {challenge.peer_ipv4} '
            f'udp sport {challenge.source_port} udp dport {challenge.sink_port} '
            f'udp length 24 @th,64,96 '
            f'0x{int.from_bytes(challenge.nonce[:12], "big"):x}')
    lines = [f'trace id {ident} inet aegis_auto_witness trace_out {body}']
    if own:
        lines.append(f'trace id {ident} inet aegis_auto_witness trace_out '
                     f'rule oifname "{challenge.egress_interface}" '
                     f'ip daddr {challenge.peer_ipv4} '
                     f'udp sport {challenge.source_port} '
                     f'udp dport {challenge.sink_port} meta nftrace set 1 '
                     f'# handle 9 (verdict continue)')
    if guard:
        lines.append(f'trace id {ident} inet aegis_device_guard output {body}')
    if drop:
        lines.append(f'trace id {ident} inet aegis_device_guard output '
                     f'rule counter packets 4 bytes 200 drop '
                     f'# handle {handle} (verdict drop)')
    return ('\n'.join(lines) + '\n').encode()


class WitnessSourceTest(unittest.TestCase):
    def test_kernel_payload_predicate_binds_nonce_when_packet_printer_omits_it(self):
        import re
        for address in ('198.51.100.2','2001:db8::2'):
            challenge=Challenge('eth9',address,40001,40002,b'fedcba9876543210')
            episode=trace_episode(challenge)
            source='198.51.100.1'
            if ':' in address:
                episode=episode.replace(b'ip saddr 198.51.100.1',b'ip6 saddr 2001:db8::1').replace(b'ip daddr ',b'ip6 daddr ')
                source='2001:db8::1'
            prefix=f'0x{int.from_bytes(challenge.nonce[:12],"big"):x}'.encode()
            # Keep exact tuple/handle proof; move nonce evidence into the
            # matching rule, as observed with the native nft 1.1.6 formatter.
            without=re.sub(rb' @th,64,96 0x[0-9a-f]+',b'',episode)
            bound=without.replace(b' meta nftrace set 1',b' @th,64,96 '+prefix+b' meta nftrace set 1')
            self.assertEqual(_trace_drop(bound,challenge,6,source),'abc')
            with self.assertRaises(NativeWitnessRefused):_trace_drop(without,challenge,6,source)
            with self.assertRaises(NativeWitnessRefused):_trace_drop(bound.replace(prefix,b'0x1'),challenge,6,source)
            self.assertIn(b'@th,64,96 '+prefix,witness._trace_rule(challenge))
            self.assertEqual(len(witness._calibration_challenges(challenge)),witness.CALIBRATION_ATTEMPTS)

    def test_calibration_waits_for_fragmented_complete_trace_within_one_window(self):
        challenge = Challenge("eth9", "198.51.100.2", 40001, 40002,
                              b"fedcba9876543210")
        calibration = witness._calibration_challenges(challenge)[0]
        complete = trace_episode(calibration, "abc")
        fragments = [complete[index:index + 39]
                     for index in range(0, len(complete), 39)]
        self.assertGreater(len(fragments), witness.CALIBRATION_ATTEMPTS)

        class Clock:
            now = 0.0

            def monotonic(self):
                return self.now

        class Reader:
            def fileno(self):
                return 313

        class Selector:
            def __init__(self, clock, chunks):
                self.clock = clock
                self.chunks = list(chunks)
                self.file = Reader()
                self.closed = False

            def get_map(self):
                return {} if self.closed else {313: self.file}

            def select(self, timeout):
                if self.chunks:
                    self.clock.now += min(0.01, timeout)
                    return [(mock.Mock(fileobj=self.file), selectors.EVENT_READ)]
                self.clock.now += timeout
                return []

            def unregister(self, _file):
                self.closed = True

        def exercise(chunks, single_read):
            clock = Clock()
            selector = Selector(clock, chunks)
            trace = bytearray()
            sent = []
            def read(_fd, _size):
                return selector.chunks.pop(0) if selector.chunks else b""
            def send(_sender, observed, *, may_drop):
                self.assertTrue(may_drop)
                sent.append(observed)
            with (mock.patch.object(witness.time, "monotonic", clock.monotonic),
                  mock.patch.object(witness.os, "urandom", return_value=calibration.nonce),
                  mock.patch.object(witness.os, "read", side_effect=read),
                  mock.patch.object(witness, "_send_on", side_effect=send)):
                if not single_read:
                    result = witness._calibrate_trace_subscription(
                        selector, trace, object(), challenge, 6, "198.51.100.1")
                else:
                    # The previous source read once per send. More than five
                    # flushed fragments exhausted all five attempts.
                    result = False
                    for _ in range(witness.CALIBRATION_ATTEMPTS):
                        send(None, calibration, may_drop=True)
                        witness._collect_trace(selector, trace, 0.4)
                        try:
                            _trace_drop(bytes(trace), calibration, 6,
                                        "198.51.100.1")
                        except NativeWitnessRefused:
                            continue
                        result = True
                        break
            return result, sent, clock.now

        old_result, old_sends, _ = exercise(fragments, True)
        self.assertFalse(old_result)
        self.assertEqual(len(old_sends), witness.CALIBRATION_ATTEMPTS)
        result, sends, elapsed = exercise(fragments, False)
        self.assertTrue(result)
        self.assertEqual(len(sends), 1)
        self.assertLess(elapsed, 0.4)

        incomplete = [complete[:39]]
        result, sends, elapsed = exercise(incomplete, False)
        self.assertFalse(result)
        self.assertEqual(len(sends), witness.CALIBRATION_ATTEMPTS)
        self.assertAlmostEqual(elapsed, 2.0)

        clock = Clock()
        selector = Selector(clock, [b""])
        with (mock.patch.object(witness.time, "monotonic", clock.monotonic),
              mock.patch.object(witness.os, "urandom", return_value=calibration.nonce),
              mock.patch.object(witness.os, "read", return_value=b""),
              mock.patch.object(witness, "_send_on")):
            with self.assertRaisesRegex(NativeWitnessRefused,
                                        "nft trace monitor closed"):
                witness._calibrate_trace_subscription(
                    selector, bytearray(), object(), challenge, 6,
                    "198.51.100.1")

        clock = Clock()
        selector = Selector(clock, [b"x" * (witness.MAX_TRACE + 1)])
        with (mock.patch.object(witness.time, "monotonic", clock.monotonic),
              mock.patch.object(witness.os, "urandom", return_value=calibration.nonce),
              mock.patch.object(witness.os, "read",
                                return_value=b"x" * (witness.MAX_TRACE + 1)),
              mock.patch.object(witness, "_send_on")):
            with self.assertRaisesRegex(NativeWitnessRefused,
                                        "nft trace exceeded bound"):
                witness._calibrate_trace_subscription(
                    selector, bytearray(), object(), challenge, 6,
                    "198.51.100.1")

    def test_trace_accepts_later_challenge_after_complete_calibration(self):
        calibration = Challenge("eth9", "198.51.100.2", 40001, 40002,
                                b"0123456789abcdef")
        challenge = Challenge("eth9", "198.51.100.2", 40001, 40002,
                              b"fedcba9876543210")
        raw = trace_episode(calibration, "aaa") + trace_episode(challenge, "bbb")
        self.assertEqual(_trace_drop(raw, challenge, 6, "198.51.100.1"), "bbb")
        self.assertEqual(_trace_drop(trace_episode(calibration, "aaa") +
                                     trace_episode(challenge, "aaa"),
                                     challenge, 6, "198.51.100.1"), "aaa")

    def test_trace_reused_id_cannot_borrow_earlier_rule_or_drop(self):
        calibration = Challenge("eth9", "198.51.100.2", 40001, 40002,
                                b"0123456789abcdef")
        challenge = Challenge("eth9", "198.51.100.2", 40001, 40002,
                              b"fedcba9876543210")
        previous = trace_episode(calibration, "aaa")
        for current in (trace_episode(challenge, "aaa", own=False),
                        trace_episode(challenge, "aaa", drop=False)):
            with self.subTest(current=current):
                with self.assertRaises(NativeWitnessRefused):
                    _trace_drop(previous + current, challenge, 6,
                                "198.51.100.1")

    def test_trace_refuses_wrong_packet_handle_and_multiple_candidates(self):
        challenge = Challenge("eth9", "198.51.100.2", 40001, 40002,
                              b"fedcba9876543210")
        wrong_peer = Challenge("eth9", "198.51.100.3", 40001, 40002,
                               challenge.nonce)
        for raw in (trace_episode(challenge, "aaa", source_ipv4="198.51.100.9"),
                    trace_episode(wrong_peer, "aaa"),
                    trace_episode(challenge, "aaa", handle=8),
                    trace_episode(challenge, "aaa") +
                    trace_episode(challenge, "bbb"),
                    trace_episode(challenge, "aaa") +
                    trace_episode(challenge, "aaa")):
            with self.subTest(raw_sha256=hashlib.sha256(raw).hexdigest()):
                with self.assertRaises(NativeWitnessRefused):
                    _trace_drop(raw, challenge, 6, "198.51.100.1")

    def test_trace_wrong_guard_packet_cannot_borrow_earlier_own_rule(self):
        challenge = Challenge("eth9", "198.51.100.2", 40001, 40002,
                              b"fedcba9876543210")
        start_and_own = trace_episode(challenge, "aaa", guard=False,
                                      drop=False)
        wrong_guard = trace_episode(challenge, "aaa", own=False, drop=False,
                                    source_ipv4="198.51.100.9").splitlines()[1]
        guard = trace_episode(challenge, "aaa", own=False,
                              drop=False).splitlines()[1]
        drop = trace_episode(challenge, "aaa", own=False,
                             guard=False).splitlines()[1]
        raw = start_and_own + b"\n".join((wrong_guard, guard, drop)) + b"\n"
        with self.assertRaises(NativeWitnessRefused):
            _trace_drop(raw, challenge, 6, "198.51.100.1")

    def test_challenge_timeout_snapshot_preserves_bounded_trace_and_errno(self):
        monitor = mock.Mock()
        monitor.poll.return_value = None
        trace = bytearray(b"actual-calibration\n" + b"challenge-observation\n")
        category, phase, retained, truncated, status, send_errno = (
            witness._trace_failure_snapshot(
                monitor, trace, "challenge_timeout", witness.errno.EPERM))
        self.assertEqual((category, phase, retained, truncated, status,
                          send_errno),
                         ("trace_unmatched", "challenge_timeout", bytes(trace),
                          False, None, witness.errno.EPERM))
        oversized = bytearray(b"x" * (witness.MAX_TRACE + 1))
        self.assertEqual(witness._trace_failure_snapshot(
            monitor, oversized, "challenge_monitor", None)[2:4],
            (b"x" * witness.MAX_TRACE, True))

    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0,
                         "requires a root-owned Linux private runtime")
    def test_challenge_failure_receipt_is_private_bounded_and_exclusive(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "topology"
            root.mkdir(mode=0o700)
            challenge_sha256 = hashlib.sha256(b"challenge").hexdigest()
            trace = b"trace id a\n"
            with mock.patch.object(witness, "TRACE_FAILURE_RUNTIME", root):
                witness._write_trace_subscription_failure(
                    challenge_sha256, "trace_unmatched", "challenge_timeout",
                    trace, False, b"residual\n", False, b"monitor warning\n",
                    None, witness.errno.EPERM)
                receipt = root / f"native-trace-failure-{challenge_sha256}.json"
                self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
                value = json.loads(receipt.read_bytes())
                self.assertEqual(value["phase"], "challenge_timeout")
                self.assertEqual(value["send_errno"], witness.errno.EPERM)
                self.assertEqual(value["trace_sha256"], hashlib.sha256(trace).hexdigest())
                self.assertEqual(value["monitor_stdout_residual_len"], 9)
                self.assertEqual(value["monitor_status_at_refusal"], None)
                with self.assertRaises(FileExistsError):
                    witness._write_trace_subscription_failure(
                        challenge_sha256, "trace_unmatched", "challenge_timeout",
                        trace, False, b"", False, b"", None, None)
                with self.assertRaises(NativeWitnessRefused):
                    witness._write_trace_subscription_failure(
                        hashlib.sha256(b"other").hexdigest(),
                        "trace_unmatched", "challenge_timeout",
                        b"x" * (witness.MAX_TRACE + 1), True,
                        b"", False, b"", None, None)

    def test_projection_matches_existing_guard_contract_and_retains_accept(self):
        before = encode(table())
        projected, handles, counts = policy_projection(before)
        self.assertEqual(projected, _projection(_read(before))[0])
        self.assertEqual(handles, {"output": 6, "forward": 7, "postroute": 9})
        self.assertEqual(counts, {"output": 4, "forward": 2, "postroute": 0})
        self.assertEqual(projected, policy_projection(encode(table(5, 3)))[0])
        self.assertNotEqual(hashlib.sha256(projected).hexdigest(),
                            hashlib.sha256(policy_projection(encode(table(5, 3, "eth0")))[0]).hexdigest())

    def test_extra_rule_after_drop_and_duplicate_key_refused(self):
        bad = table()
        bad["nftables"].append({"rule": {"family": "inet", "table": "aegis_device_guard",
                                          "chain": "output", "handle": 8,
                                          "expr": [{"accept": None}]}})
        with self.assertRaises(NativeWitnessRefused):
            policy_projection(encode(bad))
        duplicate = encode(table()).replace(b'"family":"inet"',
                                            b'"family":"inet","family":"ip"', 1)
        with self.assertRaises(NativeWitnessRefused):
            policy_projection(duplicate)

    def test_trace_requires_packet_tuple_and_same_drop_id(self):
        challenge = Challenge("eth9", "198.51.100.2", 40001, 40002, b"0123456789abcdef")
        body = b'packet: oif "eth9" ip saddr 198.51.100.1 ip daddr 198.51.100.2 udp sport 40001 udp dport 40002 udp length 24 @th,64,96 0x303132333435363738396162'
        start = b'trace id abc inet aegis_auto_witness trace_out ' + body
        own_rule = b'trace id abc inet aegis_auto_witness trace_out rule oifname "eth9" ip daddr 198.51.100.2 udp sport 40001 udp dport 40002 meta nftrace set 1 # handle 9 (verdict continue)'
        packet = b'trace id abc inet aegis_device_guard output ' + body
        drop = b'trace id abc inet aegis_device_guard output rule counter packets 4 bytes 200 drop # handle 6 (verdict drop)'
        raw = start + b"\n" + own_rule + b"\n" + packet + b"\n" + drop + b"\n"
        self.assertEqual(_trace_drop(raw, challenge, 6), "abc")
        self.assertEqual(_trace_drop(raw, challenge, 6, "198.51.100.1"), "abc")
        with self.assertRaises(NativeWitnessRefused):
            _trace_drop(raw, challenge, 6, "198.51.100.9")
        for changed in (drop.replace(b"id abc", b"id def"),
                        drop.replace(b"verdict drop", b"verdict accept"),
                        drop.replace(b"handle 6", b"handle 8")):
            with self.assertRaises(NativeWitnessRefused):
                _trace_drop(start + b"\n" + own_rule + b"\n" + packet + b"\n" + changed, challenge, 6)
        with self.assertRaises(NativeWitnessRefused):
            _trace_drop(start + b"\n" + packet + b"\n" + drop, challenge, 6)
        with self.assertRaises(NativeWitnessRefused):
            _trace_drop(start.replace(b"0x303132333435363738396162", b"0x000000000000000000000000") +
                        b"\n" + own_rule + b"\n" + packet + b"\n" + drop, challenge, 6)
        # nft renders the 96-bit payload word as a number without leading 0s.
        zero = Challenge("eth9", "198.51.100.2", 40001, 40002,
                         b"\x00" + b"123456789abcdef")
        shortened = str(hex(int.from_bytes(zero.nonce[:12], "big"))).encode()
        zero_raw = raw.replace(b"0x303132333435363738396162", shortened)
        self.assertEqual(_trace_drop(zero_raw, zero, 6), "abc")

    def test_challenge_rejects_nft_syntax_injection(self):
        for iface in ("eth0\" accept", "", "../eth0", "eth0\n"):
            with self.assertRaises(NativeWitnessRefused):
                Challenge(iface, "198.51.100.2", 40001, 40002,
                          b"0123456789abcdef").validate()

    def test_ipv6_l2_baseline_and_trace_are_not_ipv4_proof(self):
        challenge=Challenge("eth9","2001:db8:ae61:77::2",40001,40002,b"0123456789abcdef")
        challenge.validate()
        source=socket.inet_pton(socket.AF_INET6,"2001:db8:ae61:77::1")
        target=socket.inet_pton(socket.AF_INET6,challenge.peer_ipv4)
        frame=_l2_frame(challenge,source,bytes.fromhex("020000000001"),bytes.fromhex("020000000002"))
        self.assertEqual(frame[12:14],b"\x86\xdd")
        self.assertEqual(frame[14]>>4,6)
        self.assertEqual(frame[20],17)
        udp=frame[54:]
        pseudo=source+target+struct.pack("!I3xB",len(udp),17)
        self.assertEqual(_checksum(pseudo+udp),0)
        trace=trace_episode(challenge,source_ipv4="2001:db8:ae61:77::1").replace(b"ip ",b"ip6 ")
        self.assertEqual(_trace_drop(trace,challenge,6,"2001:db8:ae61:77::1"),"abc")
        with self.assertRaises(NativeWitnessRefused):
            _trace_drop(trace.replace(b"ip6 ",b"ip "),challenge,6,"2001:db8:ae61:77::1")
        with self.assertRaises(NativeWitnessRefused):
            _trace_drop(trace,challenge,6,"2001:db8:ae61:77::9")

    def test_ipv6_identity_does_not_require_an_ipv4_address(self):
        source=socket.inet_pton(socket.AF_INET6,"2001:db8:ae61:77::1")
        def ioctl(_fd,operation,request):
            self.assertEqual(operation,0x8927)
            return b"\0"*18+bytes.fromhex("020000000001")+b"\0"*8
        with mock.patch.object(witness.socket,"if_nametoindex",return_value=9), \
             mock.patch.object(witness.fcntl,"ioctl",side_effect=ioctl), \
             mock.patch.object(witness.Path,"read_text",return_value=source.hex()+" 09 40 00 02 eth9\n"):
            self.assertEqual(witness._interface_identity("eth9",True),(9,source,bytes.fromhex("020000000001")))

    def test_l2_baseline_is_full_valid_udp_packet(self):
        challenge = Challenge("eth9", "198.51.100.2", 40001, 40002,
                              b"0123456789abcdef")
        source_ip = socket.inet_aton("198.51.100.1")
        source_mac = bytes.fromhex("020000000001")
        peer_mac = bytes.fromhex("020000000002")
        frame = _l2_frame(challenge, source_ip, source_mac, peer_mac)
        self.assertEqual(frame[:14], peer_mac + source_mac + b"\x08\x00")
        ip_header = frame[14:34]
        udp = frame[34:]
        self.assertEqual(_checksum(ip_header), 0)
        self.assertEqual(ip_header[0], 0x45)
        self.assertEqual(ip_header[9], 17)
        self.assertEqual(ip_header[12:20], source_ip + socket.inet_aton(challenge.peer_ipv4))
        self.assertEqual(struct.unpack("!HH", udp[:4]), (40001, 40002))
        self.assertEqual(struct.unpack("!H", udp[4:6])[0], len(udp))
        self.assertEqual(udp[8:], challenge.nonce)
        pseudo = source_ip + socket.inet_aton(challenge.peer_ipv4) + struct.pack("!BBH", 0, 17, len(udp))
        self.assertEqual(_checksum(pseudo + udp), 0)
        for bad in (b"\0" * 6, bytes.fromhex("ff0000000001")):
            with self.assertRaises(NativeWitnessRefused):
                _l2_frame(challenge, source_ip, source_mac, bad)


if __name__ == "__main__":
    unittest.main()
