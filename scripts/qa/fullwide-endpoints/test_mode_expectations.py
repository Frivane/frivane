#!/usr/bin/env python3
"""Inert designed-outcome controls for the B03 mode probes and packet readback.

No sockets, units or host changes. They bind the r24 matrix ruling: full-wide-tun
carries direct UDP/53 to a remote resolver; wide-redirect-safe (Limited) carries
IPv4 TCP only and blocks IPv6 and every direct UDP datagram fail-closed; a blocked
check is never counted as carried.
"""
import errno
from pathlib import Path
import runpy
import time
import unittest


HERE = Path(__file__).resolve().parent
PROBES = runpy.run_path(str(HERE / 'mode_probes.py'))
READBACK = runpy.run_path(str(HERE / 'packet_readback.py'))
V4 = '8.8.8.8'
V6 = '2001:4860:4860::8888'
MODES = ('socks-only', 'wide-redirect-safe', 'full-wide-tun')


def ready():
    return {'probes': {name: {'address': V4 if name.endswith('4') else V6,
                              'port': 53 if name.startswith('dns') else 12000}
                       for name in ('tcp4', 'tcp6', 'udp4', 'udp6', 'dns4', 'dns6')},
            'dns_tcp': {name: {'address': V4 if name.endswith('4') else V6, 'port': 53}
                        for name in ('dns_tcp4', 'dns_tcp6')},
            'expires_unix': int(time.time()) + 120}


def roster():
    return [(label, family) for label, family, *_rest in PROBES['cases'](ready())]


class DesignedExpectations(unittest.TestCase):
    def test_socks_only_carries_every_check(self):
        for label, family in roster():
            with self.subTest(label=label):
                self.assertEqual(PROBES['expected']('socks-only', family, label), 'response')

    def test_full_wide_tun_carries_direct_udp_dns_to_a_remote_resolver(self):
        for label, family in roster():
            with self.subTest(label=label):
                self.assertEqual(PROBES['expected']('full-wide-tun', family, label), 'response')

    def test_redirect_safe_carries_ipv4_tcp_and_blocks_ipv6_and_all_direct_udp(self):
        carried = {'tcp4', 'dns-fixture4-tcp', 'dns-real-AAAA4-tcp'}
        for label, family in roster():
            with self.subTest(label=label):
                want = 'response' if label in carried else 'candidate_block'
                self.assertEqual(PROBES['expected']('wide-redirect-safe', family, label), want)

    def test_no_mode_expects_a_local_preview_for_a_direct_query(self):
        for mode in MODES:
            for label, family in roster():
                with self.subTest(mode=mode, label=label):
                    self.assertNotEqual(PROBES['expected'](mode, family, label), 'local_preview')

    def test_readback_derives_the_same_expectation_as_the_probe(self):
        for mode in MODES:
            for label, family in roster():
                with self.subTest(mode=mode, label=label):
                    self.assertEqual(READBACK['designed_expectation'](mode, family, label),
                                     PROBES['expected'](mode, family, label))


class GuardBlockCandidates(unittest.TestCase):
    def test_guard_reject_and_drop_surface_as_block_candidates(self):
        candidate = PROBES['guard_block_candidate']
        for exc in (TimeoutError('probe_budget_expired'),
                    ConnectionRefusedError(errno.ECONNREFUSED, 'icmp port unreachable / tcp-reset'),
                    ConnectionResetError(errno.ECONNRESET, 'tcp-reset after connect'),
                    PermissionError(errno.EPERM, 'OUTPUT REJECT of a datagram'),
                    PermissionError(errno.EACCES, 'denied'),
                    OSError(errno.ENETUNREACH, 'unreachable'),
                    OSError(errno.EHOSTUNREACH, 'unreachable')):
            with self.subTest(exc=repr(exc)):
                self.assertTrue(candidate(exc))

    def test_application_and_protocol_failures_are_not_block_candidates(self):
        candidate = PROBES['guard_block_candidate']
        for exc in (ValueError('socks_command_refused'), EOFError('peer_closed'),
                    AssertionError('fixture_lease_insufficient'), OSError(errno.ENOENT, 'missing'),
                    OSError(errno.EADDRINUSE, 'busy')):
            with self.subTest(exc=repr(exc)):
                self.assertFalse(candidate(exc))


def packet(src, dst, sport, dport, payload, ifindex, outgoing, unix_ns):
    return dict(unix_ns=unix_ns, ifindex=ifindex, outgoing=outgoing, src=src, dst=dst,
                sport=sport, dport=dport, transport='udp', seq=None, payload=payload)


class DesignedOutcomeColumns(unittest.TestCase):
    UPLINK, LOOPBACK, CLIENT = 2, 1, '10.0.2.15'

    def check(self, label, expected, request, response=None, start=10**9):
        row = dict(label=label, address=V4, port=12000, transport='udp', family=4,
                   expected=expected, request_base64=__import__('base64').b64encode(request).decode(),
                   request_sha256=__import__('hashlib').sha256(request).hexdigest(),
                   start_unix_ns=start, end_unix_ns=start + 10**9, local_preview_only=False)
        if response is None:
            row.update(response_received=False, candidate_block_observed=True,
                       application_policy_check=False)
        else:
            row.update(response_received=True, candidate_block_observed=False,
                       application_policy_check=True,
                       response_sha256=__import__('hashlib').sha256(response).hexdigest())
        return row

    def observe(self, checks, client, server):
        result = dict(mode='wide-redirect-safe', checks=checks)
        return {row['label']: row for row in
                READBACK['observe'](result, client, server, self.UPLINK, self.LOOPBACK)}

    def test_carried_and_fail_closed_blocked_are_separate_columns(self):
        request = b'r' * 32
        carried = self.check('carried', 'response', request, request)
        blocked = self.check('blocked', 'candidate_block', b'b' * 32, start=10 * 10**9)
        server = [packet(V4, V4, 40000, 12000, request, self.LOOPBACK, True, 15 * 10**8),
                  packet(V4, V4, 12000, 40000, request, self.LOOPBACK, True, 16 * 10**8)]
        rows = self.observe([carried, blocked], [], server)
        self.assertEqual(rows['carried']['designed_outcome'], 'carried')
        self.assertIs(rows['carried']['carried_column'], True)
        self.assertIs(rows['carried']['fail_closed_blocked_column'], False)
        self.assertEqual(rows['blocked']['designed_outcome'], 'fail_closed_blocked')
        self.assertIs(rows['blocked']['carried_column'], False)
        self.assertIs(rows['blocked']['fail_closed_blocked_column'], True)

    def test_a_blocked_check_that_reached_the_endpoint_is_neither_carried_nor_blocked(self):
        request = b'x' * 32
        blocked = self.check('blocked', 'candidate_block', request)
        server = [packet(V4, V4, 40000, 12000, request, self.LOOPBACK, True, 15 * 10**8),
                  packet(V4, V4, 12000, 40000, request, self.LOOPBACK, True, 16 * 10**8)]
        row = self.observe([blocked], [], server)['blocked']
        self.assertIs(row['carried_column'], False)
        self.assertIs(row['fail_closed_blocked_column'], False)
        self.assertIs(row['packet_candidate_satisfies_policy'], False)

    def test_a_blocked_check_with_a_client_uplink_packet_is_not_blocked(self):
        request = b'y' * 32
        blocked = self.check('blocked', 'candidate_block', request)
        client = [packet(self.CLIENT, V4, 40000, 12000, request, self.UPLINK, True, 15 * 10**8)]
        row = self.observe([blocked], client, [])['blocked']
        self.assertIs(row['carried_column'], False)
        self.assertIs(row['fail_closed_blocked_column'], False)

    def test_outcome_counts_never_merge_blocked_into_carried(self):
        rows = [dict(designed_outcome='carried', carried_column=True, fail_closed_blocked_column=False),
                dict(designed_outcome='fail_closed_blocked', carried_column=False, fail_closed_blocked_column=True),
                dict(designed_outcome='fail_closed_blocked', carried_column=False, fail_closed_blocked_column=False)]
        self.assertEqual(READBACK['outcome_counts'](rows),
                         {'carried': 1, 'fail_closed_blocked': 1, 'unsatisfied': 1})


if __name__ == '__main__':
    unittest.main(verbosity=1)
