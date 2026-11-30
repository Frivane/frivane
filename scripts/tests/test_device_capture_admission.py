#!/usr/bin/env python3
"""(b) The explicit device role's IPv4 capture is admitted only exactly."""
import copy
import errno
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/lib'))
sys.path.insert(0, str(ROOT / 'scripts/tests'))
import aegis_auto_foreign_policy as p
from test_auto_guard_policy import STATE as V2_STATE

FIXTURE = json.loads((Path(__file__).parent / 'fixtures/device-legacy-capture-nft-1.0.9.json').read_text())
# Debian 12: iptables 1.8.9-2 (nf_tables) and nftables 1.0.6-2+deb12u2.
# `nft --json list ruleset` after the same iptables-save text as the 1.0.9 fixture.
BOOKWORM = json.loads((Path(__file__).parent / 'fixtures/device-legacy-capture-nft-1.0.6.json').read_text())
EMPTY_LEGACY = [b'', b'']


class DeviceCaptureAdmission(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name) / 'device-guard.conf'
        self.state.write_bytes(V2_STATE)
        patcher = mock.patch.object(p, 'trusted_read', lambda path, *a: Path(path).read_bytes())
        patcher.start()
        self.addCleanup(patcher.stop)

    def sample(self, name='present'):
        data = copy.deepcopy(FIXTURE[name])
        return data['nft'], {'ip': data['ip'].encode(), 'ip6': data['ip6'].encode()}

    def assess(self, nft, saves, state=None, mode='full-wide-tun', bindings=None):
        admitted, stripped = p.device_capture_admission(nft, saves, state or self.state, mode, bindings)
        projection = p.assess_rules(admitted, stripped, EMPTY_LEGACY)
        # Only the remaining base filter tables/chains stay foreign; no capture object.
        text = json.dumps(projection)
        self.assertNotIn('AEGIS_WIDE', text)
        self.assertNotIn('"nat"', text)
        return 'admitted'

    def refused(self, nft, saves, **kwargs):
        with self.assertRaises(p.ForeignPolicyRefused):
            self.assess(nft, saves, **kwargs)

    def rule(self, nft, family, table, chain, index=0):
        rows = [i['rule'] for i in nft['nftables'] if 'rule' in i and
                (i['rule']['family'], i['rule']['table'], i['rule']['chain']) == (family, table, chain)]
        return rows[index]

    # The live refusal on DEB 122 (B3): without the verifier the capture is foreign.
    def test_empty_nat_base_chains_left_by_iptables_are_not_a_redirect(self):
        # Wide teardown leaves iptables-nft's empty nat table. A later install
        # has no device guard yet, so that residue must not look like a redirect.
        def chain(name, hook, prio):
            return {'chain': {'family': 'ip', 'table': 'nat', 'name': name, 'type': 'nat',
                              'hook': hook, 'prio': prio, 'policy': 'accept'}}
        def fchain(family, name, hook):
            return {'chain': {'family': family, 'table': 'filter', 'name': name,
                              'type': 'filter', 'hook': hook, 'prio': 0, 'policy': 'accept'}}
        # iptables-save prints every builtin. nft keeps only the chains that
        # were created: ip filter FORWARD, ip6 FORWARD and OUTPUT, ip nat OUTPUT.
        nft = {'nftables': [
            {'table': {'family': 'ip', 'name': 'filter'}},
            fchain('ip', 'FORWARD', 'forward'),
            {'table': {'family': 'ip6', 'name': 'filter'}},
            fchain('ip6', 'FORWARD', 'forward'),
            fchain('ip6', 'OUTPUT', 'output'),
            {'table': {'family': 'ip', 'name': 'nat'}},
            chain('OUTPUT', 'output', -100),
        ]}
        saves = {'ip': (b'*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n'
                        b':OUTPUT ACCEPT [0:0]\nCOMMIT\n'
                        b'*nat\n:PREROUTING ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n'
                        b':OUTPUT ACCEPT [109:7083]\n:POSTROUTING ACCEPT [0:0]\nCOMMIT\n'),
                 'ip6': (b'*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n'
                         b':OUTPUT ACCEPT [30:1440]\nCOMMIT\n')}
        admitted, admitted_saves = p.device_capture_admission(
            nft, saves, '/no/such/device-guard.conf')
        text = json.dumps(p.assess_rules(admitted, admitted_saves, EMPTY_LEGACY))
        self.assertNotIn('"nat"', text)
        self.assertIn('FORWARD', text)
        # A filter builtin that has a rule, but no nft chain, is still a mismatch.
        ruled = saves['ip'].replace(
            b':OUTPUT ACCEPT [0:0]\nCOMMIT\n*nat',
            b':OUTPUT ACCEPT [0:0]\n-A OUTPUT -j ACCEPT\nCOMMIT\n*nat', 1)
        with self.assertRaisesRegex(p.ForeignPolicyRefused, 'nft/save chain inventory differs'):
            admitted, admitted_saves = p.device_capture_admission(
                copy.deepcopy(nft), {'ip': ruled, 'ip6': saves['ip6']},
                '/no/such/device-guard.conf')
            p.assess_rules(admitted, admitted_saves, EMPTY_LEGACY)
        nft['nftables'].append({'rule': {
            'family': 'ip', 'table': 'nat', 'chain': 'OUTPUT', 'expr': [{'return': None}]}})
        saves['ip'] += b''
        text = saves['ip'].replace(b'COMMIT\n', b'-A OUTPUT -j RETURN\nCOMMIT\n')
        with self.assertRaisesRegex(p.ForeignPolicyRefused, 'non-filter foreign chain'):
            admitted, admitted_saves = p.device_capture_admission(
                nft, {'ip': text, 'ip6': b''}, '/no/such/device-guard.conf')
            p.assess_rules(admitted, admitted_saves, EMPTY_LEGACY)

    def test_capture_is_foreign_without_the_device_role(self):
        nft, saves = self.sample()
        with self.assertRaisesRegex(p.ForeignPolicyRefused, 'non-filter foreign chain'):
            p.assess_rules(nft, saves, EMPTY_LEGACY)
        (self.state.parent / 'auto-guardian-install.json').write_bytes(b'{}')
        self.refused(*self.sample())

    def test_exact_capture_is_admitted_in_the_device_role(self):
        self.assertEqual(self.assess(*self.sample()), 'admitted')

    def test_teardown_residue_is_admitted(self):
        self.assertEqual(self.assess(*self.sample('residue')), 'admitted')

    def test_guard_recovery_marker_keeps_admission_but_other_markers_do_not(self):
        split = self.state.parent / 'device-guard.conf.auto-lease-split'
        split.write_bytes(b'capture-recovery-in-progress-v1\n')
        self.assertEqual(self.assess(*self.sample()), 'admitted')
        split.write_bytes(b'capture-recovery-in-progress-v1\nextra\n')
        self.refused(*self.sample())

    def test_admission_is_bound_to_the_device_client_cgroup(self):
        nft, saves = self.sample()
        good = {'client': {'path': 'system.slice/aegis-client.service'}, 'manager': None}
        self.assertEqual(self.assess(nft, saves, bindings=good), 'admitted')
        for path in ('system.slice/other.service', 'system.slice/aegis-client.service/x'):
            with self.subTest(path=path):
                self.refused(*self.sample(), bindings={'client': {'path': path}, 'manager': None})

    def test_other_modes_and_roles_are_not_admitted(self):
        self.refused(*self.sample(), mode='wide-redirect-safe')
        self.state.write_bytes(V2_STATE.replace(b'aegis_device_guard_v2', b'aegis_device_guard_v1'))
        self.refused(*self.sample())

    def test_changed_save_parameters_are_refused(self):
        for old, new in (('--to-ports 15080', '--to-ports 15082'), ('--to-ports 15081', '--to-ports 53'),
                         ('system.slice/aegis-client.service', 'system.slice/evil.service'),
                         ('--dst-type LOCAL', '--dst-type UNICAST'),
                         ('-A AEGIS_WIDE_V6 -o aegis-tun0', '-A AEGIS_WIDE_V6 -o eth0'),
                         ('icmp6-port-unreachable', 'icmp6-adm-prohibited')):
            with self.subTest(old=old):
                nft, saves = self.sample()
                family = 'ip6' if 'V6' in old or 'icmp6' in old else 'ip'
                text = saves[family].decode()
                self.assertIn(old, text)
                saves[family] = text.replace(old, new, 1).encode()
                self.refused(nft, saves)

    def test_extra_missing_or_reordered_rules_are_refused(self):
        nft, saves = self.sample()
        extra = copy.deepcopy(self.rule(nft, 'ip', 'nat', 'AEGIS_WIDE_OUTPUT', 3))
        nft['nftables'].append({'rule': extra})
        self.refused(nft, saves)
        nft, saves = self.sample()
        nft['nftables'].remove({'rule': self.rule(nft, 'ip', 'nat', 'AEGIS_WIDE_OUTPUT', 1)})
        self.refused(nft, saves)
        nft, saves = self.sample()
        text = saves['ip'].decode().replace('-A AEGIS_WIDE_OUTPUT -o lo -j RETURN\n', '')
        self.refused(nft, {'ip': text.encode(), 'ip6': saves['ip6']})
        nft, saves = self.sample()
        rows = [i for i in nft['nftables'] if 'rule' in i and i['rule']['chain'] == 'AEGIS_WIDE_PREROUTING']
        first, last = nft['nftables'].index(rows[0]), nft['nftables'].index(rows[-1])
        nft['nftables'][first], nft['nftables'][last] = nft['nftables'][last], nft['nftables'][first]
        self.refused(nft, saves)

    def test_changed_json_expression_is_refused(self):
        nft, saves = self.sample()
        self.rule(nft, 'ip', 'nat', 'AEGIS_WIDE_OUTPUT', 2)['expr'].insert(0,
            {'match': {'op': '==', 'left': {'meta': {'key': 'skuid'}}, 'right': 0}})
        self.refused(nft, saves)
        nft, saves = self.sample()
        self.rule(nft, 'ip', 'nat', 'AEGIS_WIDE_OUTPUT', 3)['expr'][-1] = {'redirect': {'port': 15080}}
        self.refused(nft, saves)

    def test_name_prefix_alone_is_not_admission(self):
        nft, saves = self.sample()
        nft['nftables'].append({'chain': {'family': 'ip', 'table': 'nat', 'name': 'AEGIS_WIDE_EXTRA'}})
        self.refused(nft, saves)
        nft, saves = self.sample()
        nft['nftables'].append({'chain': {'family': 'ip', 'table': 'mangle', 'name': 'AEGIS_WIDE_OUTPUT'}})
        self.refused(nft, saves)

    def test_foreign_rule_during_a_restart_window_is_still_refused(self):
        # The restart handoff is decided inside check_links, before this
        # admission. A foreign nat beside the capture is the same refusal.
        self.test_foreign_nat_beside_the_capture_is_refused()

    def test_foreign_nat_beside_the_capture_is_refused(self):
        nft, saves = self.sample()
        nft['nftables'].append({'rule': {'family': 'ip', 'table': 'nat', 'chain': 'OUTPUT', 'expr': [
            {'counter': {'packets': 0, 'bytes': 0}}, {'dnat': {'addr': '192.0.2.1'}}]}})
        self.refused(nft, saves)
        nft, saves = self.sample()
        nft['nftables'].append({'chain': {'family': 'ip', 'table': 'nat', 'name': 'POSTROUTING',
                                          'type': 'nat', 'hook': 'postrouting', 'prio': 100,
                                          'policy': 'accept'}})
        nft['nftables'].append({'rule': {'family': 'ip', 'table': 'nat', 'chain': 'POSTROUTING',
                                         'expr': [{'masquerade': None}]}})
        self.refused(nft, saves)

    def test_partial_capture_is_refused(self):
        nft, saves = self.sample()
        nft['nftables'] = [i for i in nft['nftables'] if not (
            'rule' in i and i['rule']['family'] == 'ip6' or
            'chain' in i and i['chain']['family'] == 'ip6' and i['chain']['name'].startswith('AEGIS'))]
        text = '\n'.join(l for l in saves['ip6'].decode().splitlines() if 'AEGIS' not in l) + '\n'
        self.refused(nft, {'ip': saves['ip'], 'ip6': text.encode()})

    def test_residue_with_rules_is_refused(self):
        nft, saves = self.sample('residue')
        nft['nftables'].append({'rule': {'family': 'ip', 'table': 'nat', 'chain': 'OUTPUT',
                                         'expr': [{'counter': None}, {'accept': None}]}})
        self.refused(nft, saves)

    def bookworm(self):
        data = copy.deepcopy(BOOKWORM['present'])
        self.assertEqual(data['nft']['nftables'][0]['metainfo']['version'], '1.0.6')
        return data['nft'], {'ip': data['ip'].encode(), 'ip6': data['ip6'].encode()}

    def flip_ip_l4proto(self, nft, limit=None):
        """Turn ip-family meta l4proto tcp/udp matches into the 1.0.9 payload form."""
        flipped = 0
        for item in nft['nftables']:
            rule = item.get('rule')
            if type(rule) is not dict or rule.get('family') != 'ip':
                continue
            for expr in rule.get('expr', []):
                match = expr.get('match') if type(expr) is dict else None
                if (type(match) is dict and match.get('op') == '==' and
                        match.get('left') == {'meta': {'key': 'l4proto'}} and
                        match.get('right') in ('tcp', 'udp')):
                    match['left'] = {'payload': {'protocol': 'ip', 'field': 'protocol'}}
                    flipped += 1
                    if limit is not None and flipped >= limit:
                        return flipped
        return flipped

    def test_debian12_nft_1_0_6_capture_is_its_own_exact_edition(self):
        nft, saves = self.bookworm()
        self.assertEqual(self.assess(nft, saves), 'admitted')

    def test_a_mix_of_the_two_protocol_renderings_is_refused(self):
        nft, saves = self.bookworm()
        self.assertEqual(self.flip_ip_l4proto(nft, limit=1), 1)
        self.refused(nft, saves)
        nft, saves = self.bookworm()
        self.assertGreater(self.flip_ip_l4proto(nft), 1)
        self.assertEqual(self.assess(nft, saves), 'admitted')


class StaleCaptureProof(unittest.TestCase):
    """reviewer review Medium 1: the stop-window proof may exclude only a vanished TUN."""

    def setUp(self):
        import aegis_auto_guard_policy as policy
        self.policy = policy

    def ifindex(self, present):
        def lookup(name):
            if present is None:
                raise OSError('no interface with this name')
            return present
        return mock.patch.object(self.policy.socket, 'if_nametoindex', lookup)

    def test_capture_interface_stays_strict_by_default(self):
        with self.ifindex(None), self.assertRaisesRegex(self.policy.PolicyRefused, 'identity unavailable'):
            self.policy._capture_index_or_stale('aegis-tun0', 7, False)
        with self.ifindex(8), self.assertRaisesRegex(self.policy.PolicyRefused, 'identity changed'):
            self.policy._capture_index_or_stale('aegis-tun0', 7, False)

    def test_stale_proof_excludes_only_a_missing_interface(self):
        with self.ifindex(None):
            self.assertIsNone(self.policy._capture_index_or_stale('aegis-tun0', 7, True))
        with self.ifindex(7):
            self.assertIsNone(self.policy._capture_index_or_stale('aegis-tun0', 7, True))
        # A different interface under the same name is never excluded.
        with self.ifindex(8), self.assertRaisesRegex(self.policy.PolicyRefused, 'identity changed'):
            self.policy._capture_index_or_stale('aegis-tun0', 7, True)

    def _receipt(self, lookup, nameindex, **call):
        """Drive verified_owned_tables with both kernel signals pinned.

        Returns (exception or None, prefetch calls, run calls). The guard read
        is the first mutation; a refusal that reaches it is not this proof.
        """
        tables = {'nftables': [{'table': {'family': 'inet', 'name': 'aegis_device_guard'}}]}
        prefetches = []
        runs = []

        def prefetch(*args, **_kwargs):
            prefetches.append(args)
            raise RuntimeError('guard check reached')

        def run(*args, **_kwargs):
            runs.append(args)
            raise AssertionError('nft run before the typed refusal')

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / 'device-guard.conf'
            state.write_bytes(b'schema=aegis_device_guard_v2\n')
            Path(str(state) + '.capture-binding').write_bytes(b'{"ifindex": 7}')
            name_patch = {'side_effect': lookup} if callable(lookup) else {'return_value': lookup}
            if isinstance(nameindex, BaseException):
                index_patch = {'side_effect': nameindex}
            else:
                index_patch = {'return_value': list(nameindex)}
            with mock.patch.object(p, 'trusted_read', lambda path, *a: Path(path).read_bytes()), \
                 mock.patch.object(p.socket, 'if_nametoindex', **name_patch), \
                 mock.patch.object(p.socket, 'if_nameindex', **index_patch), \
                 mock.patch.object(p, 'prefetch', side_effect=prefetch), \
                 mock.patch.object(p, 'run', side_effect=run):
                try:
                    p.verified_owned_tables(tables, state, **call)
                except Exception as error:  # noqa: BLE001 - the assertion names the class
                    return error, prefetches, runs
        return None, prefetches, runs

    def test_foreign_policy_receipt_check_stays_strict_by_default(self):
        def absent(_name):
            raise OSError('no interface with this name')

        unlisted = [(1, 'lo')]
        error, prefetches, runs = self._receipt(absent, unlisted)
        self.assertIs(type(error), p.CaptureInterfaceVanished)
        self.assertIsInstance(error, p.ForeignPolicyRefused)
        self.assertNotIsInstance(error, OSError)
        self.assertEqual(prefetches, [])
        self.assertEqual(runs, [])
        moved, prefetches, runs = self._receipt(8, unlisted, stale_capture_ok=True)
        self.assertIs(type(moved), p.ForeignPolicyRefused)
        self.assertNotIsInstance(moved, p.CaptureInterfaceVanished)
        self.assertIn('lost its live interface', str(moved))
        self.assertEqual(prefetches, [])
        self.assertEqual(runs, [])
        # With the TUN gone, the stale proof continues to the full guard check.
        stale, prefetches, runs = self._receipt(absent, unlisted, stale_capture_ok=True)
        self.assertIsInstance(stale, RuntimeError)
        self.assertEqual(str(stale), 'guard check reached')
        self.assertEqual(prefetches, [(p.GUARD_JSON, p.GUARD_TEXT)])
        self.assertEqual(runs, [])

    def test_typed_vanished_refusal_stays_before_the_guard_read(self):
        # a257fe82: confirmed absence is CaptureInterfaceVanished, still a
        # refusal, and still before prefetch/run. b01d44dd: a listed name, any
        # other errno, or a failed enumeration stays a raw OSError.
        unlisted = [(1, 'lo')]
        listed = [(1, 'lo'), (7, 'aegis-tun0')]

        def absent(kind):
            def lookup(_name):
                if kind == 'py312':
                    raise OSError('no interface with this name')
                if kind == 'py314':
                    raise OSError(errno.ENODEV, 'No such device')
                raise OSError(errno.ENXIO, 'No such device or address')
            return lookup

        for kind in ('py312', 'py314', 'enxio'):
            with self.subTest(form=kind, listed=False):
                error, prefetches, runs = self._receipt(absent(kind), unlisted)
                self.assertIs(type(error), p.CaptureInterfaceVanished)
                self.assertIsInstance(error, p.ForeignPolicyRefused)
                self.assertEqual(str(error), 'capture numeric binding lost its live interface')
                self.assertEqual(prefetches, [])
                self.assertEqual(runs, [])
            with self.subTest(form=kind, listed=True):
                error, prefetches, runs = self._receipt(absent(kind), listed)
                self.assertIsInstance(error, OSError)
                self.assertNotIsInstance(error, p.CaptureInterfaceVanished)
                self.assertEqual(prefetches, [])
                self.assertEqual(runs, [])

        def denied_lookup(_name):
            raise OSError(errno.EPERM, 'Operation not permitted')

        denied, prefetches, runs = self._receipt(denied_lookup, unlisted)
        self.assertEqual(denied.errno, errno.EPERM)
        self.assertNotIsInstance(denied, p.CaptureInterfaceVanished)
        self.assertEqual(prefetches, [])
        self.assertEqual(runs, [])
        failed_list = OSError(errno.ENOBUFS, 'No buffer space available')
        enum_error, prefetches, runs = self._receipt(absent('py314'), failed_list)
        self.assertIs(enum_error, failed_list)
        self.assertNotIsInstance(enum_error, p.CaptureInterfaceVanished)
        self.assertEqual(prefetches, [])
        self.assertEqual(runs, [])
        changed, prefetches, runs = self._receipt(8, listed)
        self.assertIs(type(changed), p.ForeignPolicyRefused)
        self.assertNotIsInstance(changed, p.CaptureInterfaceVanished)
        self.assertIn('lost its live interface', str(changed))
        self.assertEqual(prefetches, [])
        self.assertEqual(runs, [])


if __name__ == '__main__':
    unittest.main()
