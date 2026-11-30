#!/usr/bin/env python3
"""The device capture keeps exactly two mDNS returns; the monitor stays exact.

Four links, each without a stand:
- the capture helper's submitted argv equals the monitor's expected
  iptables-save rules chain by chain (the gap test_device_capture_admission
  leaves: it reads recorded fixtures only);
- the mDNS rule shapes recorded from real iptables-nft (nft 1.0.9 and 1.0.6)
  equal the expected JSON rules and save lines in both editions;
- a near-identical rule (port, group, verdict, position, duplicate, missing)
  is refused, so the expectation admits nothing beyond the two returns;
- the whole recorded device fixtures carry the two returns. Until they are
  re-recorded on Linux this check fails on purpose.
"""
import copy
import importlib.util
import json
from pathlib import Path
import shlex
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/lib'))
sys.path.insert(0, str(ROOT / 'scripts/tests'))
import aegis_auto_foreign_policy as p  # noqa: E402
from test_auto_guard_policy import STATE as V2_STATE  # noqa: E402

FIXTURES = Path(__file__).parent / 'fixtures'
RECORDED = {v: json.loads((FIXTURES / f'device-legacy-capture-nft-{v}.json').read_text())
            for v in ('1.0.9', '1.0.6')}
SHAPES = json.loads((FIXTURES / 'device-capture-mdns-rules-nft.json').read_text())
V4 = '-A AEGIS_WIDE_OUTPUT -d 203.0.113.228/32 -p udp -m udp --dport 5353 -j RETURN'
V6 = '-A AEGIS_WIDE_V6 -d ff02::fb/128 -p udp -m udp --dport 5353 -j RETURN'
V4_NEXT = '-A AEGIS_WIDE_OUTPUT -p udp -j REDIRECT --to-ports 15081'
V6_NEXT = '-A AEGIS_WIDE_V6 -j REJECT --reject-with icmp6-port-unreachable'
CHAINS = {'ip': ('nat', 'AEGIS_WIDE_OUTPUT'), 'ip6': ('filter', 'AEGIS_WIDE_V6')}
PENDING = ('recorded device capture fixture lacks the mDNS returns: pending re-recording of '
           'scripts/tests/fixtures/device-legacy-capture-nft-{} on Linux with '
           'scripts/qa/record-device-capture-fixture.sh (see scripts/tests/fixtures/README.md)')


def expected_save_rules():
    """Expected -A lines of the monitor, grouped by (family, table, chain)."""
    chains = {}
    for (family, table), lines in p._device_capture_expected()[1].items():
        for line in lines:
            if line.startswith('-A '):
                chains.setdefault((family, table, line.split()[1]), []).append(line)
    return chains


def save_form(family, chain, args):
    """iptables-save spelling of one helper rule (only the helper's grammar)."""
    head, matches, target, i = {}, [], [], 0
    while i < len(args):
        option = args[i]
        if option == '-j':
            target = args[i:]
            break
        value = args[i + 1]
        i += 2
        if option in ('-d', '-o', '-p'):
            if option == '-d' and '/' not in value:
                value += '/32' if family == 'ip' else '/128'
            head[option] = value
        elif option == '-m':
            matches.append(['-m', value])
        elif option == '--dport':
            matches.append(['-m', head['-p'], '--dport', value])
        elif option == '--path':
            matches[-1] += ['--path', '"%s"' % value]
        elif option == '--dst-type':
            matches[-1] += ['--dst-type', value]
        else:
            raise AssertionError(('unmodelled helper option', args))
    if target == ['-j', 'REJECT'] and family == 'ip6':
        target = target + ['--reject-with', 'icmp6-port-unreachable']
    words = ['-A', chain] + [w for o in ('-d', '-o', '-p') if o in head for w in (o, head[o])]
    return ' '.join(words + [w for m in matches for w in m] + target)


def helper_rules():
    """Final chains the real helper leaves after the device unit's apply."""
    spec = importlib.util.spec_from_file_location(
        'mdns_contract', ROOT / 'scripts/test-wide-linux-redirect-mdns-lan-contract.py')
    contract = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(contract)
    case = contract.MdnsLanPath('test_lan_decision_stays_with_the_guard')
    case.setUp()
    try:
        log = case.apply()
    finally:
        case.doCleanups()
    chains, present = {}, None
    for line in log.splitlines():
        t = shlex.split(line)
        family = 'ip' if t[0] == 'iptables' else 'ip6'
        action, chain = t[3], t[4]
        key = (family, t[2], chain)
        # The inert fixture fails every -C; on a host a -C that finds its rule
        # makes the helper skip the following append of that same rule.
        rule = t[6:] if action == '-I' else t[5:]
        if present is not None and action in ('-A', '-I') and (key, rule) == present:
            present = None
            continue
        present = None
        if action == '-C':
            if save_form(family, chain, rule) in chains.get(key, []):
                present = (key, rule)
        elif action in ('-N', '-F'):
            chains[key] = []
        elif action == '-X':
            chains.pop(key)
        elif action == '-A':
            chains.setdefault(key, []).append(save_form(family, chain, t[5:]))
        elif action == '-I':
            assert t[5] == '1', t
            chains.setdefault(key, []).insert(0, save_form(family, chain, t[6:]))
        else:
            raise AssertionError(('unmodelled helper action', t))
    return {k: v for k, v in chains.items() if v}


def with_mdns(version, *, v4=V4, v6=V6, expr=None, where='before'):
    """The recorded fixture without its mDNS returns, then with the recorded
    shapes spliced in as requested (constructed, not a recording)."""
    data = copy.deepcopy(RECORDED[version]['present'])
    shapes = SHAPES[version]
    returns = [p.normalize(shapes['rules'][f'{f} {t} {c}']) for f, (t, c) in CHAINS.items()]
    data['nft']['nftables'] = [i for i in data['nft']['nftables'] if not (
        'rule' in i and p.normalize(i['rule']['expr']) in returns)]
    for family, line in (('ip', V4), ('ip6', V6)):
        data[family] = data[family].replace(line + '\n', '')
    for family, line, nxt in (('ip', v4, V4_NEXT), ('ip6', v6, V6_NEXT)):
        if line is None:
            continue
        text = data[family]
        assert text.count(nxt + '\n') == 1
        data[family] = text.replace(nxt + '\n', (line + '\n' + nxt if where == 'before' else
                                                 nxt + '\n' + line) + '\n')
        table, chain = CHAINS[family]
        items = data['nft']['nftables']
        last = max(i for i, item in enumerate(items) if 'rule' in item and
                   (item['rule']['family'], item['rule']['table'], item['rule']['chain']) ==
                   (family, table, chain))
        rule = {'family': family, 'table': table, 'chain': chain, 'handle': 900 + len(family),
                'expr': copy.deepcopy((expr or {}).get(family) or
                                      shapes['rules'][f'{family} {table} {chain}'])}
        items.insert(last if where == 'before' else last + 1, {'rule': rule})
    return data['nft'], {'ip': data['ip'].encode(), 'ip6': data['ip6'].encode()}


class Monitor(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name) / 'device-guard.conf'
        self.state.write_bytes(V2_STATE)
        patcher = mock.patch.object(p, 'trusted_read', lambda path, *a: Path(path).read_bytes())
        patcher.start()
        self.addCleanup(patcher.stop)

    def admit(self, nft, saves):
        return p.device_capture_admission(nft, saves, self.state, 'full-wide-tun', None)

    def refused(self, nft, saves, label):
        with self.assertRaises(p.ForeignPolicyRefused, msg=label):
            self.admit(nft, saves)


class HelperLink(unittest.TestCase):
    def test_helper_output_is_exactly_the_monitor_expectation(self):
        rendered, expected = helper_rules(), expected_save_rules()
        self.assertEqual(sorted(rendered), sorted(expected))
        for key in expected:
            self.assertEqual(rendered[key], expected[key], key)
        self.assertEqual(rendered[('ip', 'nat', 'AEGIS_WIDE_OUTPUT')][-2:], [V4, V4_NEXT])
        self.assertEqual(rendered[('ip6', 'filter', 'AEGIS_WIDE_V6')][-2:], [V6, V6_NEXT])


class RecordedShapes(unittest.TestCase):
    def test_recorded_rule_shapes_are_the_expected_rules_in_both_editions(self):
        json_rules = p._device_capture_expected()[0]
        editions = dict(zip(('1.0.9', '1.0.6'), p._device_capture_json_editions(json_rules)))
        for version, edition in editions.items():
            shapes = SHAPES[version]
            self.assertEqual(shapes['metainfo']['version'], version)
            self.assertEqual(shapes['save'], {'ip': [V4], 'ip6': [V6]})
            for family, (table, chain) in CHAINS.items():
                recorded = p.normalize(shapes['rules'][f'{family} {table} {chain}'])
                self.assertEqual(edition[(family, table, chain)].count(recorded), 1,
                                 (version, family))
                # Exactly before the terminal capture/deny rule.
                self.assertEqual(edition[(family, table, chain)][-2], recorded)


class Strictness(Monitor):
    def test_constructed_capture_with_both_returns_is_admitted(self):
        for version in RECORDED:
            with self.subTest(version):
                self.admit(*with_mdns(version))

    def test_capture_without_the_returns_is_refused(self):
        for version in RECORDED:
            self.refused(*with_mdns(version, v4=None, v6=None), version + ' neither')
            self.refused(*with_mdns(version, v6=None), version + ' ipv4 only')
            self.refused(*with_mdns(version, v4=None), version + ' ipv6 only')

    def test_near_identical_rules_are_refused(self):
        def swap(version, family, old, new):
            table, chain = CHAINS[family]
            text = json.dumps(SHAPES[version]['rules'][f'{family} {table} {chain}'])
            assert old in text
            return {family: json.loads(text.replace(old, new))}
        for version in RECORDED:
            variants = {
                'other port': dict(v4=V4.replace('5353', '5354'),
                                   expr=swap(version, 'ip', '5353', '5354')),
                'other ipv4 group': dict(v4=V4.replace('203.0.113.228', '224.0.0.252'),
                                         expr=swap(version, 'ip', '203.0.113.228', '224.0.0.252')),
                'other ipv6 group': dict(v6=V6.replace('ff02::fb', 'ff02::fc'),
                                         expr=swap(version, 'ip6', 'ff02::fb', 'ff02::fc')),
                'link-local prefix': dict(v6=V6.replace('ff02::fb/128', 'fe80::/10'),
                                          expr=swap(version, 'ip6', '"ff02::fb"', '{"prefix": {"addr": "fe80::", "len": 10}}')),
                'dns port': dict(v6=V6.replace('5353', '53'), expr=swap(version, 'ip6', '5353', '53')),
                'accept instead of return': dict(v4=V4.replace('RETURN', 'ACCEPT'),
                                                 expr=swap(version, 'ip', '"return"', '"accept"')),
                'after the catch-all': dict(where='after'),
                'save differs only': dict(v4=V4.replace('5353', '5354')),
                'json differs only': dict(expr=swap(version, 'ip6', '5353', '5354')),
            }
            for label, kwargs in variants.items():
                with self.subTest(version=version, variant=label):
                    self.refused(*with_mdns(version, **kwargs), label)
            nft, saves = with_mdns(version)
            dup = copy.deepcopy(nft)
            items = dup['nftables']
            index = next(i for i, item in enumerate(items)
                         if 'rule' in item and item['rule'].get('handle') == 902)
            items.insert(index, copy.deepcopy(items[index]))
            self.refused(dup, saves, 'duplicate json rule')


class RecordedFixtures(Monitor):
    def test_recorded_device_fixtures_carry_the_mdns_returns(self):
        for version in RECORDED:
            data = RECORDED[version]['present']
            with self.subTest(version):
                if V4 not in data['ip'] or V6 not in data['ip6']:
                    self.fail(PENDING.format(version + '.json'))
                self.admit(copy.deepcopy(data['nft']),
                           {'ip': data['ip'].encode(), 'ip6': data['ip6'].encode()})


if __name__ == '__main__':
    unittest.main()
