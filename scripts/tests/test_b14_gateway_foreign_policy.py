"""Real r7 nft parser fixtures and source/state mutants for B-14 ownership."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
import aegis_auto_foreign_policy as foreign
import aegis_gateway_policy_verify as verify


FIXTURE = Path(__file__).parent / 'fixtures' / 'b14-gateway'


def read(name):
    return json.loads((FIXTURE / name).read_bytes())


class GatewayForeignPolicy(unittest.TestCase):
    def setUp(self):
        self.closed = read('closed-nft.json')
        self.active = read('active-nft.json')
        observed = read('egress-r4-nft.json')['nftables']
        egress_rows = [copy.deepcopy(row) for row in observed if
                       ('chain' in row and row['chain'].get('name') == 'egress') or
                       ('rule' in row and row['rule'].get('chain') == 'egress')]
        for row in egress_rows:
            if 'rule' not in row:
                continue
            for expr in row['rule']['expr']:
                match = expr.get('match', {})
                if match.get('right') == 'b14host':
                    match['right'] = 'eth0'
                elif match.get('right') == {'prefix': {'addr': '10.253.14.0', 'len': 30}}:
                    match['right'] = '10.254.114.2'
        for nft in (self.closed, self.active):
            nft['nftables'].extend(copy.deepcopy(egress_rows))
        self.table_text = ((FIXTURE / 'egress-r4-nft.txt').read_bytes()
                           .replace(b'b14host', b'eth0')
                           .replace(b'10.253.14.0/30', b'10.254.114.2'))
        self.text = (FIXTURE / 'active-set-text.txt').read_bytes()
        self.cfg = {
            'schema': 1, 'lan': [{'interface': 'eth0', 'client_cidrs': ['10.254.114.2/32']}],
            'generations': {'eth0': {'ifindex': 27}}, 'listen_port': 15080,
            'client_config': '/etc/aegis/client.toml', 'ip_families': ['ipv4'],
            'config_path': '/etc/aegis/gateway.json', 'source_hashes': {'source': 'sealed'},
            'owner_boot_id': 'fixture-boot',
            'physical_anchors': {'eth0': {'name': 'eth0', 'origin': 'physical'}},
            'policy_sha256': verify.projection(self.active), 'status': 'active',
            'port_guard_sha256': '0b14' * 16,
            'sysctl_baseline': {'eth0.route_localnet': '0', 'eth0.rp_filter': '1'},
            'lease_boot_id': 'fixture-boot',
            'lease_until_monotonic_ns': time.monotonic_ns() + 100_000_000,
        }

    def checked(self, nft=None, text=None, cfg=None, table_text=None, port_guard=None):
        # The bridge port guard has its own kernel-format readback; the fixture
        # pins its journal digest and the live projection is supplied here.
        guard = (cfg or self.cfg)['port_guard_sha256'] if port_guard is None else port_guard
        with mock.patch.object(verify, 'trusted_state', return_value=cfg or self.cfg), \
             mock.patch.object(verify.gateway, 'port_guard_projection', return_value=guard), \
             mock.patch.object(verify.gateway, 'egress_pins',
                               return_value=(('198.51.100.10', 443), ('203.0.113.11', 9447))):
            return verify.verify_snapshot(nft or self.active, text or self.text,
                                          self.table_text if table_text is None else table_text)

    def test_real_r7_closed_active_and_expired_structures(self):
        with mock.patch.object(verify.gateway, 'egress_pins',
                               return_value=(('198.51.100.10', 443), ('203.0.113.11', 9447))):
            self.assertEqual(verify.structure(self.active, self.cfg), ['eth0'])
            closed_cfg = {**self.cfg, 'status': 'closed'}
            closed_cfg.pop('sysctl_baseline')
            closed_cfg.pop('lease_boot_id')
            closed_cfg.pop('lease_until_monotonic_ns')
            self.assertEqual(verify.structure(self.closed, closed_cfg), [])
            expired = copy.deepcopy(self.active)
            next(row['set'] for row in expired['nftables'] if 'set' in row).pop('elem')
            self.assertEqual(verify.structure(expired, self.cfg), [])
        self.assertEqual(self.checked(), self.cfg)

    def test_expired_only_membership_can_close_but_not_admit_new_lease(self):
        expired = copy.deepcopy(self.active)
        next(row['set'] for row in expired['nftables'] if 'set' in row).pop('elem')
        empty_text = self.text.replace(b'elements = {\n\t\t\t"eth0" expires 417ms\n\t\t}', b'')
        # A precise text readback with no members is still required. Construct
        # only that source-owned set readback, never omit the timeout itself.
        empty_text = b'table inet aegis_b14_gateway {\n set live_ifindex { # handle 2 type iface_index timeout 500ms }\n}\n'
        with mock.patch.object(verify.Path, 'read_text', return_value='fixture-boot\n'), \
             mock.patch.object(verify.time, 'monotonic_ns',
                               return_value=self.cfg['lease_until_monotonic_ns'] + 1):
            self.assertEqual(self.checked(expired, empty_text), self.cfg)
            changed = copy.deepcopy(expired)
            next(row['chain'] for row in changed['nftables'] if 'chain' in row)['prio'] = -149
            with self.assertRaises(verify.GatewayPolicyRefused):
                self.checked(changed, empty_text)
        with mock.patch.object(verify.Path, 'read_text', return_value='fixture-boot\n'), \
             mock.patch.object(verify.time, 'monotonic_ns',
                               return_value=self.cfg['lease_until_monotonic_ns'] - 1), \
             self.assertRaises(verify.GatewayPolicyRefused):
            self.checked(expired, empty_text)

    def test_name_only_table_and_extra_rule_refuse(self):
        for value in ({'nftables': [{'table': {'family': 'inet', 'name': verify.TABLE}}]},
                      copy.deepcopy(self.active)):
            if len(value['nftables']) > 1:
                value['nftables'].append({'rule': copy.deepcopy(next(
                    row['rule'] for row in value['nftables'] if 'rule' in row))})
            with self.subTest(rows=len(value['nftables'])), \
                 self.assertRaises(verify.GatewayPolicyRefused):
                self.checked(value)
        with self.assertRaises(foreign.ForeignPolicyRefused):
            foreign.assess_rules(self.active, {'ip': b'', 'ip6': b''}, [b'', b''])

    def test_mark_priority_and_interface_membership_mutants_refuse(self):
        mutants = []
        changed = copy.deepcopy(self.active)
        next(row['chain'] for row in changed['nftables']
             if 'chain' in row and row['chain']['name'] == 'forward')['prio'] = -309
        mutants.append(changed)
        changed = copy.deepcopy(self.active)
        for row in changed['nftables']:
            if 'rule' in row and row['rule']['chain'] == 'ingress':
                for expr in row['rule']['expr']:
                    if 'mangle' in expr and expr['mangle'].get('value') == 2836:
                        expr['mangle']['value'] = 2837
                        break
                else:
                    continue
                break
        mutants.append(changed)
        changed = copy.deepcopy(self.active)
        next(row['set'] for row in changed['nftables'] if 'set' in row)['elem'].append(
            {'elem': {'val': 'eth1', 'expires': 0}})
        mutants.append(changed)
        changed = copy.deepcopy(self.active)
        next(row['set'] for row in changed['nftables'] if 'set' in row)['elem'][0]['elem'].pop('expires')
        mutants.append(changed)
        for i, mutant in enumerate(mutants):
            with self.subTest(i=i), self.assertRaises(verify.GatewayPolicyRefused):
                self.checked(mutant)

    def test_indefinite_or_long_text_lease_and_forged_journal_refuse(self):
        for text in (self.text.replace(b'timeout 500ms', b'timeout 0s'),
                     self.text.replace(b'expires 417ms', b'expires 750ms'),
                     self.text.replace(b'expires 417ms', b''),
                     self.text.replace(b'"eth0"', b'"eth1"')):
            with self.subTest(text=text), self.assertRaises(verify.GatewayPolicyRefused):
                self.checked(text=text)
        forged = {**self.cfg, 'policy_sha256': '0' * 64}
        with mock.patch.object(verify.Path, 'read_text', return_value='fixture-boot\n'), \
             self.assertRaises(verify.GatewayPolicyRefused):
            self.checked(cfg=forged)

    def test_output_guard_requires_independent_exact_cgroup_level(self):
        self.assertEqual(self.checked(), self.cfg)
        with self.assertRaises(verify.GatewayPolicyRefused):
            self.checked(port_guard='1' * 64)
        for bad in (self.table_text.replace(b'level 1', b'level 0'),
                    self.table_text.replace(b'tcp dport 443', b'udp dport 443'),
                    self.table_text.replace(b'"aegisgateway.slice" drop',
                                            b'"aegisgateway.slice" return'),
                    b''):
            with self.subTest(bad=bad[-80:]), self.assertRaises(verify.GatewayPolicyRefused):
                self.checked(table_text=bad)

    def test_root_journal_source_generation_route_and_sysctl_custody(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            route_localnet = root / 'route_localnet'; route_localnet.write_text('1\n')
            rp_filter = root / 'rp_filter'; rp_filter.write_text('2\n')
            paths = {'eth0.route_localnet': route_localnet, 'eth0.rp_filter': rp_filter}
            original_read = Path.read_text
            def boot_or_file(path, *args, **kwargs):
                if str(path) == '/proc/sys/kernel/random/boot_id':
                    return 'fixture-boot\n'
                return original_read(path, *args, **kwargs)
            base_keys = ('schema', 'lan', 'listen_port', 'client_config', 'ip_families')
            parsed = {key: self.cfg[key] for key in base_keys}
            rule = '0: from all lookup local\n14514: from all fwmark 0xb14 lookup 45014\n32766: from all lookup main\n'
            with mock.patch.object(verify.gateway, 'read_root_file',
                                   return_value=json.dumps(self.cfg).encode()), \
                 mock.patch.object(verify.gateway, 'config', return_value=parsed), \
                 mock.patch.object(verify.gateway, 'source_hashes',
                                   return_value=self.cfg['source_hashes']), \
                 mock.patch.object(verify.gateway, 'generation',
                                   return_value=self.cfg['generations']['eth0']), \
                 mock.patch.object(verify.gateway, 'source_owned_lan_anchors'), \
                 mock.patch.object(verify.gateway, 'admit_bridge_port_scopes'), \
                 mock.patch.object(verify.gateway, 'admit_lan_interfaces'), \
                 mock.patch.object(verify.gateway, 'sysctl_paths', return_value=paths), \
                 mock.patch.object(verify.gateway, 'route_readback',
                                   return_value=(rule, 'local default dev lo scope host\n')), \
                 mock.patch.object(Path, 'read_text', boot_or_file):
                self.assertEqual(verify.trusted_state(root / 'state'), self.cfg)
                with mock.patch.object(verify.gateway, 'generation',
                                       return_value={'ifindex': 28}), \
                     self.assertRaises(verify.GatewayPolicyRefused):
                    verify.trusted_state(root / 'state')
                with mock.patch.object(verify.gateway, 'source_hashes',
                                       return_value={'source': 'forged'}), \
                     self.assertRaises(verify.GatewayPolicyRefused):
                    verify.trusted_state(root / 'state')
                with mock.patch.object(verify.gateway, 'route_readback',
                                       return_value=(rule.replace('14514:', '45014:'),
                                                     'local default dev lo scope host\n')), \
                     self.assertRaises(verify.GatewayPolicyRefused):
                    verify.trusted_state(root / 'state')
                for field, value in (('port_guard_sha256', 'G' * 64),
                                     ('port_guard_sha256', None)):
                    forged = {**self.cfg, field: value}
                    if value is None:
                        forged.pop(field)
                    with mock.patch.object(verify.gateway, 'read_root_file',
                                           return_value=json.dumps(forged).encode()), \
                         self.subTest(field=field, value=value), \
                         self.assertRaises(verify.GatewayPolicyRefused):
                        verify.trusted_state(root / 'state')
                rp_filter.write_text('0\n')
                with self.assertRaises(verify.GatewayPolicyRefused):
                    verify.trusted_state(root / 'state')


if __name__ == '__main__':
    unittest.main()
