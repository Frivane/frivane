#!/usr/bin/env python3
"""Inert active-lease LAN churn admission controls."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock


SOURCE = Path(__file__).parent / 'lib/aegis_gateway_control.py'
SPEC = importlib.util.spec_from_file_location('aegis_gateway_control', SOURCE)
gateway = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gateway)


class ActiveLanTopology(unittest.TestCase):
    def test_close_uses_exact_policy_even_after_member_disappears(self):
        cfg = {'status': 'active', 'lan': [{'interface': 'lan0'}]}
        with tempfile.TemporaryDirectory() as scratch:
            state = Path(scratch) / 'owned-state'
            state.write_text(json.dumps(cfg))
            self._close_after_loss_fixture(cfg, state)

    def _close_after_loss_fixture(self, cfg, state):
        with mock.patch.object(gateway, 'read_root_file', return_value=json.dumps(cfg)), \
             mock.patch.object(gateway, 'table_exists', return_value=True), \
             mock.patch.object(gateway, 'verify_owned_policy') as verify, \
             mock.patch.object(gateway, 'closed_update', return_value='closed rules'), \
             mock.patch.object(gateway, 'restore_route'), \
             mock.patch.object(gateway, 'policy_projection', return_value='0' * 64), \
             mock.patch.object(gateway, 'port_guard_projection',
                               return_value='1' * 64) as ports, \
             mock.patch.object(gateway, 'write_state') as write, \
             mock.patch.object(gateway, 'run') as run:
            gateway.close(state)
            verify.assert_called_once()
            # Default close() is the blocking path. It now passes emergency=True
            # explicitly; verify_owned_policy already defaulted to that, so a
            # failed exact-policy check still requests the independent deny.
            # A disappeared member is not itself drift: allow_expired and
            # allow_changed_generation let the CLOSED update proceed when the
            # owned policy still matches. The periodic-proof close is a
            # different call, close(..., emergency=False), and must not
            # install that table.
            self.assertEqual(verify.call_args.kwargs,
                             {'allow_expired': True,
                              'allow_changed_generation': True,
                              'emergency': True})
            self.assertEqual(run.call_args.kwargs['input_text'], 'closed rules')
            self.assertEqual(write.call_args.args[1]['status'], 'closed')
            # The paired bridge-port guard is re-projected for the CLOSED state.
            self.assertEqual(ports.call_args.args[0]['status'], 'closed')
            self.assertEqual(write.call_args.args[1]['port_guard_sha256'], '1' * 64)

        with mock.patch.object(gateway, 'read_root_file', return_value=json.dumps(cfg)), \
             mock.patch.object(gateway, 'table_exists', return_value=True), \
             mock.patch.object(gateway, 'verify_owned_policy',
                               side_effect=gateway.Refused('foreign policy')) as verify, \
             mock.patch.object(gateway, 'run') as run:
            with self.assertRaisesRegex(gateway.Refused, 'foreign policy'):
                gateway.close(state)
            verify.assert_called_once()
            run.assert_not_called()

    def test_same_name_mac_member_replacement_changes_live_generation(self):
        with tempfile.TemporaryDirectory() as scratch:
            net = Path(scratch)
            (net / 'lan0' / 'brif' / 'lanport').mkdir(parents=True)
            (net / 'lanport').mkdir()
            member_index = [41]

            def link(*argv, **_kwargs):
                self.assertEqual(argv[:4], ('ip', '-j', 'link', 'show'))
                name = argv[-1]
                self.assertIn(name, ('lan0', 'lanport'))
                return json.dumps([{
                    'ifname': name,
                    'ifindex': 17 if name == 'lan0' else member_index[0],
                    'address': '02:00:00:00:00:01',
                    'link_type': 'ether', 'link_index': 0,
                    'flags': ['UP'], 'operstate': 'UP'}])

            with mock.patch.object(gateway, 'SYS_CLASS_NET', net), \
                 mock.patch.object(gateway, 'run', side_effect=link):
                before = gateway.generation('lan0')
                member_index[0] = 42
                after = gateway.generation('lan0')
                self.assertEqual(before['ifindex'], after['ifindex'])
                self.assertNotEqual(before['members'], after['members'])
                cfg = {'lan': [{'interface': 'lan0'}],
                       'generations': {'lan0': before}}
                with self.assertRaisesRegex(gateway.Refused,
                                            'generation or operational state changed'):
                    gateway.admit_live_lan_snapshot(cfg)

    def test_down_link_refuses_before_lease(self):
        row = {'ifname': 'lan0', 'ifindex': 42, 'address': '02:00:00:00:00:01',
               'link_type': 'ether', 'link_index': 0, 'flags': ['BROADCAST'],
               'operstate': 'DOWN'}
        with mock.patch.object(gateway, 'run', return_value=json.dumps([row])):
            with self.assertRaisesRegex(gateway.Refused,
                                        'LAN interface is down'):
                gateway.generation('lan0')

    def test_changed_address_or_member_refuses_before_renewal(self):
        cfg = {'lan': [{'interface': 'lan0',
                        'client_cidrs': ['10.23.4.2/32']}],
               'generations': {'lan0': {'ifindex': 42}}}
        with mock.patch.object(gateway, 'generation', return_value={'ifindex': 42}), \
             mock.patch.object(gateway, 'source_owned_lan_anchors',
                               side_effect=gateway.Refused('address or member changed')), \
             mock.patch.object(gateway, 'admit_lan_interfaces') as addresses:
            with self.assertRaisesRegex(gateway.Refused,
                                        'address or member changed'):
                gateway.admit_live_lan_snapshot(cfg)
            addresses.assert_not_called()

    def test_unchanged_snapshot_checks_topology_and_address(self):
        cfg = {'lan': [{'interface': 'lan0',
                        'client_cidrs': ['10.23.4.2/32']}],
               'generations': {'lan0': {'ifindex': 42}}}
        with mock.patch.object(gateway, 'generation', return_value={'ifindex': 42}), \
             mock.patch.object(gateway, 'source_owned_lan_anchors') as topology, \
             mock.patch.object(gateway, 'admit_bridge_port_scopes') as ports, \
             mock.patch.object(gateway, 'admit_lan_interfaces') as addresses:
            gateway.admit_live_lan_snapshot(cfg)
            topology.assert_called_once_with(cfg)
            ports.assert_called_once_with(cfg)
            addresses.assert_called_once_with(cfg)

    def test_link_generation_change_refuses_without_topology_call(self):
        cfg = {'lan': [{'interface': 'lan0',
                        'client_cidrs': ['10.23.4.2/32']}],
               'generations': {'lan0': {'ifindex': 42}}}
        with mock.patch.object(gateway, 'generation', return_value={'ifindex': 43}), \
             mock.patch.object(gateway, 'source_owned_lan_anchors') as topology:
            with self.assertRaisesRegex(gateway.Refused,
                                        'generation or operational state changed'):
                gateway.admit_live_lan_snapshot(cfg)
            topology.assert_not_called()


if __name__ == '__main__':
    unittest.main()
