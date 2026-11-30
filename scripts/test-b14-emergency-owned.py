#!/usr/bin/env python3
"""Strict emergency ownership checks using actual diagnostic nft 1.0.9 readback.

The retained R7 readback substituted system.slice in an isolated netns and is
never product PASS. Source tests modify only the two known differences to
exercise the final expected grammar; real PID1/product readback is still due.
"""
import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT / 'lib'))
import aegis_gateway_policy_verify as verifier

FIX = ROOT / 'tests/fixtures/b14-gateway'
RAW_JSON = json.loads((FIX / 'emergency-diagnostic-r7.json').read_text())
RAW_TEXT = (FIX / 'emergency-diagnostic-r7.txt').read_bytes()
CFG = {'lan': [{'interface': 'lan0'}]}


def source_candidate():
    nft = copy.deepcopy(RAW_JSON)
    rows = nft['nftables']
    local = next(index for index, item in enumerate(rows)
                 if item.get('rule', {}).get('chain') == 'ingress' and
                 any(expr.get('match', {}).get('left', {}).get('fib', {}).get('result') == 'type'
                     for expr in item['rule']['expr']))
    rows.insert(local + 1, {'rule': {
        'family': 'inet', 'table': 'aegis_b14_emergency', 'chain': 'ingress',
        'handle': 15, 'expr': [
            {'match': {'op': '==', 'left': {'meta': {'key': 'iifname'}}, 'right': 'lan0'}},
            {'match': {'op': '==', 'left': {'fib': {'result': 'type', 'flags': ['daddr']}},
                       'right': 'broadcast'}}, {'return': None}]}})
    egress = next(item['rule'] for item in rows
                  if item.get('rule', {}).get('chain') == 'egress')
    egress['expr'][0]['match']['right'] = 'aegisgateway.slice'
    text = RAW_TEXT.replace(b'"system.slice"', b'"aegisgateway.slice"')
    text = text.replace(b'\t\tiifname "lan0" drop # handle 13',
                        b'\t\tiifname "lan0" fib daddr type broadcast return # handle 15\n'
                        b'\t\tiifname "lan0" drop # handle 13')
    return nft, text


class EmergencyReadback(unittest.TestCase):
    def test_actual_diagnostic_readback_is_not_product(self):
        with self.assertRaises(verifier.GatewayPolicyRefused):
            verifier.emergency_structure(RAW_JSON, RAW_TEXT, CFG)

    def test_candidate_shape_requires_every_rule_and_cgroup_level(self):
        nft, text = source_candidate()
        self.assertTrue(verifier.emergency_structure(nft, text, CFG))
        for changed in (text.replace(b'level 1', b'level 0'),
                        text.replace(b'"aegisgateway.slice"', b'"system.slice"'),
                        text.replace(b'fib daddr type broadcast return',
                                     b'fib daddr type broadcast accept')):
            with self.subTest(text=changed), self.assertRaises(verifier.GatewayPolicyRefused):
                verifier.emergency_structure(nft, changed, CFG)
        for mutate in (
            lambda x: x['nftables'].append({'set': {'family': 'inet',
                'table': 'aegis_b14_emergency', 'name': 'foreign'}}),
            lambda x: x['nftables'].pop(next(i for i, row in enumerate(x['nftables'])
                                        if row.get('rule', {}).get('handle') == 15)),
            lambda x: next(row['rule'] for row in x['nftables']
                           if row.get('rule', {}).get('chain') == 'egress')['expr'][0]
                        ['match'].__setitem__('right', 'system.slice'),
        ):
            changed = copy.deepcopy(nft)
            mutate(changed)
            with self.assertRaises(verifier.GatewayPolicyRefused):
                verifier.emergency_structure(changed, text, CFG)


if __name__ == '__main__':
    unittest.main()
