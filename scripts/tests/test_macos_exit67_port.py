#!/usr/bin/env python3
"""Rootless source/linkage checks, NOT execution or compilation of Rust/macOS.

Body pins were compared with the clean c3 + 18c883f7 source delta. They keep the
original admission logic and report scope; they do not prove CF/Authorization
Services, AppKit, code signing, an installed prompt or a successful join.
"""
import hashlib
import importlib.util
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / 'tools/macos/aegis-network-extension/src'
SPEC = importlib.util.spec_from_file_location('exit67_public_source_tokens', ROOT / 'scripts/test_ownserver_registry_permissions.py')
TOKENS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TOKENS)


def source(name):
    return (SRC / name).read_text()


def body(name, function):
    return TOKENS.rust_body(source(name), function)


class Exit67Port(unittest.TestCase):
    def test_admission_and_prompt_flow_are_unchanged(self):
        pins = {
            'right_admissible': 'dad335002f71ec2c897fe5d17214219577bce7b5595260489215d4bf1f7b55ff',
            'aegis_right_admissible': '8d1b87b09ef41a9ddd8516158f69f1c077f00ce0072992ff3a2419a7c568ec8d',
            'host_right_admitted': '3d57dc9ebe621e25f014a757a49bf155976b404c6ca9a75a53e770a9f7988cc5',
            'proof_rule_admitted': 'b99b2d621c01d63efad0b9af436d63a2e21019b1f5bb628296b34a65ea183750',
            'host_approve': 'da2fd3cb55856bd007fc6e5f8105ae0751cb142812424ee9b81be2d931e83315',
        }
        for function, expected in pins.items():
            path = 'identity_authorization/host.rs' if function == 'host_approve' else 'identity_authorization.rs'
            with self.subTest(function=function):
                tokens = body(path, function)
                tokens = [t for i, t in enumerate(tokens) if not (
                    t == ',' and i + 1 < len(tokens) and tokens[i + 1] in (')', ']', '}'))]
                self.assertEqual(hashlib.sha256(repr(tokens).encode()).hexdigest(), expected)

    def test_read_only_report_lookup_does_not_register_or_request_approval(self):
        lookup = body('identity_authorization/native.rs', 'read_right_shaped')
        self.assertIn('AuthorizationRightGet', lookup)
        for forbidden in ('AuthorizationRightSet', 'host_approve', 'AuthorizationCopyRights'):
            self.assertNotIn(forbidden, lookup)
            self.assertNotIn(forbidden, TOKENS.lex(source('identity_authorization/report.rs')))
        report = body('identity_authorization/report.rs', 'refusal_report')
        for value in ('"_right_inadmissible"', '"_right_unregistered"',
                      '"identity_authorization_proof_rule_unexpected"'):
            self.assertIn(value, report)
        self.assertIn('None', report)

    def test_host_and_gateway_keep_rule_report_before_the_final_code(self):
        text = source('bin/host/identity_commands.rs')
        start = text.index('fn prompt_or_exit')
        end = text.index('fn authorize_or_exit', start)
        prompt = text[start:end]
        self.assertLess(prompt.index('refused(code)'), prompt.index('refusal_report(code)'))
        self.assertLess(prompt.index('refusal_report(code)'), prompt.index('eprintln!("{code}")'))
        gateway = source('gateway_host.rs')
        self.assertEqual(gateway.count('if let Some(report) = refusal_report(code)'), 2)
        self.assertEqual(gateway.count('eprintln!("gateway authorization refused code:{code}")'), 2)

    def test_menu_keeps_bounded_rule_event_and_code_specific_guidance(self):
        parsing = source('menu_model/parsing.rs')
        self.assertIn('RULE_LINE_MAX: usize = 480', parsing)
        reader = body('menu_model/parsing.rs', 'authorization_rule_line')
        self.assertIn('is_char_boundary', reader)
        self.assertIn('RULE_LINE_PREFIX', reader)
        event = body('menu_flow.rs', 'rule_event')
        self.assertIn('authorization_rule_line', event)
        self.assertIn('push', event)
        text = source('menu_model/explain.rs')
        for code in ('_authorization_right_inadmissible', '_authorization_right_unregistered',
                     'identity_authorization_proof_rule_unexpected',
                     '_authorization_unavailable', 'identity_authorization_unprovable'):
            self.assertIn('"' + code + '"', text)
        self.assertIn('Trying again will not help.', text)
        self.assertIn('Повторять попытку бесполезно.', text)
        self.assertIn('Try once more.', text)
        self.assertIn('Попробуйте ещё раз.', text)

    def test_ten_original_regressions_are_present_once_and_modules_are_wired(self):
        names = [
            'identity_authorization_failures_are_empty_exactly_when_admissible',
            'identity_authorization_report_names_the_failed_fields_and_raw_values',
            'identity_authorization_proof_report_names_each_delegate',
            'identity_authorization_refusal_report_only_for_a_rule_refusal',
            'identity_authorization_registered_cf_definition_has_the_owner_rules_keys',
            'an_unconfirmed_approval_says_so_and_allows_one_more_try',
            'join_refusal_67_follows_whether_a_prompt_was_shown',
            'import_refusal_67_follows_whether_a_prompt_was_shown',
            'a_refusal_names_the_rule_report_the_host_wrote',
            'a_rule_refusal_explains_itself_and_keeps_the_rule_report',
        ]
        text = '\n'.join(p.read_text() for family in ('identity_authorization', 'menu_model', 'menu_flow')
                         for p in (SRC / family / 'tests').glob('*.rs'))
        for name in names:
            self.assertEqual(len(re.findall(r'#\[test\]\s+fn ' + name + r'\(', text)), 1, name)
        for parent, module in [('identity_authorization_tests.rs', 'report'),
                               ('menu_model_tests.rs', 'authorization'),
                               ('menu_flow_tests.rs', 'authorization')]:
            self.assertIn('mod ' + module + ';', source(parent))


if __name__ == '__main__':
    unittest.main()
