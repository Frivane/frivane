#!/usr/bin/env python3
"""Eleven review mutation groups (twelve variants), inert and rootless.

Never edit the checkout or real /tmp markers: shell paths are virtualized by
the observed-tree fixture. No compiler, host assessment or real invitation.
"""
import importlib.util
import io
from pathlib import Path
import sys
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('preflight_mutation_target', Path(__file__).with_name('test_installer_preflight.py'))
MAIN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MAIN)


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise AssertionError('mutation anchor is not unique')
    return text.replace(old, new, 1)


def evaluate(source, method):
    case = MAIN.InstallerPreflight(method)
    case.setUp = lambda: setattr(case, 'source', source)
    return unittest.TextTestRunner(stream=io.StringIO()).run(unittest.TestSuite([case]))


class PreflightMutations(unittest.TestCase):
    def test_literal_host_root_writes_are_virtualized_and_caught(self):
        source = (ROOT / 'install.sh').read_text()
        method = 'test_success_is_not_permission_to_skip_install_time_assessment'
        marker = "  printf 'Device host assessment succeeded;"
        self.assertTrue(evaluate(source, method).wasSuccessful())
        for prefix in ('/opt', '/usr', '/bin', '/sbin', '/Users'):
            with self.subTest(root=prefix):
                path = prefix + '/preflight-review-probe'
                # Refuse before execution if rewriting is absent: never touch
                # a real host root, even during the RED-first run.
                root = Path('/observer-fixture')
                self.assertEqual(MAIN.OBSERVER.virtualize('touch ' + path, root),
                                 'touch ' + str(root / 'host') + path)
                changed = replace_once(source, marker, '  touch ' + path + '\n' + marker)
                result = evaluate(changed, method)
                self.assertEqual(len(result.errors), 0)
                self.assertEqual(len(result.failures), 1)
                self.assertIn('assessment changed the observed host tree', result.failures[0][1])

    def test_review_shell_mutants_are_caught_by_preflight_itself(self):
        source = (ROOT / 'install.sh').read_text()
        success = 'test_success_is_not_permission_to_skip_install_time_assessment'
        final = 'test_final_assessment_is_mandatory_before_state_publication'
        refusal = 'test_readonly_refusal_preserves_typed_code_exit_and_needs_no_invitation'
        marker = '# Read-only device assessment; never an installation receipt.\n'
        start = source.index(marker)
        first, block = source[:start], source[start:]
        success_line = "  printf 'Device host assessment succeeded;"
        core_call = '  device_assess_full_wide_host "$BUNDLE_PATH" "$PREFLIGHT_CLIENT_BINARY" >/dev/null'
        late_call = '  assessment="$(device_assess_full_wide_host "$DEVICE_PUBLIC_BUNDLE" "$candidate")" || return 1'
        early_call = '      device_assess_full_wide_host "$public_bundle" "$PREFLIGHT_CLIENT_BINARY" >/dev/null || return 1'
        cases = {
            'external-write': (success, first + replace_once(block, success_line, '  touch /tmp/preflight-review-write\n' + success_line)),
            'invitation-before-root-ignored-exit': ('test_cli_refuses_source_build_and_extra_identity_options_before_cargo',
                replace_once(source, 'if [[ "$ASSESS_DEVICE_ONLY" == 1 ]]; then\n  if [[ "$ROLE"',
                    'if [[ "$ASSESS_DEVICE_ONLY" == 1 ]]; then\n  if [[ ${#AEGIS_INSTALL_ORIGINAL_ARGS[@]} == 8 ]]; then cat "${AEGIS_INSTALL_ORIGINAL_ARGS[7]}" >/dev/null; fi\n  if [[ "$ROLE"')),
            'conditional-invitation-read': (success, first + replace_once(block, success_line,
                '  if [[ -n "$DEVICE_INVITATION_FILE" ]]; then cat "$DEVICE_INVITATION_FILE" >/dev/null; fi\n' + success_line)),
            'marker-early-bypass': (success, replace_once(first, 'prepare_device_bundle() {\n',
                'prepare_device_bundle() {\n  [[ ! -f /tmp/preflight-review-marker ]] || return 0\n') +
                replace_once(block, success_line, '  touch /tmp/preflight-review-marker\n' + success_line)),
            'final-gate-marker-variant': (final, replace_once(first, late_call,
                '  if [[ -f /tmp/preflight-review-marker ]]; then assessment=skipped; else\n' + late_call + '\n  fi') +
                replace_once(block, success_line, '  touch /tmp/preflight-review-marker\n' + success_line)),
            'final-gate-removed-variant': (final, replace_once(source, late_call, '  assessment=skipped')),
            'ignore-assessment-failure': (refusal, first + replace_once(block, core_call, core_call + ' || true')),
            'early-gate-removed': (success, replace_once(source, early_call, '      : # assessment removed')),
            'early-cloud-exit-zero': ('test_readonly_boot_refusal_omits_journal_but_install_keeps_it',
                replace_once(source, '        print(cloud_init_refusal_json(error),file=sys.stderr)\n        raise SystemExit(78)',
                    '        print(cloud_init_refusal_json(error),file=sys.stderr)\n        raise SystemExit(0)')),
            'switch-root-exit-zero': ('test_readonly_switch_root_refusal_omits_journal_but_install_keeps_it',
                replace_once(source, '    print(cloud_init_refusal_json(error),file=sys.stderr)\n    raise SystemExit(78)',
                    '    print(cloud_init_refusal_json(error),file=sys.stderr)\n    raise SystemExit(0)')),
        }
        # Two final-gate variants are one review group; the two remaining
        # groups (docs order and old detail) are exercised below.
        self.assertEqual(len(cases), 10)
        for name, (method, changed) in cases.items():
            with self.subTest(mutation=name):
                self.assertTrue(evaluate(source, method).wasSuccessful(), 'baseline witness must pass')
                self.assertFalse(evaluate(changed, method).wasSuccessful(), 'mutation escaped preflight')

    def test_reversed_documentation_order_is_red(self):
        source = (ROOT / 'install.sh').read_text()
        text = (ROOT / 'docs/users/linux/install.md').read_text()
        lines = text.splitlines(keepends=True)
        first = next(i for i, line in enumerate(lines) if 'client --assess-only --bundle' in line)
        second = next(i for i, line in enumerate(lines) if 'sudo aegis-client device redeem ' in line)
        lines[first], lines[second] = lines[second], lines[first]
        changed = ''.join(lines)
        class Tree:
            def __truediv__(self, name):
                if name == 'docs/users/linux/install.md':
                    return types.SimpleNamespace(read_text=lambda: changed)
                return ROOT / name
        method = 'test_guide_assesses_before_identity_and_redeem_and_documents_recovery'
        self.assertTrue(evaluate(source, method).wasSuccessful())
        with mock.patch.object(MAIN, 'ROOT', Tree()):
            self.assertFalse(evaluate(source, method).wasSuccessful())

    def test_old_cloud_detail_is_red(self):
        path = ROOT / 'scripts/lib/aegis_initrd_policy.py'
        source = path.read_text()
        changed = replace_once(source, 'network_required: cloud-init present without disable marker: ',
                               'network_required: cloud-init active: ')
        module = types.ModuleType('aegis_initrd_policy')
        module.__file__ = str(path)
        with mock.patch.object(sys, 'path', [str(path.parent), *sys.path]), \
                mock.patch.dict(sys.modules, {'aegis_initrd_policy': module}):
            exec(compile(changed, '<inert-old-detail-policy>', 'exec'), module.__dict__)
            result = evaluate((ROOT / 'install.sh').read_text(),
                              'test_disabled_by_generator_still_refuses_without_claiming_activity')
        self.assertFalse(result.wasSuccessful())


if __name__ == '__main__':
    unittest.main()
