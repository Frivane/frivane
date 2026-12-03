#!/usr/bin/env python3
"""Inert admission fixtures: no root, real host probes, invitations or compiler.

Execute the actual shell dispatch/shared assessment with fixture actors. Only
the existing prepare-prefix root check is mapped to the test UID. This is not
qualification of a Linux host, installed nft matcher, or root filesystem trust.
"""
import ast
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
INSTALL = ROOT / 'install.sh'
SPEC = importlib.util.spec_from_file_location(
    'installer_preflight_observer', Path(__file__).with_name('installer_preflight_observer.py'))
OBSERVER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(OBSERVER)


def function(source, name):
    found = re.search(r'^' + name + r'\(\) \{\n.*?^\}', source, re.M | re.S)
    if not found:
        raise AssertionError('missing installer function: ' + name)
    return found[0]


def dispatch(source):
    marker = '# Read-only device assessment; never an installation receipt.\n'
    if marker not in source:
        raise AssertionError('missing read-only assessment dispatcher')
    return source.split(marker, 1)[1].split('\n# Normal installation/recovery dispatch.', 1)[0]


class InstallerPreflight(unittest.TestCase):
    def setUp(self):
        self.source = INSTALL.read_text()

    def shell(self, phase='preflight', boot_status=0, normal=False, vm_status=0):
        with tempfile.TemporaryDirectory(prefix='installer-preflight-') as temporary:
            root = Path(temporary)
            stubs = '''
ROOT=/fixture/release
ROLE=client SOURCE_LAYOUT=0 ASSESS_DEVICE_ONLY=1
BUNDLE_PATH=/fixture/public DEVICE_ID=fixture-id DEVICE_IDENTITY_DIR=''
DEVICE_CERTIFICATE='' DEVICE_INVITATION_FILE="$FIXTURE_INVITATION" BUNDLE_INSECURE=0
AUTO_DEVICE_V2_REQUESTED=0 FORCE=1 RESUME_ENROLLED_RESIDUE=0
PREFIX=/usr/local SYSTEMD_DIR=/etc/systemd/system ENV_DIR=/etc/default
PREFLIGHT_CLIENT_BINARY=fixture_client
DEVICE_PUBLIC_BUNDLE=/fixture/public DEVICE_BUNDLE_SCHEMA=aegis_device_bundle_v3
PHASE=preflight
install_binary() { [[ "$4" == preflight ]] || exit 91; }
resolve_device_bundle_policy() { DEVICE_PRODUCT_MODE=full-wide-tun; DEVICE_ONLINE=1; }
device_relay_geneva_absent() { :; }
device_relay_geneva_preflight() { :; }
device_preflight_online_public_bundle() { :; }
device_absolute_path() { printf '%s' "$1"; }
device_service_identity_path() { :; }
device_online_identity_path() { :; }
systemd_activation_requested() { :; }
ensure_dir() { printf 'mutation' > "$FIXTURE_MUTATION"; }
detect_os_kind() { printf linux; }
fixture_client() {
  if [[ "$*" == vm-assess ]]; then return "$VM_STATUS"; fi
  [[ "$*" == 'device bundle-inspect --bundle-dir /fixture/public --json' ]] || exit 92
  printf '{}'
}
device_verify_initramfs() {
  if [[ "$PHASE" == install || "$BOOT_STATUS" != 0 ]]; then
    printf '{"schema":"aegis_install_refusal_v1","code":"cloud_init_early_network_unverified"}\\n' >&2
    return "$BOOT_STATUS"
  fi
  printf '{"initramfs_network":"absent_verified"}'
}
device_assess_guard_host() { cat >/dev/null; printf 'fixture assessment'; }
'''
            core = function(self.source, 'device_assess_full_wide_host')
            if normal is True:
                # Execute the real pre-identity prefix, not a copy of its checks.
                prefix = function(self.source, 'prepare_device_bundle').split('  local identity_phase=', 1)[0]
                prefix = prefix.replace('${EUID} -eq 0', '${EUID} -eq ' + str(os.getuid()))
                prefix += '  printf "identity_would_begin\\n"\n}\n'
                program = stubs + core + '\n' + prefix + '\nPHASE=install\nASSESS_DEVICE_ONLY=0\nprepare_device_bundle /etc/aegis/client /var/lib/aegis-client upgrade\n'
            elif normal == 'final':
                prefix = function(self.source, 'install_device_full_wide_role').split(
                    '  install_atomic_write "$metadata/device-assessment.conf"', 1)[0]
                prefix = prefix.replace('${EUID} -eq 0', '${EUID} -eq ' + str(os.getuid()))
                prefix += '  printf "state_mutation_would_begin\\n"\n}\n'
                program = stubs + core + '\n' + prefix + '\nPHASE=install\nASSESS_DEVICE_ONLY=0\ninstall_device_full_wide_role /usr/local /etc/aegis/client /var/lib/aegis-client /var/log/aegis-client /dev/null upgrade 0\n'
            else:
                program = stubs + core + '\n' + dispatch(self.source)
            return OBSERVER.run_observed(self, root, 'set -euo pipefail\n' + program,
                env={'BOOT_STATUS': str(boot_status), 'VM_STATUS': str(vm_status), 'FIXTURE_MUTATION': str(root / 'changed-state')})

    def test_readonly_refusal_preserves_typed_code_exit_and_needs_no_invitation(self):
        for status in (75, 78):
            with self.subTest(status=status):
                result = self.shell(boot_status=status)
                self.assertEqual(result.returncode, status)
                self.assertEqual(json.loads(result.stderr)['code'], 'cloud_init_early_network_unverified')
                self.assertNotIn('assessment succeeded', result.stdout)

    def test_success_is_not_permission_to_skip_install_time_assessment(self):
        self.assertEqual(self.shell().returncode, 0)
        result = self.shell(boot_status=78, normal=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('identity_would_begin', result.stdout)
        self.assertIn('cloud_init_early_network_unverified', result.stderr)
        prefix = function(self.source, 'prepare_device_bundle').split('  local identity_phase=', 1)[0]
        self.assertNotIn('ASSESS_DEVICE_ONLY', prefix)

    def test_vm_refusal_stops_all_assessment_phases(self):
        for normal in (False, True, 'final'):
            with self.subTest(normal=normal):
                result = self.shell(normal=normal, vm_status=78)
                self.assertEqual(result.returncode, 1 if normal else 78)
                self.assertNotIn('would_begin', result.stdout)
                self.assertNotIn('cloud_init_early_network_unverified', result.stderr)

    def test_final_assessment_is_mandatory_before_state_publication(self):
        self.assertEqual(self.shell().returncode, 0)
        result = self.shell(boot_status=78, normal='final')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('cloud_init_early_network_unverified', result.stderr)
        self.assertNotIn('state_mutation_would_begin', result.stdout)

    def test_cli_refuses_source_build_and_extra_identity_options_before_cargo(self):
        self.assertTrue('--assess-only)' in self.source, 'missing assessment option')
        guard = self.source.index('# Assessment accepts only the documented public, prebuilt input.')
        self.assertLess(guard, self.source.index('prepare_resume_install_root ||'))
        self.assertLess(guard, self.source.index('"cargo", "metadata"'))
        for extra in ([], ['--device-invitation-file', '<invitation-probe>']):
            with tempfile.TemporaryDirectory(prefix='preflight-cli-') as directory:
                result = OBSERVER.run_observed(self, Path(directory), self.source,
                    arguments=['client', '--assess-only', '--bundle', '/fixture/public',
                               '--profile', 'full-wide-tun', *extra])
            self.assertEqual(result.returncode, 2)
            self.assertNotIn('cargo metadata', result.stdout + result.stderr)

    def boot_refusal(self, *, switch_root=False):
        shell = function(self.source, 'device_verify_initramfs')
        program = shell.split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
        full = ast.parse(program)
        parsed = ast.parse(program.split("need(not pathlib.Path('/sys/firmware/ibft')", 1)[0])
        if switch_root:
            branch = next(n for n in full.body if isinstance(n, ast.If)
                          and ast.unparse(n.test) == "cloud_state in ('disabled_proved', 'inert_pending')")
            parsed.body.append(branch)
        trusted = next(n for n in parsed.body if isinstance(n, ast.FunctionDef) and n.name == 'trusted')
        trusted.body = ast.parse('return pathlib.Path(path)').body
        parsed = ast.fix_missing_locations(parsed)
        events = []
        module = types.ModuleType('aegis_initrd_policy')
        class Refused(ValueError):
            def __init__(self, code, detail='fixture'):
                self.code = code
                super().__init__(detail)
        module.CloudInitRefusal = Refused
        module.CLOUD_INIT_SWITCH_ROOT = 'cloud_init_switch_root_unverified'
        module.verify_cloud_init_boot = (lambda *_, **kwargs: 'disabled_proved') if switch_root else (
            lambda *_, **kwargs: (_ for _ in ()).throw(Refused('cloud_init_early_network_unverified')))
        module.cloud_init_refusal_json = lambda error: json.dumps({'code': error.code})
        module.journal_cloud_init_refusal = lambda *_: events.append('journal')
        for mode, expected in [('1', []), ('0', ['journal'])]:
            events.clear()
            with mock.patch.dict(sys.modules, {'aegis_initrd_policy': module}), \
                    mock.patch.object(sys, 'argv', ['probe', '', '', '/fixture/lib', mode]), \
                    mock.patch.object(sys, 'path', sys.path.copy()), \
                    mock.patch('signal.signal'), mock.patch('signal.alarm'), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                exec(compile(parsed, '<inert-installer-boot-prefix>', 'exec'), {})
            self.assertEqual(error.exception.code, 78)
            self.assertEqual(events, expected)

    def test_readonly_boot_refusal_omits_journal_but_install_keeps_it(self):
        self.boot_refusal()

    def test_readonly_switch_root_refusal_omits_journal_but_install_keeps_it(self):
        self.boot_refusal(switch_root=True)

    def test_all_direct_boot_journal_calls_are_assessment_guarded(self):
        text = function(self.source, 'device_verify_initramfs')
        program = text.split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
        calls = []
        def walk(node, guarded=False):
            guarded |= isinstance(node, ast.If) and ast.unparse(node.test) == "len(sys.argv) < 5 or sys.argv[4] != '1'"
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'journal_cloud_init_refusal':
                calls.append(guarded)
            for child in ast.iter_child_nodes(node):
                walk(child, guarded)
        walk(ast.parse(program))
        self.assertGreaterEqual(len(calls), 2)
        self.assertTrue(all(calls), 'unguarded boot refusal journal')

    def test_readonly_rpm_path_refuses_before_invoking_database_reader(self):
        source = function(self.source, 'device_verify_initramfs')
        program = ('set -euo pipefail\nASSESS_DEVICE_ONLY=1\nROOT=/fixture/release\n'
                   'uname() { printf fixture-kernel; }\n'
                   'python3() { printf "database_reader_would_run\\n"; }\n' +
                   source + '\ndevice_verify_initramfs\n')
        with tempfile.TemporaryDirectory(prefix='preflight-rpm-') as directory:
            result = OBSERVER.run_observed(self, Path(directory), program)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn('database_reader_would_run', result.stdout)

    def test_rpm_readonly_denial_is_rechecked_at_point_of_use(self):
        text = function(self.source, 'device_verify_initramfs')
        program = ast.parse(text.split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0])
        branch = next(n for n in program.body if isinstance(n, ast.If) and ast.unparse(n.test) == 'is_dracut')
        first = branch.body[0]
        self.assertTrue(isinstance(first, ast.If), 'missing point-of-use rpm query guard')
        self.assertEqual(ast.unparse(first.test), "len(sys.argv) > 4 and sys.argv[4] == '1'")
        for mode in ('1', '0'):
            with mock.patch.object(sys, 'argv', ['probe', '', '', '/fixture/lib', mode]), \
                    contextlib.redirect_stderr(io.StringIO()):
                if mode == '1':
                    with self.assertRaises(SystemExit) as error:
                        exec(compile(ast.Module(body=[first], type_ignores=[]), '<rpm-query-guard>', 'exec'), {'sys': sys})
                    self.assertEqual(error.exception.code, 2)
                else:
                    exec(compile(ast.Module(body=[first], type_ignores=[]), '<rpm-query-guard>', 'exec'), {'sys': sys})

    def test_boot_and_root_r21_contracts_share_the_present_detail(self):
        for path in ('scripts/test-device-boot-assessment-contract.sh',
                     'scripts/qa/auto-native/test-cloud-init-marker-profile-r21.py'):
            text = (ROOT / path).read_text()
            self.assertFalse('network_required: cloud-init active: datasource ' in text, path)
            self.assertTrue('network_required: cloud-init present without disable marker: datasource ' in text, path)

    def test_assessment_python_readers_do_not_write_bytecode(self):
        for name in ('device_verify_initramfs', 'device_assess_guard_host',
                     'resolve_device_bundle_policy', 'device_preflight_online_public_bundle'):
            text = function(self.source, name)
            commands = [line for line in text.splitlines() if 'python3 -I ' in line]
            self.assertTrue(commands, name)
            self.assertTrue(all('python3 -I -B ' in line for line in commands), name)
        guard = (ROOT / 'scripts/aegis-device-egress-guard.sh').read_text()
        for tag in ('PY_NM_POLICY', 'PY_NM_VALIDATE'):
            self.assertTrue('python3 -B - "$@" <<\'' + tag + "'" in guard)

    def test_disabled_by_generator_still_refuses_without_claiming_activity(self):
        sys.path.insert(0, str(ROOT / 'scripts/lib'))
        self.addCleanup(sys.path.pop, 0)
        import aegis_initrd_policy as policy
        with tempfile.TemporaryDirectory(prefix='preflight-cloud-state-') as directory:
            root = Path(directory)
            status = root / 'run/cloud-init/status.json'
            status.parent.mkdir(parents=True)
            status.write_text(json.dumps({'v1': {'datasource': None},
                'status': 'disabled', 'boot_status_code': 'disabled-by-generator'}))
            with mock.patch.object(policy, '_cloud_items', return_value={'fixture-unit'}), \
                    mock.patch.object(policy, '_cloud_pid1_units', return_value=[]), \
                    mock.patch.object(policy, '_cloud_graph_inventory', return_value=([], [])), \
                    self.assertRaises(policy.CloudInitRefusal) as error:
                policy.verify_cloud_init_boot({}, root=root, read=lambda p, limit: p.read_bytes())
            self.assertEqual(error.exception.code, policy.CLOUD_INIT_ACTIVE)
            self.assertIn('cloud-init present without disable marker', error.exception.detail)
            self.assertNotIn('cloud-init active', error.exception.detail)

    def test_guide_assesses_before_identity_and_redeem_and_documents_recovery(self):
        text = (ROOT / 'docs/users/linux/install.md').read_text().split(
            '## Enrolled device (invitation)\n', 1)[1]
        self.assertLess(text.index('client --assess-only'), text.index('device prepare'))
        self.assertLess(text.index('client --assess-only'), text.index('device redeem'))
        self.assertIn('do not redeem again', text)
        self.assertIn('without `--invitation-file`', text)
        recovery = (ROOT / 'docs/users/linux/recovery.md').read_text()
        self.assertIn('--assess-only', recovery)
        self.assertIn('disabled by the generator', recovery)


if __name__ == '__main__':
    unittest.main()
