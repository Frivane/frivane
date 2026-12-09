#!/usr/bin/env python3
"""Host-only controls; no guest, cloud-init command or routing mutation."""
import ast
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('hosted', HERE / 'run-hosted-guest-r10.py')
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)


class Ready(unittest.TestCase):
    def check(self, code, output):
        return h.cloud_init_done(subprocess.CompletedProcess([], code, output, b''))

    def test_done_accepts_only_documented_zero_or_recoverable(self):
        for code in (0, 2):
            self.assertTrue(self.check(code, b'status: done\n'))

    def test_errors_running_duplicate_and_missing_status_never_admit(self):
        for code, output in ((1, b'status: done\n'), (255, b'status: done\n'),
                             (0, b'status: running\n'), (2, b'status: degraded\n'),
                             (0, b'status: error\n'), (0, b''),
                             (0, b'status: done\nstatus: running\n')):
            with self.subTest(code=code, output=output):
                self.assertFalse(self.check(code, output))


class Wiring(unittest.TestCase):
    def test_generated_guard_is_valid_python(self):
        compile(h.cloud_profile_guard('a' * 40), 'cloud-profile-guard.py', 'exec')

    def test_source_bootstrap_is_exclusive_source_bound_and_has_no_marker_edit(self):
        script = h.guest_source_bootstrap('a' * 40, 'b' * 64, 'c' * 64)
        parsed = subprocess.run(['bash', '-n'], input=script, capture_output=True)
        self.assertEqual(parsed.returncode, 0, parsed.stderr)
        for token in (b'sha256sum -c', b'source-verify.py', b'git status --porcelain',
                      b'test ! -e /home/ubuntu/aegis', b'test ! -L /home/ubuntu/aegis'):
            self.assertIn(token, script)
        self.assertNotIn(b'cloud-init.disabled', script)
        self.assertNotIn(b'systemctl mask', script)

    def test_worker_requires_same_boot_profile_before_setup_and_product_preflight(self):
        script = h.guest_worker('123', '1', 'a' * 40, 'b' * 64, 'c' * 64, 'd' * 64)
        self.assertEqual(subprocess.run(['bash', '-n'], input=script,
                                       capture_output=True).returncode, 0)
        self.assertEqual(script.count(b'/usr/bin/python3 -I -B /home/ubuntu/cloud-profile-guard.py'), 2)
        first = script.index(b'/home/ubuntu/cloud-profile-guard.py')
        last = script.rindex(b'/home/ubuntu/cloud-profile-guard.py')
        self.assertLess(first, script.index(b'apt-get update'))
        self.assertLess(last, script.index(b'run-lane-r10.py preflight'))
        self.assertNotIn(b'tar -C /home/ubuntu/aegis -xf', script)

    def test_main_prepares_source_and_cloud_profile_before_worker(self):
        tree = ast.parse((HERE / 'run-hosted-guest-r10.py').read_text())
        main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'main')
        calls = [(n.lineno, n.func.id) for n in ast.walk(main)
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)]
        profile = [line for line, name in calls if name == 'run_cloud_profile']
        self.assertEqual(len(profile), 1)
        source = (HERE / 'run-hosted-guest-r10.py').read_text().splitlines()
        worker = [i + 1 for i, line in enumerate(source)
                  if 'sudo systemd-run --no-block --unit=aegis-auto-ci-r10.service' in line]
        self.assertEqual(len(worker), 1)
        self.assertLess(profile[0], worker[0])


class ProfileProtocol(unittest.TestCase):
    before = '11111111-1111-4111-8111-111111111111'
    after = '22222222-2222-4222-8222-222222222222'

    def receipt(self, phase, **fields):
        module = h.marker_profile()
        return {'schema': module.GUEST_SCHEMA, 'phase': phase,
                'step_sha256': h.sha(module.GUEST_STEP), 'release_acceptance': False,
                **fields}

    def fixtures(self):
        identity = {'boot_id': self.before, 'machine_id': 'a' * 32,
                    'root_filesystem': {'source': '/dev/vda1', 'fstype': 'ext4', 'uuid': 'u'},
                    'host_public_keys': {'host.pub': 'ssh-ed25519 ' + 'A' * 32},
                    'journal_boot_ids': [self.before.replace('-', '')]}
        marker = {'ino': 42, 'ctime_ns': 1}
        a = self.receipt('phase-a', status='marker_created_reboot_pending',
                         identity=identity, marker=marker, profile='reviewed')
        b = self.receipt('phase-b', status='reboot_requested', boot_id=self.before, marker=copy.deepcopy(marker))
        after = {**identity, 'boot_id': self.after,
                 'journal_boot_ids': [self.before.replace('-', ''), self.after.replace('-', '')]}
        attest = self.receipt('attest', status='attested_disabled_by_marker', identity=after,
                              marker=copy.deepcopy(marker), profile='reviewed',
                              verify_cloud_init_boot='disabled_proved', detector={'class': 'local_provable'})
        return a, b, attest

    def execute(self, *, mutate=None, phase_b_code=255, boot=None):
        a, b, attest = self.fixtures()
        if mutate:
            mutate(a, b, attest)
        responses = [subprocess.CompletedProcess([], 0, json.dumps(a).encode() + b'\n', b''),
                     subprocess.CompletedProcess([], phase_b_code, json.dumps(b).encode() + b'\n', b''),
                     subprocess.CompletedProcess([], 0, (boot or self.after).encode() + b'\n', b''),
                     subprocess.CompletedProcess([], 0, json.dumps(attest).encode() + b'\n', b''),
                     subprocess.CompletedProcess([], 0, b'', b'')]
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            process = mock.Mock()
            process.poll.return_value = None
            with mock.patch.object(h, 'run', side_effect=responses) as run:
                result = h.run_cloud_profile(work, ['ssh', 'pinned-guest'], process,
                                             h.time.monotonic() + 2000, 'a' * 40,
                                             'ssh-ed25519 ' + 'A' * 32)
            return result, run.call_args_list

    def test_actual_shared_guest_protocol_and_changed_boot_pass(self):
        record, calls = self.execute()
        self.assertEqual(record['status'], 'attested_disabled_by_marker')
        self.assertEqual(record['before_boot_id'], self.before)
        self.assertEqual(record['after_boot_id'], self.after)
        self.assertEqual(len(calls), 5)
        self.assertNotIn('accept-new', str(h.ssh_args(Path('/private'), 2222, Path('/key'))))
        self.assertIn('StrictHostKeyChecking=yes', h.ssh_args(Path('/private'), 2222, Path('/key')))

    def test_zero_return_from_reboot_also_needs_exact_receipt_and_changed_boot(self):
        record, _ = self.execute(phase_b_code=0)
        self.assertEqual(record['after_boot_id'], self.after)

    def test_foreign_host_key_before_mutation_refuses(self):
        with self.assertRaisesRegex(RuntimeError, 'hosted_cloud_profile_refused'):
            self.execute(mutate=lambda a, b, c: a['identity']['host_public_keys'].clear())

    def test_unchanged_boot_never_reaches_attestation(self):
        with self.assertRaisesRegex(RuntimeError, 'hosted_cloud_profile_refused'):
            self.execute(boot=self.before)

    def test_reboot_error_with_receipt_is_not_success(self):
        with self.assertRaisesRegex(RuntimeError, 'hosted_cloud_profile_refused'):
            self.execute(phase_b_code=1)

    def test_identity_marker_and_product_refusals_do_not_pass(self):
        mutations = [lambda a, b, c: c['marker'].update(ino=43),
                     lambda a, b, c: c['identity'].update(machine_id='b' * 32),
                     lambda a, b, c: c['identity'].update(journal_boot_ids=[]),
                     lambda a, b, c: c['identity'].update(boot_id=self.before),
                     lambda a, b, c: c.update(verify_cloud_init_boot='absent'),
                     lambda a, b, c: c.update(profile='changed'),
                     lambda a, b, c: c['detector'].update(**{'class': 'unknown'}),
                     lambda a, b, c: c.update(step_sha256='0' * 64)]
        for mutate in mutations:
            with self.subTest(mutation=mutate), self.assertRaisesRegex(
                    RuntimeError, 'hosted_cloud_profile_refused'):
                self.execute(mutate=mutate)

    def test_dead_guest_and_exhausted_watchdog_budget_refuse_before_ssh(self):
        with tempfile.TemporaryDirectory() as directory:
            for alive, budget in ((False, 2000), (True, 100)):
                process = mock.Mock()
                process.poll.return_value = None if alive else 1
                with mock.patch.object(h, 'run') as run, self.assertRaisesRegex(
                        RuntimeError, 'hosted_cloud_profile_refused'):
                    h.run_cloud_profile(Path(directory), ['ssh'], process,
                                        h.time.monotonic() + budget, 'a' * 40, 'host key')
                run.assert_not_called()


@unittest.skipUnless(os.geteuid() == 0, 'root-owned record controls execute in Linux container')
class RootRecordGuard(unittest.TestCase):
    def test_real_guard_opens_private_record_and_refuses_drift_before_attest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); os.chmod(root, 0o700)
            step = root / 'step.py'
            step.write_text("def main(args):\n    assert args[0]=='attest'\n    print('ATTEST_CALLED')\n")
            boot = root / 'boot'; boot.write_text(ProfileProtocol.after)
            (root / 'install.sh').write_text('fixture source')
            module = SimpleNamespace(GUEST_STEP=step, BOUND_FILES=('install.sh',))
            with mock.patch.object(h, 'marker_profile', return_value=module), mock.patch.object(h, 'ROOT', root):
                code = h.cloud_profile_guard('a' * 40)
            record = root / 'cloud-profile.json'
            replacements = {h.GUEST_ROOT + '/cloud-profile.json': str(record),
                            '/proc/sys/kernel/random/boot_id': str(boot),
                            '/home/ubuntu/aegis/scripts/qa/auto-native/cloud-init-marker-guest-r21.py': str(step)}
            class Paths(ast.NodeTransformer):
                def visit_Constant(self, node):
                    if isinstance(node.value, str) and node.value in replacements:
                        return ast.copy_location(ast.Constant(replacements[node.value]), node)
                    return node
            program = ast.unparse(Paths().visit(ast.parse(code)))
            expected = {'install.sh': h.sha(root / 'install.sh')}
            original = {'schema': 'aegis_hosted_cloud_profile_v1', 'head': 'a' * 40,
                        'guest_image_sha256': h.IMAGE_SHA256, 'status': 'attested_disabled_by_marker',
                        'release_acceptance': False, 'before_boot_id': ProfileProtocol.before,
                        'after_boot_id': ProfileProtocol.after, 'marker_ino': 42,
                        'guest_step_sha256': h.sha(step),
                        'arguments': {'checkout': '/home/ubuntu/aegis', 'expected_files': expected,
                                      'before_boot_id': ProfileProtocol.before, 'marker_ino': 42}}
            mutations = [None, lambda r: r.update(head='b' * 40),
                         lambda r: r.update(after_boot_id=ProfileProtocol.before),
                         lambda r: r.update(guest_step_sha256='0' * 64),
                         lambda r: r.update(status='pending'),
                         lambda r: r.update(release_acceptance=True),
                         lambda r: r['arguments'].update(marker_ino=43),
                         lambda r: r['arguments'].update(expected_files={})]
            for change in mutations:
                data = copy.deepcopy(original)
                if change: change(data)
                record.write_text(json.dumps(data)); record.chmod(0o600)
                # Reading the record may update atime on the real guest's
                # ext4; that is not a content/ownership race.
                os.utime(record, ns=(1, record.stat().st_mtime_ns))
                result = subprocess.run(['python3', '-I', '-B', '-c', program], capture_output=True)
                self.assertEqual(result.returncode == 0, change is None, result.stderr.decode())
                self.assertEqual(b'ATTEST_CALLED' in result.stdout, change is None)
            record.write_text(json.dumps(original)); record.chmod(0o644)
            self.assertNotEqual(subprocess.run(['python3', '-I', '-B', '-c', program],
                                              capture_output=True).returncode, 0)


if __name__ == '__main__':
    unittest.main()
