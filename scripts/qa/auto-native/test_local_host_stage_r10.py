"""Inert local host-stage transport failures; never starts SSH or a VM."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import types
import sys
import tempfile
import unittest
from unittest import mock

MODULE = Path(__file__).with_name('run-local-host-stage-r10.py')
spec = importlib.util.spec_from_file_location('aegis_local_host_stage', MODULE)
subject = importlib.util.module_from_spec(spec)
spec.loader.exec_module(subject)


class HostStageTransportTests(unittest.TestCase):
    def exercise(self, outcome, stopped=True):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ssh = root / 'ssh.config'
            ssh.write_text('inert fixture\n')
            args = ['run-local-host-stage-r10.py', 'native', '--vm', subject.VM,
                    '--source-sha', 'a' * 40, '--run-id', '20261026', '--attempt', '10',
                    '--preflight-receipt', str(root / 'preflight.json'),
                    '--watchdog-receipt', str(root / 'watchdog.json'),
                    '--readiness-receipt', str(root / 'readiness.json'),
                    '--readiness-invocation', str(root / 'invocation.json'),
                    '--log', str(root / 'stage.log'), '--output', str(root / 'stage.json'),
                    '--stopped-output', str(root / 'stopped.json')]
            response = {'signed_stop_requested': True, 'direct_stop_code': 0,
                        'actual_stopped_same_disk': stopped}
            effect = outcome if isinstance(outcome, BaseException) else (lambda *unused, **options: outcome)
            with mock.patch.object(subject, 'admit', return_value=(
                    {'sshConfigFile': str(ssh), 'hostname': 'lima-' + subject.VM}, 'b' * 32)), \
                 mock.patch.object(subject, 'signed_failure_stop', return_value=response) as stop, \
                 mock.patch.object(subject.subprocess, 'run', side_effect=effect), \
                 mock.patch.object(sys, 'argv', args), contextlib.redirect_stdout(io.StringIO()):
                if outcome is not None and isinstance(outcome, subprocess.CompletedProcess) and outcome.returncode == 0:
                    subject.main()
                else:
                    with self.assertRaises(SystemExit) as caught:
                        subject.main()
                    self.assertEqual(caught.exception.code, 1)
            receipt = json.loads((root / 'stage.json').read_text())
            return receipt, stop.call_count

    def test_changed_host_head_refused_before_vm_contact(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = types.SimpleNamespace(vm=subject.VM, source_sha='a' * 40,
                run_id='20261026', attempt='10', log=root / 'stage.log',
                output=root / 'stage.json', stopped_output=root / 'stopped.json')
            responses = [subprocess.CompletedProcess(['git'], 0, stdout=b'b' * 40 + b'\n'),
                         subprocess.CompletedProcess(['git'], 0, stdout=b'')]
            with mock.patch.object(subject.subprocess, 'run', side_effect=responses), \
                 mock.patch.dict(subject.BOUNDARY, {'lima_state': mock.Mock()}) as boundary:
                with self.assertRaisesRegex(RuntimeError, 'clean_exact_host_source_required'):
                    subject.admit(args)
                boundary['lima_state'].assert_not_called()

    def test_remote_command_uses_fd_transport_before_guest_stage(self):
        args = types.SimpleNamespace(mode='native', run_id='20261026', attempt='10',
                                     source_sha='a' * 40)
        remote = subject.remote_command(args, 'b' * 32)
        self.assertIn('run-local-transport-r10.py', remote)
        self.assertNotIn('run-local-preadmission-r10.py', remote)

    def test_client_keepalive_marks_guarded_flow_without_shortening_bound(self):
        seen = []
        timeouts = []
        def record(argv, **options):
            seen.append(list(argv))
            timeouts.append(options.get('timeout'))
            return subprocess.CompletedProcess(argv, 0)
        for mode, bound in subject.BOUNDS.items():
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                ssh = root / 'ssh.config'
                ssh.write_text('inert fixture\n')
                args = ['run-local-host-stage-r10.py', mode, '--vm', subject.VM,
                        '--source-sha', 'a' * 40, '--run-id', '20261026', '--attempt', '10',
                        '--preflight-receipt', str(root / 'preflight.json'),
                        '--watchdog-receipt', str(root / 'watchdog.json'),
                        '--readiness-receipt', str(root / 'readiness.json'),
                        '--readiness-invocation', str(root / 'invocation.json'),
                        '--log', str(root / 'stage.log'), '--output', str(root / 'stage.json'),
                        '--stopped-output', str(root / 'stopped.json')]
                seen.clear()
                timeouts.clear()
                with mock.patch.object(subject, 'admit', return_value=(
                        {'sshConfigFile': str(ssh), 'hostname': 'lima-' + subject.VM}, 'b' * 32)), \
                     mock.patch.object(subject, 'signed_failure_stop') as stop, \
                     mock.patch.object(subject.subprocess, 'run', side_effect=record), \
                     mock.patch.object(sys, 'argv', args), contextlib.redirect_stdout(io.StringIO()):
                    subject.main()
                stop.assert_not_called()
                self.assertEqual(len(seen), 1)
                argv = seen[0]
                options = [argv[i + 1] for i, item in enumerate(argv[:-1]) if item == '-o']
                self.assertIn('ControlMaster=no', options)
                self.assertIn('ControlPath=none', options)
                self.assertIn('ServerAliveInterval=15', options)
                counts = [int(o.split('=', 1)[1]) for o in options
                          if o.startswith('ServerAliveCountMax=')]
                self.assertEqual(len(counts), 1)
                # ssh's own liveness cutoff must exceed the unchanged host bound.
                self.assertGreater(15 * counts[0], bound)
                self.assertEqual(timeouts, [bound])
                self.assertEqual(argv[:3], ['/usr/bin/ssh', '-F', str(ssh)])
                self.assertEqual(argv[-2], 'lima-' + subject.VM)

    def test_timeout_stops_before_return(self):
        receipt, calls = self.exercise(subprocess.TimeoutExpired(['/usr/bin/ssh'], 930))
        self.assertEqual(receipt['reason'], 'ssh_timeout')
        self.assertEqual(receipt['transport_exit_code'], 124)
        self.assertEqual(calls, 1)
        self.assertTrue(receipt['stop']['actual_stopped_same_disk'])

    def test_interrupt_stops_before_return(self):
        receipt, calls = self.exercise(KeyboardInterrupt())
        self.assertEqual(receipt['reason'], 'host_transport_interrupted')
        self.assertEqual(receipt['transport_exit_code'], 125)
        self.assertEqual(calls, 1)

    def test_nonzero_stops_before_return(self):
        receipt, calls = self.exercise(subprocess.CompletedProcess(['/usr/bin/ssh'], 1))
        self.assertEqual(receipt['transport_exit_code'], 1)
        self.assertEqual(calls, 1)

    def test_zero_does_not_stop(self):
        receipt, calls = self.exercise(subprocess.CompletedProcess(['/usr/bin/ssh'], 0))
        self.assertEqual(receipt['transport_exit_code'], 0)
        self.assertIsNone(receipt['stop'])
        self.assertEqual(calls, 0)

    def test_unverified_stopped_disk_remains_failure(self):
        receipt, calls = self.exercise(subprocess.TimeoutExpired(['/usr/bin/ssh'], 930), stopped=False)
        self.assertFalse(receipt['stop']['actual_stopped_same_disk'])
        self.assertEqual(calls, 1)

    def test_signed_request_error_still_forces_direct_stop(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = types.SimpleNamespace(preflight_receipt=root / 'preflight.json',
                watchdog_receipt=root / 'watchdog.json', stopped_output=root / 'stopped.json')
            signed = mock.Mock(side_effect=subprocess.CalledProcessError(1, ['launchctl']))
            with mock.patch.dict(subject.BOUNDARY, {'request_stop': signed,
                                                    'host_stopped': mock.Mock()}), \
                 mock.patch.object(subject.subprocess, 'run', return_value=
                                   subprocess.CompletedProcess(['limactl'], 0)) as direct:
                result = subject.signed_failure_stop(args)
            self.assertFalse(result['signed_stop_requested'])
            self.assertEqual(direct.call_count, 1)

    def test_signed_request_and_direct_stop_precede_stopped_proof(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = types.SimpleNamespace(preflight_receipt=root / 'preflight.json',
                watchdog_receipt=root / 'watchdog.json', stopped_output=root / 'stopped.json')
            signed = mock.Mock()
            proof = mock.Mock()
            with mock.patch.dict(subject.BOUNDARY, {'request_stop': signed,
                                                    'host_stopped': proof}), \
                 mock.patch.object(subject.subprocess, 'run', return_value=
                                   subprocess.CompletedProcess(['limactl'], 0)) as direct:
                result = subject.signed_failure_stop(args)
            self.assertTrue(result['signed_stop_requested'])
            self.assertTrue(result['actual_stopped_same_disk'])
            self.assertEqual(signed.call_count, 1)
            self.assertEqual(proof.call_count, 1)
            self.assertEqual(direct.call_args.args[0][:4],
                             ['/opt/homebrew/bin/limactl', 'stop', '--force', '--tty=false'])


if __name__ == '__main__':
    unittest.main()
