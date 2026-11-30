#!/usr/bin/env python3
"""Повтор после первого отказа обязан обнаруживаться поведенческими договорами."""
from pathlib import Path
import os
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


def repeated_call(source, function, helper):
    start = source.index(function + '() {')
    command = re.search(
        r'(?:/usr/bin/timeout --signal=KILL (?:60s|"\$\{BLOCK_CALL_SECONDS\}s") )?'
        r'/usr/bin/systemd-run --wait --collect --pipe \\\n'
        r'.*?-- /bin/bash "' + re.escape(helper) + r'" block',
        source[start:], re.S).group()
    # The second executor would succeed in the new first-refusal scenarios.
    return source[:start] + source[start:].replace(command, command + ' || ' + command, 1)


def run_contract(source, contract):
    """Use the same contract bytes with a disposable mutated installer."""
    with tempfile.TemporaryDirectory(prefix='guard-refusal-') as directory:
        tree = Path(directory)
        scripts = tree / 'scripts'
        scripts.mkdir()
        (tree / 'install.sh').write_text(source)
        (scripts / contract).write_bytes((ROOT / 'scripts' / contract).read_bytes())
        for name in ('tests', 'lib'):
            (scripts / name).symlink_to(ROOT / 'scripts' / name, target_is_directory=True)
        return subprocess.run(
            ['bash', str(scripts / contract)], env=dict(os.environ),
            capture_output=True, text=True, timeout=60)


class FirstRefusalMutationTests(unittest.TestCase):
    def check_retry(self, function, helper, contract):
        original = (ROOT / 'install.sh').read_text()
        baseline = run_contract(original, contract)
        self.assertEqual(baseline.returncode, 0,
                         'Unmodified contract failed: ' + baseline.stdout + baseline.stderr)
        result = run_contract(repeated_call(original, function, helper), contract)
        self.assertNotEqual(result.returncode, 0,
                            'Договор пропустил повтор после первого отказа исполнителя')
        self.assertIn('executor-first-refusal', result.stdout + result.stderr)

    def test_candidate_retry_is_detected(self):
        self.check_retry('activate_device_full_wide_capture', '$guard',
                         'test-device-full-wide-arm-contract.sh')

    def test_retained_guard_retry_is_detected(self):
        self.check_retry('install_device_full_wide_role',
                         '$helper_dir/aegis-device-egress-guard.sh',
                         'test-device-full-wide-dispatch-contract.sh')


if __name__ == '__main__':
    unittest.main(verbosity=2)
