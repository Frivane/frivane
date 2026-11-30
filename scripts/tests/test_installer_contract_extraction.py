#!/usr/bin/env python3
"""Exercise the actual three contracts on isolated source copies and six mutants.

No checkout edits, compiler, privilege, installed CLI, host probes or network.
Every witness must first pass on the unmodified source. Mutants must fail a
property assertion, not merely fail extraction or Python parsing.
"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
CONTRACTS = {
    'provenance': ('test-client-release-provenance-schema-contract.sh',
                   ('tools/measure/src/public_client_delivery.rs',)),
    'host': ('test-device-host-assessment-contract.sh',
             ('scripts/lib/aegis_auto_guard_policy.py', 'scripts/lib/aegis_auto_native_witness.py')),
    'networkmanager': ('test-device-networkmanager-policy-contract.sh',
                       ('scripts/aegis-device-egress-guard.sh',
                        'scripts/tests/networkmanager/test_nm_owned_config.py',
                        'scripts/tests/networkmanager/test_validator.py')),
}


class ExtractionProperties(unittest.TestCase):
    def execute(self, group, source):
        script, dependencies = CONTRACTS[group]
        with tempfile.TemporaryDirectory(prefix='installer-extraction-') as temporary:
            root = Path(temporary)
            for relative in ('scripts/' + script, *dependencies):
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / relative, target)
            (root / 'install.sh').write_text(source)
            return subprocess.run(['bash', str(root / 'scripts' / script)],
                                  capture_output=True, text=True, timeout=120,
                                  env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})

    def witness(self, group, substitutions):
        source = (ROOT / 'install.sh').read_text()
        baseline = self.execute(group, source)
        self.assertEqual(baseline.returncode, 0, 'unmodified witness failed: ' + baseline.stderr[-1000:])
        for label, old, new in substitutions:
            with self.subTest(mutation=label):
                self.assertEqual(source.count(old), 1, 'mutation anchor not unique')
                result = self.execute(group, source.replace(old, new, 1))
                self.assertNotEqual(result.returncode, 0, 'property mutation escaped: ' + label)
                self.assertIn('AssertionError', result.stderr, 'not a property assertion failure')
                self.assertNotIn('SyntaxError', result.stderr)
                self.assertNotIn('IndexError', result.stderr)

    def test_provenance_role_and_physical_inventory(self):
        self.witness('provenance', (
            ('server-role-admitted', 'if client_only and sys.argv[3] != "client":', 'if False:'),
            ('unexpected-disk-file-admitted', 'if actual_files != set(expected_files) | {"bundle.manifest.json"}:', 'if False:'),
        ))

    def test_host_tun_and_forwarding_prerequisites(self):
        self.witness('host', (
            ('missing-tun-admitted', 'need(pathlib.Path("/dev/net/tun").is_char_device(),"TUN device is unavailable")',
             'need(True,"TUN device is unavailable")'),
            ('forwarding-admitted', 'need(pathlib.Path("/proc/sys/net/ipv4/ip_forward").read_text().strip()=="0","forwarding host is unsupported")',
             'need(True,"forwarding host is unsupported")'),
        ))

    def test_networkmanager_budget_and_descendant_reaping(self):
        self.witness('networkmanager', (
            ('nm-budget-shortened', 'timeout=40 if len(args)==4 and args[0]=="bash" and args[2]=="assess-networkmanager" else 15',
             'timeout=15'),
            ('kill-parent-only', 'try: os.killpg(child.pid,signal.SIGKILL)', 'try: child.kill()'),
        ))


if __name__ == '__main__':
    unittest.main()
