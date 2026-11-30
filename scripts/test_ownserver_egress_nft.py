#!/usr/bin/env python3
"""Actual pure Rust nft renderer tests, NOT nft syntax/kernel validation."""
from pathlib import Path
import json
import subprocess
import tempfile
import unittest
import importlib.util
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


class EgressNft(unittest.TestCase):
    def test_missing_nft_does_not_run_package_maintainers_over_an_existing_firewall(self):
        path = ROOT / 'aegis-provision/installer/install-own-server.py'
        spec = importlib.util.spec_from_file_location('nft_prerequisite_fixture', path)
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        calls = []
        def process(command, **_kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(command, 1, b'', b'fixture package refusal')
        with patch.object(module, 'which', side_effect=lambda name: name in ('iptables', 'apt-get')), \
             patch.object(module, 'progress'), patch.object(module.subprocess, 'run', side_effect=process):
            with self.assertRaises(module.Fail):
                module.ensure_firewall(False)
        self.assertTrue(not calls, 'package maintainer/service scripts could flush an existing host firewall')

    def test_all_owned_boot_loaders_reapply_the_guard(self):
        path = ROOT / 'aegis-provision/installer/install-own-server.py'
        spec = importlib.util.spec_from_file_location('egress_fixture', path)
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        with patch.object(module.shutil, 'which', side_effect=lambda name: '/usr/sbin/' + name):
            texts = [module.ufw_boot_text(), module.nft_boot_text('/usr/sbin/nft', Path('/owned/firewall.nft')),
                     module.iptables_restore_text([22, 443])]
        for text in texts:
            self.assertTrue('installer-egress --config' in text, 'owned boot path omits UID egress enforcement')
            self.assertNotIn('--record-install', text, 'boot helper would write into read-only /etc')
        self.assertEqual(module.EGRESS_TABLE, 'aegis_own_egress')

    def test_ufw_distro_reload_hook_is_egress_only_not_a_recursive_ingress_reload(self):
        path = ROOT / 'aegis-provision/installer/install-own-server.py'
        spec = importlib.util.spec_from_file_location('egress_reload_fixture', path)
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        with patch.object(module, 'unit'), patch.object(module, 'run'), patch.object(module, 'install_distro_dropins') as dropins:
            module.install_firewall_unit('/bin/sh /owned/firewall.ufw', dropins=False)
        command = dropins.call_args.args[0]
        self.assertIn('installer-egress --config', command)
        self.assertNotIn('firewall.ufw', command)
        self.assertNotIn('ufw reload', command)

    def test_actual_renderer_and_shared_address_tables(self):
        with tempfile.TemporaryDirectory(prefix='own-egress-render-') as directory:
            source = Path(directory) / 'owner.rs'
            source.write_text('\n'.join('#[path=' + json.dumps(str(ROOT / path)) + '] mod ' + name + ';'
                for name, path in [('egress_addresses', 'aegis-server/src/egress_addresses.rs'),
                                   ('egress_nft', 'aegis-server/src/egress_nft.rs')]))
            binary = str(Path(directory) / 'owner-tests')
            built = subprocess.run(['rustc', '--edition=2021', '--test', str(source), '-o', binary], capture_output=True)
            self.assertEqual(built.returncode, 0, built.stderr.decode())
            result = subprocess.run([binary], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stdout.decode() + result.stderr.decode())


if __name__ == '__main__':
    unittest.main()
