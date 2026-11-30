#!/usr/bin/env python3
"""Rootless unit text, not effective systemd/UID/storage migration acceptance."""
import importlib.util
from pathlib import Path
import unittest
import subprocess
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


class AuthorityIsolation(unittest.TestCase):
    def test_actual_storage_custody_clause_blocks_a_chown_only_uid_switch(self):
        text = (ROOT / 'aegis-core/src/secure_channel/registry_storage.rs').read_text()
        start = text.index('        let service_group = metadata.uid() == 0')
        clause = text[start:text.index('    }\n    Ok((file, metadata))',start)]
        fixture = '''use std::io;
struct M { owner:u32, group:u32, mode:u32 }
impl M { fn uid(&self)->u32{self.owner} fn gid(&self)->u32{self.group}
fn mode(&self)->u32{self.mode} fn nlink(&self)->u64{1} }
fn check(metadata:M)->io::Result<()> { let uid=1001; let gid=1001;
''' + clause + '''Ok(()) }
#[test] fn pinned_reader_cannot_adopt_an_unconfigured_authority_writer() {
assert!(check(M{owner:1002,group:1001,mode:0o640}).is_err());
assert!(check(M{owner:0,group:1001,mode:0o640}).is_ok());
assert!(check(M{owner:1001,group:1001,mode:0o600}).is_ok()); }
'''
        with tempfile.TemporaryDirectory(prefix='authority-custody-clause-') as directory:
            source = Path(directory) / 'owner.rs'; source.write_text(fixture)
            binary = str(Path(directory) / 'tests')
            built = subprocess.run(['rustc','--edition=2021','--test',str(source),'-o',binary],capture_output=True)
            self.assertEqual(built.returncode,0,built.stderr.decode())
            self.assertEqual(subprocess.run([binary],capture_output=True).returncode,0)

    def test_issuer_network_and_refresh_sandbox_come_from_rust_plan(self):
        plan = (ROOT / 'aegis-server/src/same_tuple.rs').read_text()
        for marker in ['IPAddressDeny=any', 'IPAddressAllow=localhost', 'PrivateNetwork=true']:
            with self.subTest(marker=marker):
                self.assertTrue(marker in plan, 'Rust plan omits authority/refresh network boundary')

    def test_rendered_units_use_plan_without_claiming_a_fake_uid_migration(self):
        spec = importlib.util.spec_from_file_location('authority_isolation', ROOT / 'aegis-provision/installer/install-own-server.py')
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        units = {}
        import inspect
        kwargs = {'authority_sandbox': 'IPAddressDeny=any\nIPAddressAllow=localhost\n',
                  'refresh_sandbox': 'PrivateNetwork=true\n'} if 'authority_sandbox' in inspect.signature(module.write_units).parameters else {}
        with patch.object(module, 'unit', side_effect=lambda name, text: units.update({name:text})), patch.object(module, 'run'):
            module.write_units(443,9445,False,**kwargs)
        issuer = units['aegis-own-authority.service']
        refresh = units['aegis-own-registry-refresh.service']
        self.assertTrue('IPAddressDeny=any' in issuer and 'IPAddressAllow=localhost' in issuer,
                        'fresh issuer still has ambient public network reachability')
        self.assertTrue('PrivateNetwork=true' in refresh, 'offline refresh still has a network namespace')
        self.assertIn('User=root', issuer) # Explicit blocker, not an unsafe chown-only switch.


if __name__ == '__main__':
    unittest.main()
