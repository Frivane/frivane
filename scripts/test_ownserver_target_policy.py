#!/usr/bin/env python3
"""Compile actual address-policy owners with rustc, no Cargo/dependencies/network.

The OS interface boundary is an explicit fixture, not a test of libc or DNS.
Full async DNS/dial and live interface enumeration remain Cargo/VM gates.
"""
import argparse
import ast
import json
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT


def item(text, start):
    begin = text.index(start)
    brace = text.index('{', begin)
    depth = 1
    end = brace + 1
    while depth:
        depth += (text[end] == '{') - (text[end] == '}')
        end += 1
    return text[begin:end]


class TargetPolicyOwner(unittest.TestCase):
    def test_actual_rust_policy_with_fixture_interface_inventory(self):
        config = (SOURCE / 'aegis-server/src/config.rs').read_text()
        policy = (SOURCE / 'aegis-server/src/target_policy.rs').read_text()
        pieces = [item(config, x) for x in ('pub enum TargetPolicyProfile',
                  'pub struct TargetPolicyConfig', 'impl Default for TargetPolicyConfig')]
        pieces[0] = '#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n' + pieces[0]
        pieces[1] = '#[derive(Debug, Clone)]\n' + pieces[1]
        pieces = [re.sub(r'^\s*#\[(?:serde|default).*\]\n', '', x, flags=re.M) for x in pieces]
        names = ('pub enum TargetDenyReason', 'impl std::fmt::Display for TargetDenyReason', 'pub fn validate_target')
        if 'fn validate_target_with_inventory(' in policy:
            names += ('fn validate_target_with_inventory', 'pub fn check_startup_inventory', 'fn check_startup_inventory_with')
        owners = '\n'.join(item(policy, x) for x in names)
        addresses = SOURCE / 'aegis-server/src/egress_addresses.rs'
        if addresses.exists():
            owners += '\n#[path=' + json.dumps(str(addresses)) + '] mod egress_addresses;\nuse egress_addresses::is_public_ip;\n'
        else:
            owners += '\n' + '\n'.join(item(policy, x) for x in ('fn is_public_ip', 'fn is_public_ipv4', 'fn cidr4', 'fn is_public_ipv6', 'fn cidr6'))
        owners = owners.replace('pub enum TargetDenyReason', '#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub enum TargetDenyReason')
        tests = (ROOT / 'aegis-server/src/target_policy/own_server_tests.rs').read_text()
        fixture = '''
mod local_targets {
    pub fn interface_addresses() -> std::io::Result<Vec<std::net::IpAddr>> {
        Ok(vec!["8.8.4.4".parse().unwrap(), "2606:4700:4700::1001".parse().unwrap()])
    }
    pub fn is_local_target(ip: std::net::IpAddr) -> std::io::Result<bool> {
        let ip = match ip { std::net::IpAddr::V6(v) => v.to_ipv4_mapped().map(std::net::IpAddr::V4).unwrap_or(ip), _ => ip };
        Ok(ip == "8.8.4.4".parse::<std::net::IpAddr>().unwrap()
            || ip == "2606:4700:4700::1001".parse::<std::net::IpAddr>().unwrap())
    }
}
'''
        text = 'use std::io;\nuse std::net::{IpAddr,Ipv4Addr,Ipv6Addr,SocketAddr};\n' + '\n'.join(pieces) + owners + fixture
        text += '\n#[cfg(test)] mod own_server_tests {\n' + tests + '\n}\n'
        review = ROOT / 'aegis-server/src/target_policy/review_tests.rs'
        if review.exists():
            text += '\n#[cfg(test)] mod review_tests {\n' + review.read_text() + '\n}\n'
        inventory = ROOT / 'aegis-server/src/target_policy/inventory_failure_tests.rs'
        if inventory.exists() and 'fn validate_target_with_inventory(' in policy:
            text += '\n#[cfg(test)] mod inventory_failure_tests {\n' + inventory.read_text() + '\n}\n'
        with tempfile.TemporaryDirectory(prefix='ownserver-rust-policy-') as directory:
            source = Path(directory) / 'policy.rs'
            source.write_text(text)
            binary = Path(directory) / 'policy-tests'
            built = subprocess.run(['rustc', '--edition=2021', '--test', str(source), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            result = subprocess.run([str(binary)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_installer_renders_restrictive_default(self):
        path = SOURCE / 'aegis-provision/installer/install-own-server.py'
        tree = ast.parse(path.read_text())
        function = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'server_toml')
        scope = {'ETC': Path('/fixture'), 'ROOT': Path('/fixture/state'),
                 'QUIC_LOOPBACK': '127.0.0.1:0', 'json': json, 'require_ipv4': lambda x: x}
        exec(compile(ast.Module(body=[function], type_ignores=[]), str(path), 'exec'), scope)
        policy = tomllib.loads(scope['server_toml'](443))['target_policy']
        self.assertEqual(policy['profile'], 'public_internet')
        self.assertFalse(policy.get('allow_local_network', False))
        policy = tomllib.loads(scope['server_toml'](443, None, '8.8.4.4'))['target_policy']
        self.assertEqual(policy['blocked_addresses'], ['8.8.4.4'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-root', type=Path, default=ROOT)
    args, remaining = parser.parse_known_args()
    SOURCE = args.source_root.resolve()
    unittest.main(argv=[__file__, *remaining])
