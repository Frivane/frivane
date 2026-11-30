#!/usr/bin/env python3
"""Source integration ratchets; not packet, systemd or installed acceptance."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


# Own-server lifecycle suites: each runs exactly once in the private CI step
# and once in the rendered public overlay.
class WireContract(unittest.TestCase):
    @unittest.skipUnless(shutil.which('rustc'), 'Rust toolchain required for source contract')
    def test_actual_server_legacy_predicates_with_nonempty_legacy_pools(self):
        source = (ROOT / 'aegis-server/src/config.rs').read_text()
        methods = '\n'.join(re.search(r'    pub fn ' + name + r'\(.*?^    \}', source, re.M | re.S)[0]
                            for name in ('accepts_websocket_path', 'accepts_grpc_path', 'accepted_masque_paths'))
        harness = '''
struct TransportConfig { websocket_path:String, websocket_path_pool:Vec<String>,
grpc_path:String, grpc_path_pool:Vec<String>, masque_path:String,
masque_path_pool:Vec<String>, disable_legacy_paths:bool }
'''
        harness += 'impl TransportConfig {\n' + methods + '\n}\n'
        harness += '''
#[test] fn disable_is_not_just_an_empty_pool_accident() {
 let mut t=TransportConfig { websocket_path:"/socket".into(), websocket_path_pool:vec!["/ws".into()],
 grpc_path:"/rpc.Tunnel/Open".into(),grpc_path_pool:vec!["/grpc.gateway.v1.Proxy/Connect".into()],
 masque_path:"/masque".into(),masque_path_pool:vec!["/old".into()],disable_legacy_paths:true };
 for p in ["/socket","/ws","/rpc.Tunnel/Open","/grpc.gateway.v1.Proxy/Connect"] {
  assert!(!t.accepts_websocket_path(p)); assert!(!t.accepts_grpc_path(p));
 }
 assert_eq!(t.accepted_masque_paths().count(),0);
 t.disable_legacy_paths=false;
 assert!(t.accepts_websocket_path("/socket")); assert!(t.accepts_websocket_path("/ws"));
 assert!(t.accepts_grpc_path("/rpc.Tunnel/Open")); assert_eq!(t.accepted_masque_paths().count(),2);
}
'''
        with tempfile.TemporaryDirectory(prefix='own-wire-predicates-') as directory:
            source_file = Path(directory) / 'owner.rs'
            source_file.write_text(harness)
            binary = str(Path(directory) / 'owner-tests')
            result = subprocess.run(['rustc', '--edition=2021', '--test', str(source_file), '-o', binary], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            result = subprocess.run([binary], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stdout.decode() + result.stderr.decode())


    @unittest.skipUnless(shutil.which('rustc'), 'Rust toolchain required for source contract')
    def test_actual_standard_library_rust_wire_owners(self):
        with tempfile.TemporaryDirectory(prefix='own-wire-units-') as directory:
            for index, name in enumerate(['aegis-core/src/wire_route.rs', 'aegis-server/src/own_server_wire.rs']):
                binary = str(Path(directory) / str(index))
                built = subprocess.run(['rustc', '--edition=2021', '--test', str(ROOT / name), '-o', binary], capture_output=True)
                self.assertEqual(built.returncode, 0, built.stderr.decode())
                tested = subprocess.run([binary], capture_output=True)
                self.assertEqual(tested.returncode, 0, tested.stdout.decode() + tested.stderr.decode())

    def test_secure_path_is_bound_from_installer_through_all_current_readers(self):
        for name in ['aegis-provision/src/certificate_names.rs',
                     'aegis-client/src/device_bundle_profile.rs',
                     'aegis-client/src/prepared_outer_tls.rs',
                     'tools/macos/aegis-network-extension/src/prepared_crypto.rs',
                     'aegis-server/src/session/grpc.rs']:
            with self.subTest(path=name):
                self.assertTrue('secure_grpc_path' in (ROOT / name).read_text(), 'secure mount binding missing')

    def test_legacy_disable_reaches_tcp_h2_and_h3_not_only_the_help_text(self):
        for name in ['aegis-server/src/config.rs', 'aegis-server/src/session.rs',
                     'aegis-server/src/session/quic.rs']:
            with self.subTest(path=name):
                self.assertTrue('disable_legacy_paths' in (ROOT / name).read_text(), 'legacy disable bypass')

    def test_default_policy_cannot_be_strengthened_only_in_documentation(self):
        text = (ROOT / 'aegis-provision/installer/install-own-server.py').read_text()
        self.assertIn('profile = "public_internet"', text)
        self.assertNotIn('profile = "full_vpn_egress"', text)


if __name__ == '__main__':
    unittest.main()
