#!/usr/bin/env python3
"""Source wiring and actual std Rust route owner, not Cargo/network acceptance."""
from pathlib import Path
import json
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class Enrollment443(unittest.TestCase):
    def test_fresh_profile_and_generator_bind_a_separate_enrollment_mount(self):
        for name, marker in [('aegis-server/src/own_server_wire.rs', 'enrollment_grpc_path'),
                             ('aegis-provision/src/certificate_names.rs', 'same_tuple::bind'),
                             ('aegis-server/src/own_server_wire_routes.rs', 'same_tuple::transport')]:
            with self.subTest(path=name):
                self.assertTrue(marker in (ROOT / name).read_text(), 'same-tuple wire/profile chain missing')

    def test_all_readers_copy_profile_route_before_carrier_preparation(self):
        for name in ['aegis-client/src/device_bundle_profile_online.rs', 'aegis-client/src/device_bundle_online.rs']:
            with self.subTest(path=name):
                text = (ROOT / name).read_text()
                self.assertTrue('grpc_path: Option<String>' in text, 'metadata route missing')
                self.assertTrue('secure_grpc_path: metadata.grpc_path' in text, 'metadata route is not copied')
        text = (ROOT / 'tools/macos/aegis-network-extension/src/renewal_exchange.rs').read_text()
        self.assertTrue('enrollment_mount::apply' in text, 'Mac renewal route not copied')
        for name in ['aegis-client/src/prepared_outer_tls.rs', 'tools/macos/aegis-network-extension/src/prepared_crypto.rs']:
            with self.subTest(path=name):
                self.assertTrue('enrollment_route::carrier_path' in (ROOT / name).read_text(), 'carrier ignores enrollment route')

    def test_public_dispatch_is_separate_from_cdn_origin_auth(self):
        self.assertTrue('own_enrollment' in (ROOT / 'aegis-server/src/session/grpc.rs').read_text())
        self.assertTrue('own_enrollment' in (ROOT / 'aegis-server/src/session.rs').read_text())

    def test_actual_route_admission_owner(self):
        module = ROOT / 'aegis-core/src/enrollment_route.rs'
        self.assertTrue(module.is_file(), 'shared enrollment route owner missing')
        with tempfile.TemporaryDirectory(prefix='own-enroll-route-') as directory:
            source = Path(directory) / 'owner.rs'
            source.write_text('#[path=' + json.dumps(str(ROOT / 'aegis-core/src/wire_route.rs')) + '] mod wire_route;\n'
                '#[path=' + json.dumps(str(module)) + '] mod enrollment_route;\n')
            binary = str(Path(directory) / 'tests')
            built = subprocess.run(['rustc', '--edition=2021', '--test', str(source), '-o', binary], capture_output=True)
            self.assertEqual(built.returncode, 0, built.stderr.decode())
            ran = subprocess.run([binary], capture_output=True)
            self.assertEqual(ran.returncode, 0, ran.stdout.decode() + ran.stderr.decode())


if __name__ == '__main__':
    unittest.main()
