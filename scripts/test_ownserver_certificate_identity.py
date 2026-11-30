#!/usr/bin/env python3
"""Real temporary OpenSSL certificates from the production installer owner.

No root/network/services. Only chown, progress and journal arming are inert.
Keys are temporary and never displayed. This is not an installed TLS probe.
"""
import importlib.util
import base64
import datetime
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from contextlib import ExitStack

ROOT = Path(__file__).resolve().parents[1]


class CertificateIdentity(unittest.TestCase):
    def installer(self):
        path = ROOT / 'aegis-provision/installer/install-own-server.py'
        spec = importlib.util.spec_from_file_location('identity_fixture', path)
        installer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(installer)
        if (ROOT / 'aegis-server/src/own_server_wire.rs').exists():
            directory = tempfile.TemporaryDirectory(prefix='ownserver-wire-rust-')
            self.addCleanup(directory.cleanup)
            source = Path(directory.name) / 'main.rs'
            source.write_text('#[path=' + json.dumps(str(ROOT / 'aegis-server/src/own_server_wire.rs'))
                + '] mod owner; fn main() { let a:Vec<String> = std::env::args().collect();'
                  'let m=owner::init(std::path::Path::new(&a[3]), a[5].parse().unwrap()).unwrap();'
                  'println!("{}",m.public_json()); }')
            binary = Path(directory.name) / 'wire-fixture'
            built = subprocess.run(['rustc', '--edition=2021', str(source), '-o', str(binary)], capture_output=True)
            self.assertEqual(built.returncode, 0, built.stderr.decode())
            installer.BIN = binary
        return installer

    def certificates(self):
        installer = self.installer()
        directory = tempfile.TemporaryDirectory(prefix='ownserver-certs-')
        self.addCleanup(directory.cleanup)
        parent = Path(directory.name).resolve()
        result = []
        self.paths = []
        self.enrollment_paths = []
        for index in range(2):
            etc = parent / str(index)
            etc.mkdir(mode=0o700)
            with patch.object(installer, 'ETC', etc), patch.object(installer.shutil, 'chown'), \
                 patch.object(installer, 'progress'), patch.object(installer, 'arm'):
                names = installer.generate_certs('192.0.2.' + str(index + 1))
            for address, admitted in [('192.0.2.' + str(index + 1), True), ('192.0.2.99', False)]:
                verified = subprocess.run(['openssl', 'verify', '-CAfile', str(etc / 'ca.pem'),
                    '-verify_ip', address, str(etc / 'server.pem')], capture_output=True)
                self.assertEqual(verified.returncode == 0, admitted, 'IP SAN verification changed')
            self.paths.append(json.loads((etc / 'wire.json').read_text())['secure_grpc_path'])
            self.enrollment_paths.append(json.loads((etc / 'wire.json').read_text()).get('enrollment_grpc_path'))
            certificates = []
            for name in ('ca.pem', 'server.pem'):
                text = subprocess.check_output(['openssl', 'x509', '-in', str(etc / name),
                                                '-noout', '-subject', '-serial', '-dates', '-text'], text=True)
                certificates.append(text)
            result.append((names, certificates))
        return result

    def test_subject_and_dns_names_are_per_installation(self):
        first, second = self.certificates()
        for index, (names, certificates) in enumerate((first, second), 1):
            self.assertTrue('aegis-own' not in certificates[0], 'product-wide CA subject remains')
            self.assertIsInstance(names, list, 'generation must return the installed DNS identity to Rust')
            self.assertEqual(names, ['192.0.2.' + str(index)] * 3, 'IP identity must produce no product SNI')
            self.assertNotIn('DNS:', certificates[1])
            self.assertNotIn('.invalid', certificates[1])
            self.assertIn('IP Address:' + names[0], certificates[1])
        self.assertTrue(set(first[0]).isdisjoint(second[0]))
        self.assertNotEqual(first[1][0].split('subject=')[1].splitlines()[0],
                            second[1][0].split('subject=')[1].splitlines()[0])

    def test_ca_and_leaf_serials_are_random_positive_and_distinct(self):
        serials = []
        for _, certificates in self.certificates():
            for text in certificates:
                serial = int(text.split('serial=')[1].splitlines()[0], 16)
                self.assertGreater(serial.bit_length(), 64, 'fixed or low-entropy serial')
                self.assertLessEqual(serial.bit_length(), 159)
                serials.append(serial)
        self.assertEqual(len(set(serials)), 4)

    def test_secure_mounts_are_fresh_not_product_or_legacy_routes(self):
        self.certificates()
        self.assertEqual(len(set(self.paths)), 2)
        for path in self.paths:
            self.assertTrue(25 <= len(path) <= 57)
            self.assertRegex(path, r'^/[A-Za-z0-9_-]+$')
            self.assertNotIn('aegis', path.lower())

    def test_leaf_lifetime_is_not_the_product_wide_824_day_template(self):
        for _, certificates in self.certificates():
            text = certificates[1]
            dates = [datetime.datetime.strptime(text.split(key)[1].splitlines()[0],
                     '%b %d %H:%M:%S %Y %Z') for key in ('notBefore=', 'notAfter=')]
            days = (dates[1] - dates[0]).days
            self.assertTrue(45 <= days <= 200, 'long fixed own-server leaf lifetime remains')

    def test_actual_generated_enrollment_mounts_are_distinct_from_traffic_and_each_other(self):
        self.certificates()
        self.assertTrue(all(isinstance(path,str) for path in self.enrollment_paths), 'missing enrollment mount')
        self.assertEqual(len(set(self.enrollment_paths)),2)
        self.assertTrue(set(self.paths).isdisjoint(self.enrollment_paths))

    def test_update_materials_retains_certificates_and_exact_public_profile(self):
        installer = self.installer()
        with tempfile.TemporaryDirectory(prefix='ownserver-update-') as temporary, ExitStack() as stack:
            root = Path(temporary)
            bundle = root / 'bundle'
            bundle.mkdir()
            old = b' {"legacy":true} \n'
            (bundle / 'bundle.json').write_bytes(old)
            (root / 'ca.pem').write_bytes(b'old-ca')
            (root / 'server.pem').write_bytes(b'old-leaf')
            for name, value in [('ETC', root), ('BUNDLE', bundle), ('STATE', root / 'state')]:
                stack.enter_context(patch.object(installer, name, value))
            for name in ('require_root', 'preflight_firewall', 'ensure_dirs', 'ensure_accounts',
                         'run', 'progress', 'precheck_retained_update'):
                stack.enter_context(patch.object(installer, name))
            install = stack.enter_context(patch.object(installer, 'install_binary'))
            stack.enter_context(patch.object(installer, 'claim_journal', return_value='a' * 32))
            generate = stack.enter_context(patch.object(installer, 'generate_certs', side_effect=AssertionError('update rotated identity')))
            emit = stack.enter_context(patch.object(installer, 'emit'))
            digest = installer.profile_digest([(name, old if name == 'bundle.json' else b'old-ca') for name in installer.MEMBERS])
            installer.materials(root / 'source', 'a' * 64, 'x86_64', '192.0.2.1', 'update', expected_bundle_digest=digest)
            generate.assert_not_called()
            install.assert_called_once()
            output = emit.call_args.args[0]
            self.assertEqual(base64.b64decode(output['profile_b64']), old)
            self.assertEqual((root / 'ca.pem').read_bytes(), b'old-ca')
            self.assertEqual((root / 'server.pem').read_bytes(), b'old-leaf')

    def test_rng_failure_does_not_use_a_fixed_identity(self):
        installer = self.installer()
        with tempfile.TemporaryDirectory(prefix='ownserver-no-entropy-') as temporary:
            with patch.object(installer, 'ETC', Path(temporary).resolve()), patch.object(installer, 'progress'), \
                 patch.dict(installer.os.environ, {'PATH': temporary}):
                with self.assertRaises(installer.Fail):
                    installer.generate_certs('192.0.2.1')
            self.assertFalse((Path(temporary) / 'server.pem').exists())


if __name__ == '__main__':
    unittest.main()
