#!/usr/bin/env python3
"""Documentation/source contracts, not a VPS/installed-client acceptance."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class SelfHostedModel(unittest.TestCase):
    def test_product_readme_has_no_central_runtime_service(self):
        text = (ROOT / 'README.md').read_text()
        self.assertIn('There is no central Frivane service or account', text)
        self.assertIn('everything runs on a server you control', text)
        self.assertRegex(text, r'\[[^\]]+\]\(docs/users/self-hosted\.md(#[^)]*)?\)')

    def test_every_current_linux_user_guide_explains_who_owns_the_server(self):
        for file in (ROOT / 'docs/users/linux').glob('*.md'):
            with self.subTest(file=file.name):
                self.assertTrue('../self-hosted.md' in file.read_text(), 'self-hosted path absent')
                self.assertTrue('your VPS' in file.read_text(), 'VPS ownership explanation absent')

    def test_end_to_end_guide_uses_existing_private_file_interfaces(self):
        file = ROOT / 'docs/users/self-hosted.md'
        self.assertTrue(file.is_file(), 'self-hosted end-to-end guide absent')
        text = file.read_text()
        for boundary in ('**No central service.**', 'server on your VPS',
                         'does not contact a project enrollment service',
                         'not to the project.'):
            self.assertIn(boundary, text)
        for command in ('aegis-provision install', 'aegis-provision invite', 'aegis-provision enroll-local'):
            self.assertIn(command, text)
        for flag in ('--identity-file', '--fingerprint', '--package', '--pubkey', '--out-dir', '--invitation'):
            self.assertIn(flag, text)
        self.assertIn('capture', text)
        for boundary in ('No command here approves a release.',
                         'They are not an end-to-end test on real systems.',
                         'DNS leak protection has not been established',
                         '| Release | No stable release exists. |',
                         'A new key does not authorize installation by the standard client.',
                         'requires an approved release key',
                         'its compiled list contains the approved Own Server release key'):
            self.assertIn(boundary, text)
        # Internal work identifiers do not belong in a public user guide.
        self.assertNotRegex(text, r'\bB-\d\d\b')
        self.assertNotIn('--password ', text)
        self.assertNotIn('--auth-token ', text)
        source = (ROOT / 'aegis-provision/src/install.rs').read_text()
        for name in ('bundle.json', 'outer-ca.pem', 'inner-ca.pem', 'device-ca.pem', 'invitation'):
            self.assertIn(name, source)


if __name__ == '__main__':
    unittest.main()
