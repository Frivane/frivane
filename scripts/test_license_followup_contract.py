#!/usr/bin/env python3
"""Source/build contracts only: no Cargo, native server, root or network."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
PATCHED = ('aws-lc/ssl/extensions.cc', 'aws-lc/ssl/internal.h',
           'aws-lc/ssl/custom_extensions.cc', 'builder/main.rs',
           'aws-lc/ssl/encrypted_client_hello.cc', 'aws-lc/ssl/ssl_key_share.cc',
           'aws-lc/ssl/tls13_client.cc', 'aws-lc/ssl/handshake_client.cc')


class Followup(unittest.TestCase):
    def test_all_modified_sources_have_prominent_notices(self):
        for relative in PATCHED:
            header = '\n'.join((ROOT / 'third_party/aws-lc-sys' / relative).read_text().splitlines()[:5])
            self.assertTrue('Modified by AEGIS' in header, relative)
            self.assertTrue('AEGIS-PATCH.md' in header, relative)

    def test_notice_names_all_forks_and_preserves_project_license(self):
        notice = (ROOT / 'NOTICE').read_text()
        for name in ('aws-lc-sys', 'quinn-proto', 'rtc-dtls', 'rtc-ice', 'h2', 'tungstenite', 'webrtc-util'):
            self.assertTrue(name in notice, name)
        self.assertIn('upstream MIT', notice)
        self.assertIn('MIT OR Apache-2.0', notice)

    def test_musl_builder_stages_both_notice_and_verified_copyright(self):
        source = (ROOT / 'scripts/build-musl-release.sh').read_text()
        self.assertIn('musl_legal.py', source)
        self.assertIn('AEGIS_MUSL_COPYRIGHT_SHA256', source)
        self.assertLess(source.index('--check-inputs-only'), source.index('cargo build'))

    def test_new_runtime_is_rust_and_installer_only_calls_it(self):
        python = (ROOT / 'aegis-provision/installer/install-own-server.py').read_text()
        self.assertNotIn('OWN_LEGAL_ZLIB_B64', python)
        self.assertNotIn('def own_legal_documents', python)
        self.assertNotIn('def install_legal_notices', python)
        self.assertEqual(python.count('run([str(BIN), "publish-legal-notices"], timeout=30)'), 2)
        rust = (ROOT / 'aegis-server/src/legal_notices/mod.rs').read_text()
        self.assertNotIn('/usr/bin/python3', rust)
        self.assertIn('include_bytes!("../../../THIRD-PARTY-NOTICES")', rust)


if __name__ == '__main__':
    unittest.main()
