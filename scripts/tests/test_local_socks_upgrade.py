#!/usr/bin/env python3
"""Device record references survive reapply; classic configs get fresh local auth."""
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class LocalSocksUpgrade(unittest.TestCase):
    def test_install_and_reapply_preserve_device_record_and_refresh_classic_auth(self):
        source = (ROOT / 'install.sh').read_text()
        body = re.search(r'^inject_client_socks_auth_token\(\) \{\n.*?^\}\n',
                         source, re.M | re.S)[0]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'client.toml'
            def inject(text):
                path.write_text(text)
                path.chmod(0o600)
                result = subprocess.run(['bash', '-c', body + '\ninject_client_socks_auth_token "$1"',
                                         'fixture', str(path)], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, '')
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                return path.read_text()
            text = '[socks]\nlisten="127.0.0.1:1080"\nauth_file="/private/identity/socks-auth.json"\n'
            self.assertEqual(inject(text), text)
            inline = inject('[socks]\nlisten="127.0.0.1:1080"\nauth_token="bundle-template-password"\n')
            self.assertNotIn('bundle-template-password', inline)
            self.assertRegex(inline, r'auth_token = "[0-9a-f]{64}"')
            old = '[socks]\nlisten="127.0.0.1:1080"\n'
            migrated = inject(old)
            self.assertRegex(migrated, r'auth_token = "[0-9a-f]{64}"')
            self.assertNotEqual(inject(migrated), migrated)
            fresh = inject('mode="direct"\n')
            self.assertIn('listen = "127.0.0.1:0"', fresh)
            self.assertRegex(fresh, r'auth_token = "[0-9a-f]{64}"')

    def test_bundled_and_bundleless_paths_share_the_upgrade_injection(self):
        source = (ROOT / 'install.sh').read_text()
        start = source.index('    install_client_config_without_bundle "${config_path}"')
        follow = source[start:source.index('  inject_client_service_state_path', start)]
        self.assertIn('  fi\n\n  inject_client_socks_auth_token "${config_path}"', follow)


if __name__ == '__main__':
    unittest.main()
