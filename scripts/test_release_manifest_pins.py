#!/usr/bin/env python3
"""The release-manifest public key: one reviewed pin everywhere, retired key refused."""
import base64
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
# Hybrid signing: release.yml holds no key or pin; release-publish.yml verifies
# the owner's signatures against the same pin.
PINS = ('scripts/release-ed25519-public.pem', 'bootstrap-install.sh', 'get-frivane.sh',
        'scripts/sign-windows-release-manifest.sh', '.github/workflows/release-publish.yml')
# SHA-256 of the 44-byte SubjectPublicKeyInfo and of the raw 32-byte key.
REVIEWED_SPKI = '79f6f90f1b5a712c155b725842db75f114a417940974727765750489a4196eb4'
REVIEWED_RAW = '374182ab227b8ba4d494f05d1e57c6193754eb42c488c0907bd8726329cf4630'
RETIRED = 'MCowBQYDK2VwAyEA6T0PK4ao6847zmnihkPAI3sRIvhuBTfw4GDX04rZ4m0='
PEM = re.compile(r'-----BEGIN PUBLIC KEY-----\s+([A-Za-z0-9+/=]+)\s+-----END PUBLIC KEY-----')
# A manifest of September 2026 and the signature the retired key really made.
OLD_MANIFEST = ROOT / 'scripts/qa/fixtures/manifest-retired-key/release.manifest.json'
OLD_SIGNATURE = base64.b64decode(
    'pwpe3VAjll8EEP5nbfE8vClEBCD5IUZpAsugU160WqaMVUbz72nGGObKjfPvg+QlXKtK3epXmXPeqLE5cO2QDw==')


def pem(body):
    return '-----BEGIN PUBLIC KEY-----\n' + body + '\n-----END PUBLIC KEY-----'


class ManifestPins(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)
        source = (ROOT / 'bootstrap-install.sh').read_text()
        self.pinned = re.search(r'AEGIS_MANIFEST_PINNED_PUBKEY="(.*?)"', source, re.S)[1]
        self.verify = re.search(r'^verify_manifest_signature\(\) \{\n.*?^\}$', source, re.M | re.S)[0]

    def openssl(self, *argv):
        return subprocess.run(['openssl', *map(str, argv)], capture_output=True, timeout=20)

    def accepted(self, anchor, manifest, signature):
        """The shipped bootstrap function with this pin and no operator override."""
        target, detached = self.work / 'manifest.json', self.work / 'manifest.json.sig'
        target.write_bytes(manifest); detached.write_bytes(signature)
        script = ('set -u\nAEGIS_MANIFEST_PUBKEY_PEM=""\nAEGIS_MANIFEST_PINNED_PUBKEY="$1"\n'
                  + self.verify + '\nverify_manifest_signature "$2" "$3"\n')
        return subprocess.run(['bash', '-c', script, 'pins', anchor, str(target), str(detached)],
                              capture_output=True, timeout=30).returncode == 0

    def test_every_anchor_is_the_one_reviewed_key(self):
        bodies = {}
        for name in PINS:
            path = ROOT / name
            # The release workflow is not part of the public tree.
            if name.startswith('.github/') and not path.exists():
                continue
            found = PEM.findall(path.read_text())
            self.assertEqual(len(found), 1, name)
            bodies[name] = found[0]
        self.assertEqual(len(set(bodies.values())), 1, bodies)
        spki = base64.b64decode(bodies['bootstrap-install.sh'], validate=True)
        self.assertEqual(hashlib.sha256(spki).hexdigest(), REVIEWED_SPKI)
        self.assertEqual(hashlib.sha256(spki[-32:]).hexdigest(), REVIEWED_RAW)
        self.assertNotIn(RETIRED, bodies.values())
        release = ROOT / '.github/workflows/release.yml'
        if release.exists():
            self.assertEqual(PEM.findall(release.read_text()), [], 'release.yml must not pin or hold a key')
        # The Windows controller pins the same key as raw bytes.
        trust = (ROOT / 'tools/windows/aegis-winctl/src/package/trust.rs').read_text()
        array = re.search(r'const PUBLISHER_KEY: \[u8; 32\] = \[(.*?)\];', trust, re.S)[1]
        self.assertEqual(bytes(int(v, 16) for v in re.findall(r'0x([0-9a-f]{2})', array)), spki[-32:])

    def test_retired_signature_is_real_and_the_current_pin_refuses_it(self):
        manifest = OLD_MANIFEST.read_bytes()
        # Positive control: without it a refusal would prove nothing.
        self.assertTrue(self.accepted(pem(RETIRED), manifest, OLD_SIGNATURE))
        self.assertFalse(self.accepted(self.pinned, manifest, OLD_SIGNATURE))

    def test_only_the_pinned_key_is_accepted(self):
        keys = {}
        for name in ('pinned', 'foreign'):
            key, public = self.work / (name + '.pem'), self.work / (name + '.pub')
            self.assertEqual(self.openssl('genpkey', '-algorithm', 'ed25519', '-out', key).returncode, 0)
            self.assertEqual(self.openssl('pkey', '-in', key, '-pubout', '-out', public).returncode, 0)
            keys[name] = key, public.read_text().strip()
        raw, signature = self.work / 'raw', self.work / 'raw.sig'
        raw.write_bytes(b'{"schema":"test"}\n')
        self.assertEqual(self.openssl('pkeyutl', '-sign', '-inkey', keys['pinned'][0], '-rawin',
                                      '-in', raw, '-out', signature).returncode, 0)
        good = signature.read_bytes()
        self.assertTrue(self.accepted(keys['pinned'][1], raw.read_bytes(), good))
        self.assertFalse(self.accepted(keys['foreign'][1], raw.read_bytes(), good))
        self.assertFalse(self.accepted(self.pinned, raw.read_bytes(), good))
        self.assertFalse(self.accepted(keys['pinned'][1], raw.read_bytes() + b' ', good))
        # No fallback list: one bootstrap trusts one key at a time.
        self.assertFalse(self.accepted(self.pinned + '\n' + pem(RETIRED),
                                       OLD_MANIFEST.read_bytes(), OLD_SIGNATURE))


if __name__ == '__main__':
    unittest.main()
