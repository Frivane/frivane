"""Own-server package made by package_sign.py: the Rust packer's bytes."""
import importlib.util
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

PACKAGE = pathlib.Path(__file__).resolve().parents[1]
ROOT = PACKAGE.parents[2]
TOOL = PACKAGE / "packaging" / "package_sign.py"
SPEC = importlib.util.spec_from_file_location("package_sign", TOOL)
SIGN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SIGN)


class PackageSignTests(unittest.TestCase):
    def test_rfc8032_vectors(self):
        for seed, public, message, signature in (
                ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                 "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
                 "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555"
                 "fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
                ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                 "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
                 "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac1"
                 "8ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")):
            seed, public, message, signature = map(bytes.fromhex, (seed, public, message, signature))
            self.assertEqual(SIGN.public_key(seed), public)
            self.assertEqual(SIGN.sign(seed, message), signature)
            self.assertTrue(SIGN.verify(public, message, signature))
            for bad in (signature[:-1] + bytes([signature[-1] ^ 1]), bytes(64), signature[:-1],
                        bytes([signature[0] ^ 1]) + signature[1:],
                        signature[:32] + (int.from_bytes(signature[32:], "little") + SIGN.ORDER)
                        .to_bytes(32, "little")):
                self.assertFalse(SIGN.verify(public, message, bad))
            self.assertFalse(SIGN.verify(public, message + b"x", signature))

    def test_the_layout_is_the_one_the_rust_packer_writes(self):
        rust = (ROOT / "aegis-own-server-policy/src/manifest.rs").read_text()
        self.assertIn(f'pub const SCHEMA: &str = "{SIGN.SCHEMA}";', rust)
        self.assertIn(f'pub const GUARDED_FORMAT: &str = "{SIGN.REGISTRY}";', rust)
        self.assertIn('const DOMAIN: &[u8] = b"' + SIGN.DOMAIN[:-1].decode() + '\\0";', rust)
        fields = rust.split("pub struct ReleaseManifest {", 1)[1].split("}", 1)[0]
        self.assertEqual(re.findall(r"pub (\w+):", fields), list(SIGN.FIELDS))
        packer = (ROOT / "aegis-provision/src/package_release.rs").read_text()
        self.assertIn("pair.sign(&manifest::message(&body))", packer)
        self.assertIn("for blob in [server, installer] {", packer)
        self.assertIn('pub const MAGIC: &[u8] = b"AEGISOWN1\\n";',
                      (ROOT / "aegis-provision/src/package.rs").read_text())
        self.assertIn('env!("CARGO_PKG_VERSION"),', (ROOT / "aegis-provision/src/main.rs").read_text())

    def test_check_key_accepts_only_the_keygen_document_and_its_public_part(self):
        seed = bytes(range(32))
        document = SIGN.PKCS8_HEAD + seed + SIGN.PKCS8_MIDDLE + SIGN.public_key(seed)
        # The exact form `aegis-provision keygen` wrote in a run of the real program.
        self.assertEqual((len(document), document[:16].hex(), document[48:51].hex()),
                         (83, "3051020101300506032b657004220420", "812100"))
        with tempfile.TemporaryDirectory(prefix="aegis-sign-") as temp:
            key, pub = pathlib.Path(temp) / "key", pathlib.Path(temp) / "pub"
            for raw, public, accepted in (
                    (document, SIGN.public_key(seed), True),
                    (document, SIGN.public_key(bytes(32)), False),
                    (document[:-1] + b"0", SIGN.public_key(seed), False),
                    (document + b"0", SIGN.public_key(seed), False),
                    (document[:48], SIGN.public_key(seed), False),
                    (seed, SIGN.public_key(seed), False)):
                key.write_bytes(raw)
                pub.write_text(public.hex())
                done = subprocess.run(
                    [sys.executable, "-I", "-B", str(TOOL), "check-key", "--key", str(key),
                     "--pub", str(pub)], check=False, capture_output=True, text=True)
                self.assertEqual(done.returncode == 0, accepted, done.stderr)
                self.assertNotIn(seed.hex(), done.stdout + done.stderr)
            linked = pathlib.Path(temp) / "link"
            linked.symlink_to(key)
            self.assertNotEqual(subprocess.run(
                [sys.executable, "-I", "-B", str(TOOL), "check-key", "--key", str(linked),
                 "--pub", str(pub)], check=False, capture_output=True).returncode, 0)


if __name__ == "__main__":
    unittest.main()
