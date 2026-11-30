"""Exact issued Ed25519 key compatibility checks for disposable QA capture."""

import base64
import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import unittest


SOURCE = pathlib.Path(__file__).resolve().parents[1] / "security/run-installer-auto-native-ci-r10.py"
if importlib.util.find_spec("tomllib") is None:
    # The frozen controller imports stdlib tomllib. On Python 3.10 the test
    # installs the same vendored parser the helpers use before loading it.
    loader_path = pathlib.Path(__file__).resolve().parents[1] / "lib" / "aegis_toml_loader.py"
    loader_spec = importlib.util.spec_from_file_location("aegis_toml_loader_controller", loader_path)
    loader = importlib.util.module_from_spec(loader_spec)
    loader_spec.loader.exec_module(loader)
    sys.modules["tomllib"] = loader.load()
SPEC = importlib.util.spec_from_file_location("aegis_auto_native_ci_device_qa", SOURCE)
controller = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(controller)


def pem(der):
    encoded = base64.b64encode(der)
    return (b"-----BEGIN PRIVATE KEY-----\n" +
            b"\n".join(encoded[i:i + 64] for i in range(0, len(encoded), 64)) +
            b"\n-----END PRIVATE KEY-----\n")


@unittest.skipUnless(sys.platform == "linux", "native controller requires Linux")
class DeviceQaKeyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.key = self.root / "issued.key"
        self.cert = self.root / "issued.pem"
        self.qa = self.root / "device-qa.key"
        for argv in (
            ["genpkey", "-algorithm", "ED25519", "-out", str(self.key)],
            ["req", "-new", "-x509", "-key", str(self.key),
             "-out", str(self.cert), "-days", "1", "-subj", "/CN=qa-device"],
        ):
            result = subprocess.run(["/usr/bin/openssl", *argv],
                                    capture_output=True, check=False, timeout=10)
            self.assertEqual(result.returncode, 0)
        self.key.chmod(0o600)
        self.cert.chmod(0o600)
        original = self.key.read_bytes()
        der = controller._single_pem_der(original, b"PRIVATE KEY", 4096)
        self.assertEqual(len(der), 48)
        self.assertTrue(der.startswith(controller._ED25519_V1_PREFIX))
        public = subprocess.run(
            ["/usr/bin/openssl", "pkey", "-in", str(self.key), "-pubout"],
            capture_output=True, check=False, timeout=10)
        self.assertEqual(public.returncode, 0)
        public_der = controller._single_pem_der(public.stdout, b"PUBLIC KEY", 256)
        self.assertEqual(len(public_der), 44)
        self.v2_der = (controller._ED25519_V2_PREFIX + der[14:48] +
                       b"\x81\x21\x00" + public_der[-32:])
        self.assertEqual(len(self.v2_der), 83)
        self.v2 = pem(self.v2_der)
        self.canonical = controller._device_qa_key_bytes(self.v2)[0]

    def test_v2_canonical_copy_matches_issued_certificate_and_v1(self):
        self.assertEqual(controller._device_qa_key_bytes(self.v2)[1],
                         self.v2_der[-32:])
        self.assertEqual(controller._device_qa_key_bytes(self.canonical),
                         (self.canonical, None))
        controller._private_file(self.qa, self.canonical)
        self.assertEqual(self.qa.stat().st_mode & 0o777, 0o600)
        controller._verify_device_qa_key(self.v2, self.qa, self.cert)
        with self.assertRaises(FileExistsError):
            controller._private_file(self.qa, self.canonical)

    def test_bad_embedded_public_or_foreign_certificate_refused(self):
        controller._private_file(self.qa, self.canonical)
        changed_private = bytearray(self.v2_der)
        changed_private[47] ^= 1
        with self.assertRaisesRegex(RuntimeError,
                                    "capture_device_qa_key_changed"):
            controller._verify_device_qa_key(
                pem(bytes(changed_private)), self.qa, self.cert)
        changed = self.v2_der[:-1] + bytes([self.v2_der[-1] ^ 1])
        with self.assertRaisesRegex(RuntimeError,
                                    "capture_device_qa_key_public_mismatch"):
            controller._verify_device_qa_key(pem(changed), self.qa, self.cert)
        foreign_key = self.root / "foreign.key"
        foreign_cert = self.root / "foreign.pem"
        for argv in (
            ["genpkey", "-algorithm", "ED25519", "-out", str(foreign_key)],
            ["req", "-new", "-x509", "-key", str(foreign_key),
             "-out", str(foreign_cert), "-days", "1", "-subj", "/CN=foreign"],
        ):
            result = subprocess.run(["/usr/bin/openssl", *argv],
                                    capture_output=True, check=False, timeout=10)
            self.assertEqual(result.returncode, 0)
        with self.assertRaisesRegex(RuntimeError,
                                    "capture_device_qa_key_public_mismatch"):
            controller._verify_device_qa_key(self.v2, self.qa, foreign_cert)
        self.qa.write_bytes(b"drifted")
        with self.assertRaisesRegex(RuntimeError,
                                    "capture_device_qa_key_changed"):
            controller._verify_device_qa_key(self.v2, self.qa, self.cert)

    def test_malformed_or_trailing_key_encoding_refused(self):
        for malformed in (
            self.v2 + b"trailing",
            self.v2 + self.v2,
            pem(self.v2_der + b"\x00"),
            pem(self.v2_der[:7] + b"\x00" + self.v2_der[8:]),
            pem(self.v2_der[:48]),
            self.v2.replace(b"A", b"*", 1),
        ):
            with self.subTest(length=len(malformed)):
                with self.assertRaises(RuntimeError):
                    controller._device_qa_key_bytes(malformed)


if __name__ == "__main__":
    unittest.main()
