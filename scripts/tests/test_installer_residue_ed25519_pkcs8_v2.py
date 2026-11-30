#!/usr/bin/env python3
"""Enrolled residue resume accepts the client's own Ed25519 device key form.

aegis-core generates device keys with rcgen/ring (Ed25519KeyPair::generate_pkcs8),
which writes PKCS#8 v2 (RFC 5958 OneAsymmetricKey) with the [1] public key.
OpenSSL 3.0 cannot decode that form, so the install.sh and postinst residue
verifiers refused every real enrolled device on reinstall after apt remove.
Both must accept a v2 key whose seed matches the sealed certificate, and must
keep refusing a v2 key whose embedded public key differs from its seed, a
certificate for another key and any other v2 encoding.

Optional inputs (Linux evidence runs):
  AEGIS_TEST_DEVICE_CSR_CLIENT  aegis-client binary; `device-csr` generates the
                                device key with the project's own Rust code.
  AEGIS_TEST_PACKAGE_ROOT       extracted aegis-client DEB (DEBIAN/postinst and
                                usr/share/aegis/install.sh) to test the built
                                maintainer script instead of the sources.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
PACKAGE = os.environ.get("AEGIS_TEST_PACKAGE_ROOT")
CLIENT = os.environ.get("AEGIS_TEST_DEVICE_CSR_CLIENT")
# Same substitution as test_enrolled_package_residue: macOS /usr/bin/openssl is
# LibreSSL without -no_check_time. Linux keeps /usr/bin/openssl.
OPENSSL = shutil.which("openssl") or "/usr/bin/openssl"
DEVICE_ID = "t1181linux"
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")
V1_HEAD = bytes.fromhex("302e020100300506032b657004220420")
V2_HEAD = bytes.fromhex("302e020101300506032b657004220420")
V2_PUBLIC_HEAD = bytes.fromhex("3051020101300506032b657004220420")
V2_PUBLIC_FIELD = bytes.fromhex("812100")


def first_heredoc(text, function):
    start = text.index("\n" + function + "() {\n")
    begin = text.index("<<'PY'\n", start) + len("<<'PY'\n")
    return text[begin:text.index("\nPY\n", begin) + 1]


def sources():
    if PACKAGE:
        install_bytes = (Path(PACKAGE) / "usr/share/aegis/install.sh").read_bytes()
        postinst = (Path(PACKAGE) / "DEBIAN/postinst").read_text()
    else:
        install_bytes = None
        postinst = (ROOT / "scripts/build-split-deb-packages.sh").read_text()
    install = (install_bytes.decode() if install_bytes is not None
               else (ROOT / "install.sh").read_text())
    install = install.replace('"/usr/bin/openssl"', repr(OPENSSL))
    postinst = postinst.replace('"/usr/bin/openssl"', repr(OPENSSL))
    payload = postinst.split("# AEGIS_PACKAGE_PAYLOAD_PY_BEGIN", 1)[1]
    payload = payload.split("# AEGIS_PACKAGE_PAYLOAD_PY_END", 1)[0]
    return (install_bytes,
            first_heredoc(install, "enrolled_package_residue_status"),
            first_heredoc(install, "seal_enrolled_package_residue"),
            payload)


INSTALL_BYTES, STATUS_PY, SEAL_PY, POSTINST_PY = sources()


def openssl(*args):
    return subprocess.run([OPENSSL, *map(str, args)], check=True,
                          capture_output=True, timeout=30).stdout


def pem(label, der):
    body = base64.b64encode(der).decode("ascii")
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return ("-----BEGIN %s-----\n%s\n-----END %s-----\n" %
            (label, "\n".join(lines), label)).encode("ascii")


def pem_der(data):
    lines = data.decode("ascii").strip().splitlines()
    return base64.b64decode("".join(lines[1:-1]), validate=True)


def write_file(path, data, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.chmod(0o600)
    path.write_bytes(data)
    path.chmod(mode)


class Ed25519Key:
    """An OpenSSL-generated Ed25519 key and its ring-style PKCS#8 v2 encodings."""

    def __init__(self, directory, name):
        self.v1_path = directory / (name + ".v1.pem")
        openssl("genpkey", "-algorithm", "ED25519", "-out", self.v1_path)
        self.v1_path.chmod(0o600)
        der = openssl("pkey", "-in", self.v1_path, "-outform", "DER")
        assert len(der) == 48 and der[:16] == V1_HEAD, "OpenSSL Ed25519 PKCS#8 v1 layout"
        spki = openssl("pkey", "-in", self.v1_path, "-pubout", "-outform", "DER")
        assert len(spki) == 44 and spki[:12] == ED25519_SPKI
        self.seed = der[16:]
        self.public = spki[12:]

    def v2(self, public=None, field=V2_PUBLIC_FIELD, tail=b""):
        """ring 0.17 Ed25519KeyPair::generate_pkcs8 layout (version 1, [1] publicKey)."""
        public = self.public if public is None else public
        return pem("PRIVATE KEY", V2_PUBLIC_HEAD + self.seed + field + public + tail)


class Ed25519PkcsV2Residue(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="residue-v2-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.work = self.root / "work"
        self.work.mkdir(mode=0o700)
        self.identity = self.root / "var/lib/aegis-identity/client"
        self.config = self.root / "etc/aegis/client"
        self.bundle = self.root / "bundle"
        self.identity.mkdir(parents=True, mode=0o700)
        self.identity.chmod(0o700)
        self.config.mkdir(parents=True, mode=0o755)
        self.installer_bytes = INSTALL_BYTES or b"#!/bin/bash\necho enrolled-installer\n"
        self.installer = self.root / "usr/share/aegis/install.sh"
        write_file(self.installer, self.installer_bytes, 0o755)
        self.sums = self.root / "md5sums"
        self.sums.write_text("")
        self.ca_key = self.work / "ca.key"
        self.ca_pem = self.work / "ca.pem"
        openssl("genpkey", "-algorithm", "ED25519", "-out", self.ca_key)
        openssl("req", "-x509", "-new", "-key", self.ca_key, "-subj", "/CN=AEGIS test device CA",
                "-days", "2", "-out", self.ca_pem)
        write_file(self.config / "aegis.toml", b'mode = "relay"\n', 0o600)
        write_file(self.config / "ca.pem", b"outer-ca\n", 0o600)
        write_file(self.config / "inner-ca.pem", b"inner-ca\n", 0o600)
        for name, data in (
            ("bundle.json", b'{"schema":"aegis_device_bundle_v4"}\n'),
            ("outer-ca.pem", b"outer-ca\n"),
            ("inner-ca.pem", b"inner-ca\n"),
            ("device-ca.pem", self.ca_pem.read_bytes()),
        ):
            write_file(self.bundle / name, data, 0o600)
        self.env = dict(os.environ, AEGIS_UNINSTALL_SKIP_ROOT_CHECK="1")
        self.serial = 0
        self.device = Ed25519Key(self.work, "device")
        self.other = Ed25519Key(self.work, "other")

    def certificate(self, request_key):
        """CA-issued certificate for the key in `request_key` (an OpenSSL-readable file)."""
        self.serial += 1
        request = self.work / ("request-%d.csr" % self.serial)
        openssl("req", "-new", "-key", request_key, "-subj", "/CN=" + DEVICE_ID, "-out", request)
        return self.sign(request)

    def sign(self, request):
        self.serial += 1
        return openssl("x509", "-req", "-in", request, "-CA", self.ca_pem, "-CAkey", self.ca_key,
                       "-set_serial", str(self.serial), "-days", "1")

    def place(self, key_pem, cert_pem):
        """Install a key and certificate as the enrolled identity, then seal it."""
        write_file(self.identity / "device.key", key_pem, 0o600)
        write_file(self.identity / "device.pem", cert_pem, 0o600)
        done = subprocess.run(
            ["python3", "-I", "-B", "-", str(self.identity), str(self.config), str(self.bundle),
             str(self.installer), DEVICE_ID],
            input=SEAL_PY, capture_output=True, text=True, env=self.env, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        # The first PEM body line carries the private seed; it must never be echoed.
        body_lines = [line.strip().lstrip("!") for line in key_pem.decode("ascii").splitlines()]
        self.secret = next(line for line in body_lines if line and line[0].isalnum())

    def installer_status(self):
        done = subprocess.run(["python3", "-I", "-B", "-", str(self.identity), str(self.config)],
                              input=STATUS_PY, capture_output=True, text=True, env=self.env,
                              timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn(self.secret, done.stdout + done.stderr)
        return done.stdout.strip()

    def postinst_rc(self):
        payload = POSTINST_PY
        if "AEGIS_RESUME_INSTALL_SHA256" in payload:
            payload = payload.replace("AEGIS_RESUME_INSTALL_SHA256",
                                      repr(hashlib.sha256(self.installer_bytes).hexdigest()))
        done = subprocess.run(["python3", "-I", "-B", "-", str(self.sums), str(self.root)],
                              input=payload, capture_output=True, text=True, env=self.env,
                              timeout=60)
        self.assertNotIn(self.secret, done.stdout + done.stderr)
        return done.returncode

    def verdicts(self):
        """(install.sh status, postinst rc): rc 10 requests resume, 1 refuses configure."""
        return self.installer_status(), self.postinst_rc()

    def assert_resumes(self):
        self.assertEqual(self.verdicts(), ("match", 10))

    def assert_refused(self):
        self.assertEqual(self.verdicts(), ("refused", 1))

    def test_ring_v2_device_key_resumes_in_both_verifiers(self):
        key = self.device.v2()
        self.assertEqual(len(pem_der(key)), 83)
        self.place(key, self.certificate(self.device.v1_path))
        seal = json.loads((self.identity / "enrolled-residue.json").read_text())
        self.assertEqual(seal["device_key_sha256"], hashlib.sha256(key).hexdigest())
        self.assert_resumes()

    def test_v2_without_the_public_key_is_refused(self):
        key = pem("PRIVATE KEY", V2_HEAD + self.device.seed)
        self.place(key, self.certificate(self.device.v1_path))
        self.assert_refused()

    @staticmethod
    def inexact_pem_variants(key):
        return {
            "CRLF": key.replace(b"\n", b"\r\n"),
            "leading blank line": b"\n" + key,
            "trailing blank line": key + b"\n",
            "interior blank line": key.replace(b"\n", b"\n\n", 1),
            "body whitespace": key.replace(b"\n", b"\n ", 1),
            "two blocks": key + key,
            "mismatched label": key.replace(b"END PRIVATE KEY", b"END RSA PRIVATE KEY"),
            "other label": key.replace(b"PRIVATE KEY", b"RSA PRIVATE KEY"),
            "invalid base64": key.replace(b"\n", b"\n!", 1),
        }

    def test_inexact_private_key_pem_is_refused_in_both_verifiers(self):
        cert = self.certificate(self.device.v1_path)
        for encoding, key in (("v1", self.device.v1_path.read_bytes()),
                              ("ring v2", self.device.v2()),
                              ("forged v2", self.device.v2(public=self.other.public)),
                              ("v2 without public key", pem("PRIVATE KEY", V2_HEAD + self.device.seed))):
            for framing, value in self.inexact_pem_variants(key).items():
                with self.subTest(encoding=encoding, framing=framing):
                    self.place(value, cert)
                    self.assert_refused()

    def test_inexact_v2_pem_never_reaches_openssl(self):
        # Deterministic even on OpenSSL 3.0, which cannot itself read v2: a
        # permissive backend must not bypass version/embedded-key checks.
        for label, source in (("installer", STATUS_PY), ("postinst", POSTINST_PY)):
            start = source.index("# aegis-core writes Ed25519")
            end = source.index("\ndef evaluate(", start)
            namespace = {"Refuse": type("Refuse", (Exception,), {}),
                         "base64": base64, "os": os}
            exec(compile(source[start:end], label, "exec"), namespace)
            for framing, key in self.inexact_pem_variants(self.device.v2()).items():
                with self.subTest(verifier=label, framing=framing):
                    path = self.work / "inexact.key"
                    write_file(path, key, 0o600)
                    backend = mock.Mock(return_value=pem("PUBLIC KEY", ED25519_SPKI + self.device.public))
                    with self.assertRaises(namespace["Refuse"]):
                        scratch = self.work / (label + "-" + framing + ".der")
                        namespace["device_public_key"](str(path), str(scratch), backend)
                    backend.assert_not_called()

    def test_non_pem_key_never_reaches_openssl(self):
        # The client loads device.key only as PEM; raw DER, even a forged v2,
        # must be refused before OpenSSL's format auto-detection can accept it.
        for label, source in (("installer", STATUS_PY), ("postinst", POSTINST_PY)):
            start = source.index("# aegis-core writes Ed25519")
            end = source.index("\ndef evaluate(", start)
            namespace = {"Refuse": type("Refuse", (Exception,), {}),
                         "base64": base64, "os": os}
            exec(compile(source[start:end], label, "exec"), namespace)
            for name, key in (("ring-v2-der", pem_der(self.device.v2())),
                              ("forged-v2-der", pem_der(self.device.v2(public=self.other.public))),
                              ("v1-der", pem_der(self.device.v1_path.read_bytes()))):
                with self.subTest(verifier=label, encoding=name):
                    path = self.work / "raw.key"
                    write_file(path, key, 0o600)
                    backend = mock.Mock(return_value=pem("PUBLIC KEY", ED25519_SPKI + self.device.public))
                    with self.assertRaises(namespace["Refuse"]):
                        scratch = self.work / (label + "-" + name + ".der")
                        namespace["device_public_key"](str(path), str(scratch), backend)
                    backend.assert_not_called()

    def test_key_conversion_blocks_are_byte_identical(self):
        blocks = []
        for source in (STATUS_PY, POSTINST_PY):
            start = source.index("# aegis-core writes Ed25519")
            blocks.append(source[start:source.index("\ndef evaluate(", start)])
        self.assertEqual(*blocks)

    def test_openssl_v1_ed25519_key_keeps_the_direct_path(self):
        self.place(self.device.v1_path.read_bytes(), self.certificate(self.device.v1_path))
        self.assert_resumes()

    def test_embedded_public_key_must_match_the_seed(self):
        forged = self.device.v2(public=self.other.public)
        for label, cert_key in (("cert for the seed", self.device.v1_path),
                                ("cert for the embedded key", self.other.v1_path)):
            with self.subTest(label):
                self.place(forged, self.certificate(cert_key))
                self.assert_refused()

    def test_certificate_for_another_key_is_refused(self):
        self.place(self.device.v2(), self.certificate(self.other.v1_path))
        self.assert_refused()

    def test_certificate_from_another_ca_is_refused(self):
        foreign_key = self.work / "foreign-ca.key"
        foreign_pem = self.work / "foreign-ca.pem"
        openssl("genpkey", "-algorithm", "ED25519", "-out", foreign_key)
        openssl("req", "-x509", "-new", "-key", foreign_key, "-subj", "/CN=foreign CA",
                "-days", "2", "-out", foreign_pem)
        request = self.work / "foreign.csr"
        openssl("req", "-new", "-key", self.device.v1_path, "-subj", "/CN=" + DEVICE_ID,
                "-out", request)
        cert = openssl("x509", "-req", "-in", request, "-CA", foreign_pem, "-CAkey", foreign_key,
                       "-set_serial", "77", "-days", "1")
        self.place(self.device.v2(), cert)
        self.assert_refused()

    def test_other_v2_encodings_are_refused(self):
        cert = self.certificate(self.device.v1_path)
        seed, public = self.device.seed, self.device.public
        constructed = bytes.fromhex("a123032100") + public
        variants = {
            "trailing byte": V2_PUBLIC_HEAD + seed + V2_PUBLIC_FIELD + public + b"\x00",
            "constructed [1]": bytes.fromhex("3053020101300506032b657004220420") + seed + constructed,
            "unused bits": V2_PUBLIC_HEAD + seed + bytes.fromhex("812101") + public,
            "short public key": bytes.fromhex("3050020101300506032b657004220420") + seed
            + bytes.fromhex("812000") + public[:31],
            "attributes": bytes.fromhex("3053020101300506032b657004220420") + seed
            + bytes.fromhex("a000") + V2_PUBLIC_FIELD + public,
            "version 2": bytes.fromhex("3051020102300506032b657004220420") + seed
            + V2_PUBLIC_FIELD + public,
            "X25519 OID": bytes.fromhex("3051020101300506032b656e04220420") + seed
            + V2_PUBLIC_FIELD + public,
        }
        for label, der in variants.items():
            with self.subTest(label):
                self.place(pem("PRIVATE KEY", der), cert)
                self.assert_refused()

    def test_reencoded_seed_is_private_and_removed(self):
        self.place(self.device.v2(), self.certificate(self.device.v1_path))
        real_run = subprocess.run
        seen = []

        def inspect(argv, **kwargs):
            if argv[1] == "pkey":
                path = Path(argv[argv.index("-in") + 1])
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                seen.append(path)
            return real_run(argv, **kwargs)

        for label, source in (("installer", STATUS_PY), ("postinst", POSTINST_PY)):
            with self.subTest(label):
                start = source.index("class Refuse(Exception):")
                end = source.index("\ntry:\n", start)
                namespace = {"__name__": "residue_" + label}
                exec(compile("import base64, hashlib, json, os, re, stat, sys, subprocess, tempfile\n"
                             + source[start:end], label, "exec"), namespace)
                seen.clear()
                with mock.patch.dict(os.environ, self.env), \
                        mock.patch.object(subprocess, "run", side_effect=inspect):
                    self.assertEqual(namespace["evaluate"](str(self.identity), str(self.config)),
                                     "match")
                self.assertEqual([path.name for path in seen], ["key-v1.der"])
                self.assertFalse(seen[0].exists())

    @unittest.skipUnless(CLIENT, "AEGIS_TEST_DEVICE_CSR_CLIENT not set")
    def test_key_generated_by_the_client_resumes(self):
        key_path = self.work / "client-device.key"
        request = self.work / "client-device.csr"
        subprocess.run([CLIENT, "device-csr", "--device-id", DEVICE_ID, "--key-out", str(key_path),
                        "--csr-out", str(request)], check=True, capture_output=True, timeout=60)
        key = key_path.read_bytes()
        der = pem_der(key)
        self.assertEqual((len(der), der[:16], der[48:51]), (83, V2_PUBLIC_HEAD, V2_PUBLIC_FIELD),
                         "aegis-client writes ring PKCS#8 v2 with the [1] public key")
        self.place(key, self.sign(request))
        self.assert_resumes()
        other = self.work / "client-other.key"
        other_request = self.work / "client-other.csr"
        subprocess.run([CLIENT, "device-csr", "--device-id", DEVICE_ID, "--key-out", str(other),
                        "--csr-out", str(other_request)], check=True, capture_output=True,
                       timeout=60)
        self.place(key, self.sign(other_request))
        self.assert_refused()


if __name__ == "__main__":
    unittest.main()
