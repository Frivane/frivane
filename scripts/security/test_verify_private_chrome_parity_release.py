#!/usr/bin/env python3
"""Inert signed-receipt and release-order tests; no private capture is read."""

import base64
import contextlib
import copy
import hashlib
import io
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


SCRIPT = Path(__file__).with_name("verify_private_chrome_parity_release.py")
sys.path.insert(0, str(SCRIPT.parent))
import chrome_receipt_fixture as fixture
GATE, receipts = fixture.GATE, fixture.receipts
ROOT = SCRIPT.parents[2]
OPENSSL = GATE.ed25519_openssl() or shutil.which("openssl")


def encoded(value):
    return base64.b64encode(value).decode("ascii")


class PrivateParityReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if OPENSSL is None:
            raise RuntimeError("OpenSSL required for private parity release contract")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-private-parity-release-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = "a" * 40
        self.release = fixture.Release(self.root, self.source)
        self.manifests = self.release.directory
        self.record = self.release.record()
        self.key = self.root / "review.key"
        self.public = self.root / "review.pub"
        subprocess.run([OPENSSL, "genpkey", "-algorithm", "Ed25519", "-out", str(self.key)],
                       check=True, capture_output=True)
        subprocess.run([OPENSSL, "pkey", "-in", str(self.key), "-pubout", "-out", str(self.public)],
                       check=True, capture_output=True)
        self.public_bytes = self.public.read_bytes()
        self.pin = hashlib.sha256(self.public_bytes).hexdigest()

    def signed(self, record=None):
        raw = (json.dumps(record if record is not None else self.record,
                          sort_keys=True, separators=(",", ":")) + "\n").encode()
        path = self.root / "receipt.json"
        signature = self.root / "receipt.sig"
        path.write_bytes(raw)
        subprocess.run([OPENSSL, "pkeyutl", "-sign", "-inkey", str(self.key),
                        "-rawin", "-in", str(path), "-out", str(signature)],
                       check=True, capture_output=True)
        return raw, signature.read_bytes()

    def check(self, record=None, *, source=None, key=None, pin=None, signed_manifest=None, **more):
        raw, signature = self.signed(record)
        return GATE.verify(raw, signature, key or self.public_bytes,
                           source or self.source, self.manifests,
                           trusted_key_sha256=pin or self.pin,
                           openssl_bin=OPENSSL, signed_manifest=signed_manifest, **more)

    def test_exact_signed_private_receipt_and_four_artifact_hashes(self):
        result = self.check()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["source_sha"], self.source)

    def test_local_signing_target_must_be_exact_reviewed_manifest_bytes(self):
        for name in GATE.EXPECTED_MANIFESTS:
            with self.subTest(name=name):
                self.check(signed_manifest=self.manifests / name)
        reviewed = self.manifests / "client-release.manifest.json"
        different = self.root / "different.manifest.json"
        different.write_bytes(reviewed.read_bytes() + b" ")
        with self.assertRaisesRegex(GATE.Refused, "signed_manifest_not_in_reviewed_set"):
            self.check(signed_manifest=different)

    def test_policy_bearing_target_is_one_reviewed_manifest_plus_only_the_policy(self):
        # Hybrid signing: release.yml adds release_policy after review; the
        # owner signs that canonical form. Nothing else may differ.
        policy = {"schema": "aegis_release_policy_v1", "sequence": 9, "tag": "v0.0.1-rc.2",
                  "authority": "github:fixture/repo:.github/workflows/release.yml",
                  "issued_at_unix": 1_800_000_000, "expires_at_unix": 1_800_000_000 + 30 * 86400}
        for name in GATE.EXPECTED_MANIFESTS:
            manifest = json.loads((self.manifests / name).read_bytes())
            manifest.update(version="0.0.1", channel="rc", prerelease=True)
            (self.manifests / name).write_bytes(json.dumps(manifest).encode())
            self.release.manifests[name] = receipts.sha((self.manifests / name).read_bytes())
        self.record = self.release.record()
        lib = GATE.release_policy
        target = self.root / "policy.manifest.json"
        for name in GATE.EXPECTED_MANIFESTS:
            with self.subTest(name=name):
                target.write_bytes(lib.with_policy((self.manifests / name).read_bytes(), policy))
                self.check(signed_manifest=target)
        reviewed = json.loads((self.manifests / "client-release.manifest.json").read_bytes())
        for change in ({"extra": True}, {"arch": "aarch64"}, {"release_policy": {**policy, "sequence": "9"}},
                       {"release_policy": {**policy, "expires_at_unix": policy["expires_at_unix"] + 1}},
                       {"release_policy": {**policy, "tag": "v0.0.2-rc.2"}}):
            with self.subTest(change=sorted(change)):
                bad = {**reviewed, "release_policy": policy, **change}
                target.write_bytes(lib.canonical(bad))
                with self.assertRaisesRegex(GATE.Refused, "signed_manifest_not_in_reviewed_set"):
                    self.check(signed_manifest=target)
        # Not the canonical form release.yml writes: refused.
        target.write_bytes(json.dumps({**reviewed, "release_policy": policy}).encode())
        with self.assertRaisesRegex(GATE.Refused, "signed_manifest_not_in_reviewed_set"):
            self.check(signed_manifest=target)

    def test_unprovisioned_production_key_fails_even_with_valid_test_signature(self):
        raw, signature = self.signed()
        with self.assertRaisesRegex(GATE.Refused, "unprovisioned"):
            GATE.verify(raw, signature, self.public_bytes, self.source,
                        self.manifests, trusted_key_sha256="0" * 64, openssl_bin=OPENSSL)
        self.assertRegex(GATE.TRUSTED_REVIEWER_KEY_SHA256, GATE.HEX64)
        # Whatever the tree pins, a key made here is not it.
        with self.assertRaisesRegex(GATE.Refused, "independent_reviewer_key_(unprovisioned|mismatch)"):
            GATE.verify(raw, signature, self.public_bytes, self.source,
                        self.manifests, openssl_bin=OPENSSL)

    def test_wrong_source_profile_result_or_artifact_refuses(self):
        for field, value in (("source_sha", "2" * 40), ("profile_id", "chrome-other"),
                             ("status", "FAIL"), ("comparison", "unknown"),
                             ("schema", "aegis_private_chrome_canonical_ja4_release_v2"),
                             ("ja4_rule", "as-tshark-prints"), ("recipe_sha256", "2" * 64)):
            with self.subTest(field=field):
                bad = copy.deepcopy(self.record)
                bad[field] = value
                with self.assertRaises(GATE.Refused):
                    self.check(bad)
        bad = copy.deepcopy(self.record)
        bad["bundle_archives"]["client-release.manifest-aarch64.json"] = "3" * 64
        with self.assertRaisesRegex(GATE.Refused, "artifact"):
            self.check(bad)

    def refuses(self, reason, change, **more):
        bad = copy.deepcopy(self.record)
        change(bad)
        with self.assertRaisesRegex(GATE.Refused, reason):
            self.check(bad, **more)

    def test_every_hash_of_the_receipt_is_recomputed_from_its_preimage(self):
        def entry(field, value):
            return lambda record: record["clients"]["aarch64"].update({field: value})
        for field in ("archive_sha256", "hello_sha256", "canonical_sha256"):
            self.refuses("does_not_match_its_hello", entry(field, "3" * 64))
        self.refuses("does_not_match_its_hello", entry("ja4", "t13d1517h2_8daaf6152771_4980c97edce0"))
        self.refuses("client_entry_invalid", entry("program_sha256", "x"))
        self.refuses("client_entry_invalid", entry("hello_b64", "!"))
        self.refuses("client_entry_invalid", lambda record: record["clients"]["aarch64"].update(extra="1"))
        self.refuses("both_architectures", lambda record: record["clients"].pop("aarch64"))
        for field, value in (("canonical_sha256", "3" * 64), ("ja4", "t13d1517h2_8daaf6152771_4980c97edce0")):
            self.refuses("committed_chrome_family", lambda record: record["reference"].update({field: value}))
        self.refuses("second_reader", lambda record: record["second_reader"].update(ja4="t13d1517h2_0_0"))
        self.refuses("second_reader", lambda record: record["second_reader"].update(name="other"))

    def test_a_hello_that_differs_from_chrome_refuses_even_with_consistent_hashes(self):
        chrome = self.release.chrome[1]
        extra = fixture.replaced(chrome, lambda rows: [*rows[:-1], (0x1234, b""), rows[-1]])
        longer = fixture.replaced(chrome, lambda rows: [(k, v + b"\0" if k == 0x0023 else v) for k, v in rows])
        for data in (fixture.without(chrome, 0xca34), fixture.without(chrome, 0x1b), extra, longer):
            def change(record, data=data):
                record["clients"]["x86_64"].update(
                    hello_b64=encoded(data), hello_sha256=receipts.sha(data), ja4=receipts.contract.ja4(data),
                    canonical_sha256=receipts.canonical_sha256(receipts.named(data)))
            self.refuses("client_hello_", change)

    def unnamed(self):
        self.release.reference = self.release.unnamed[0]
        self.release.hellos = {arch: self.release.unnamed[1] for arch in self.release.hellos}
        self.record = self.release.record()

    def test_clients_of_a_server_without_a_name_are_compared_with_chrome_opening_an_address(self):
        named = copy.deepcopy(self.record)
        self.unnamed()
        self.assertNotEqual(self.record["reference"]["ja4"], named["reference"]["ja4"])
        self.assertEqual(self.check(reference=self.release.reference, tshark=str(self.release.tshark))["status"], "PASS")
        # Without the name and with one more difference it is not Chrome; with another
        # kind of reference or of one client it is not one comparison.
        chrome = self.release.unnamed[1]
        for data in (fixture.without(chrome, 0xca34), fixture.without(chrome, 0x1b),
                     fixture.replaced(chrome, lambda rows: [*rows[:-1], (0x1234, b""), rows[-1]])):
            self.refuses("client_hello_", lambda record, data=data: record["clients"]["x86_64"].update(
                hello_b64=encoded(data), hello_sha256=receipts.sha(data), ja4=receipts.contract.ja4(data),
                canonical_sha256=receipts.canonical_sha256(data)))
        self.refuses("opening_something_else", lambda record: record.update(reference=named["reference"]))
        self.refuses("opening_something_else", lambda record: record["clients"].update(
            x86_64={**named["clients"]["x86_64"]}))
        self.refuses("second_reader", lambda record: record["second_reader"].update(ja4=named["second_reader"]["ja4"]))
        self.refuses("reference_bytes_differ", lambda record: None, reference=self.release.chrome[0])
        name = dict(receipts.contract.parse(self.release.chrome[0]).extensions)[0]
        twice = fixture.replaced(self.release.chrome[0], lambda rows: [*rows[:-1], (0, name), rows[-1]])
        with self.assertRaisesRegex(receipts.Refused, "client_hello_invalid|several_server_names"):
            receipts.member_of_family(twice, "x")

    def test_the_callers_server_name_and_chromes_own_randomness_do_not_matter(self):
        name = b"relay.lab.test"
        body = (len(name) + 3).to_bytes(2, "big") + b"\0" + len(name).to_bytes(2, "big") + name
        self.release.hellos["x86_64"] = fixture.replaced(
            self.release.chrome[0], lambda rows: [(k, body if k == 0 else v) for k, v in rows])
        self.assertEqual(self.check(self.release.record())["status"], "PASS")

    def test_archives_are_measured_and_hold_the_program_that_sent_the_hello(self):
        self.assertEqual(self.check(archive_dir=self.manifests)["status"], "PASS")
        self.refuses("another_program", lambda record: record["clients"]["x86_64"].update(program_sha256="4" * 64),
                     archive_dir=self.manifests)
        for name in GATE.EXPECTED_MANIFESTS:
            path = self.manifests / self.release.names[name]
            kept = path.read_bytes()
            path.write_bytes(kept + b" ")
            with self.assertRaisesRegex(GATE.Refused, "archive_digest_mismatch"):
                self.check(archive_dir=self.manifests)
            path.unlink()
            with self.assertRaises(OSError):
                self.check(archive_dir=self.manifests)
            path.write_bytes(kept)
        # An operator archive with another client is another release.
        operator = self.manifests / self.release.names["release.manifest.json"]
        fixture.archive(operator, b"another program")
        self.release.write()
        with self.assertRaisesRegex(GATE.Refused, "another_program"):
            self.check(self.release.record(), archive_dir=self.manifests)
        fixture.archive(operator, b"one", (("y/bin/aegis-client", b"two"),))
        self.release.write()
        with self.assertRaisesRegex(GATE.Refused, "not_unique"):
            self.check(self.release.record(), archive_dir=self.manifests)

    def test_reference_bytes_and_the_second_reader_are_checked_where_they_are(self):
        self.check(reference=self.release.reference, tshark=str(self.release.tshark))
        with self.assertRaisesRegex(GATE.Refused, "reference_bytes_differ"):
            self.check(reference=self.release.chrome[1])
        self.release.tshark.write_text(self.release.tshark.read_text() + "\n")
        with self.assertRaisesRegex(GATE.Refused, "second_reader_differs"):
            self.check(reference=self.release.reference, tshark=str(self.release.tshark))
        self.release.tshark.write_text(self.release.tshark.read_text().replace("h.ciphers if", "h.ciphers[2:] if"))
        with self.assertRaisesRegex(GATE.Refused, "second_reader_disagrees"):
            self.check(tshark=str(self.release.tshark))

    def test_wrong_key_signature_and_manifest_refuse(self):
        raw, signature = self.signed()
        changed = bytearray(signature)
        changed[0] ^= 1
        with self.assertRaisesRegex(GATE.Refused, "signature"):
            GATE.verify(raw, bytes(changed), self.public_bytes, self.source,
                        self.manifests, trusted_key_sha256=self.pin,
                        openssl_bin=OPENSSL)
        with self.assertRaisesRegex(GATE.Refused, "key_mismatch"):
            GATE.verify(raw, signature, self.public_bytes, self.source,
                        self.manifests, trusted_key_sha256="1" * 64,
                        openssl_bin=OPENSSL)
        path = self.manifests / "client-release.manifest.json"
        path.unlink()
        path.symlink_to(self.root / "receipt.json")
        with self.assertRaises(OSError):
            self.check()

    def test_missing_secret_and_duplicate_claim_refuse(self):
        with mock.patch.dict("os.environ", {}, clear=True):
            with self.assertRaisesRegex(GATE.Refused, "missing"):
                GATE.decode_env("AEGIS_CHROME_PARITY_RECEIPT_B64", 4096)
        duplicate = b'{"schema":"a","schema":"b"}'
        with self.assertRaisesRegex(GATE.Refused, "duplicate"):
            GATE.parse_json(duplicate, 4096)

    def test_reviewer_key_cannot_be_overridden_through_environment(self):
        raw, signature = self.signed()
        with mock.patch.dict("os.environ", {
            "AEGIS_CHROME_PARITY_RECEIPT_B64": encoded(raw),
            "AEGIS_CHROME_PARITY_SIGNATURE_B64": encoded(signature),
            "AEGIS_CHROME_PARITY_REVIEW_PUBKEY_B64": encoded(self.public_bytes),
            "AEGIS_CHROME_PARITY_REVIEW_KEY_SHA256": self.pin,
        }):
            with mock.patch("sys.argv", ["verify", "--source-sha", self.source,
                                         "--manifest-dir", str(self.manifests)]):
                output = io.StringIO()
                with contextlib.redirect_stderr(output):
                    self.assertEqual(GATE.main(), 1)
                self.assertRegex(output.getvalue(), "independent_reviewer_key_(unprovisioned|mismatch)")

    def test_openssl_is_a_fixed_program_that_can_verify_raw_ed25519(self):
        path = GATE.ed25519_openssl()
        if path is not None:
            raw, signature = self.signed()
            GATE.verify_signature(raw, signature, self.public_bytes, path)
            with self.assertRaisesRegex(GATE.Refused, "signature_invalid"):
                GATE.verify_signature(raw + b" ", signature, self.public_bytes, path)
        with mock.patch.dict("os.environ", {"PATH": str(self.root)}):
            self.assertEqual(GATE.ed25519_openssl(), path)
        with mock.patch.object(GATE.sys, "platform", "linux"):
            self.assertIn(GATE.ed25519_openssl(), ("/usr/bin/openssl", None))
        empty = subprocess.CompletedProcess([], 0, b"", b"")
        with mock.patch.object(GATE.subprocess, "run", return_value=empty):
            self.assertIsNone(GATE.ed25519_openssl())

    def test_local_signer_refuses_release_without_parity_even_with_test_key(self):
        manifest = self.root / "release.manifest.json"
        manifest.write_text('{"schema":"aegis_linux_release_manifest_v1","platform":"linux"}\n')
        signer = ROOT / "scripts/sign-release-manifest.sh"
        base = {**os.environ, "AEGIS_MANIFEST_SIGNING_KEY": str(self.key)}
        base.pop("AEGIS_MANIFEST_SIGNING_PURPOSE", None)
        blocked = subprocess.run(["bash", str(signer), str(manifest)],
                                 env=base, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(blocked.returncode, 0)
        self.assertFalse((self.root / "release.manifest.json.sig").exists())
        source = signer.read_text()
        self.assertNotIn("fixture)", source)

    def test_local_signer_accepts_each_exact_reviewed_linux_manifest_with_test_key(self):
        repo = self.root / "fixture-repo"
        (repo / "scripts/security").mkdir(parents=True)
        signer = repo / "scripts/sign-release-manifest.sh"
        verifier = repo / "scripts/security/verify_private_chrome_parity_release.py"
        for relative in (*receipts.RECIPE, "scripts/lib/chrome157_hello_contract.py"):
            (repo / relative).parent.mkdir(parents=True, exist_ok=True)
            (repo / relative).write_bytes((ROOT / relative).read_bytes())
        signer.write_bytes((ROOT / "scripts/sign-release-manifest.sh").read_bytes())
        source = SCRIPT.read_text()
        source, pins = re.subn(r'(?m)^TRUSTED_REVIEWER_KEY_SHA256 = ("0" \* 64|"[0-9a-f]{64}")$',
                               f'TRUSTED_REVIEWER_KEY_SHA256 = "{self.pin}"', source)
        source, programs = re.subn(r"openssl_bin = ed25519_openssl\(\)", f"openssl_bin = {str(OPENSSL)!r}", source)
        self.assertEqual((pins, programs), (1, 1))
        verifier.write_text(source)
        subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=Fixture",
                        "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture"],
                       check=True, capture_output=True)
        source_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        self.release.source = source_sha
        self.release.write()
        self.record = self.release.record()
        # The recipe covers the gate itself, so a receipt belongs to one pinned reviewer.
        self.assertNotEqual(self.record["recipe_sha256"], receipts.recipe_sha256(repo))
        self.record["recipe_sha256"] = receipts.recipe_sha256(repo)
        raw, signature = self.signed()
        env = {**os.environ, "AEGIS_MANIFEST_SIGNING_KEY": str(self.key),
               "AEGIS_CHROME_PARITY_RECEIPT_B64": encoded(raw),
               "AEGIS_CHROME_PARITY_SIGNATURE_B64": encoded(signature),
               "AEGIS_CHROME_PARITY_REVIEW_PUBKEY_B64": encoded(self.public_bytes),
               "RUNNER_TEMP": str(self.root)}
        for name in GATE.EXPECTED_MANIFESTS:
            with self.subTest(name=name):
                manifest = self.manifests / name
                outcome = subprocess.run(["bash", str(signer), str(manifest)], env=env,
                                         capture_output=True, text=True, timeout=10)
                self.assertEqual(outcome.returncode, 0, outcome.stderr)
                subprocess.run([OPENSSL, "pkeyutl", "-verify", "-pubin", "-inkey",
                                str(self.public), "-rawin", "-in", str(manifest),
                                "-sigfile", str(manifest) + ".sig"],
                               check=True, capture_output=True, timeout=10)
        # The local signer measures the archives next to the manifests.
        target = self.manifests / "release.manifest.json"
        (self.manifests / "release.manifest.json.sig").unlink()
        broken = self.manifests / self.release.names["client-release.manifest-aarch64.json"]
        broken.write_bytes(broken.read_bytes() + b" ")
        outcome = subprocess.run(["bash", str(signer), str(target)], env=env, capture_output=True, text=True, timeout=10)
        self.assertIn("archive_digest_mismatch", outcome.stderr)
        self.assertFalse((self.manifests / "release.manifest.json.sig").exists())


if __name__ == "__main__":
    unittest.main()
