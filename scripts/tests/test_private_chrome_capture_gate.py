"""Public source must not compile or read a private captured ClientHello."""

import hashlib
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
import unittest.mock


ROOT = Path(__file__).resolve().parents[2]
RUST = ROOT / "tools/measure/src/client_hello_family.rs"
SHELL = ROOT / "scripts/test-chrome-canonical-ja4-parity-contract.sh"
WORKFLOW = ROOT / ".github/workflows/ci.yml"
SWEEP = ROOT / "scripts/run-unwired-contracts.sh"
HELPER = ROOT / "scripts/lib/private_chrome_capture_custody.py"
PRIVATE_LEAF = "chrome-151-clienthello.raw"
SPEC = importlib.util.spec_from_file_location("private_chrome_capture_custody", HELPER)
CUSTODY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CUSTODY)


class PrivateCaptureGate(unittest.TestCase):
    def test_rust_private_capture_is_runtime_gated_and_pinned(self):
        source = RUST.read_text()
        self.assertNotIn("include_bytes!(\n            \"../../../scripts/tests/fixtures/evidence/live/2026-08-10", source)
        self.assertIn("AEGIS_PRIVATE_CHROME151_CLIENTHELLO", source)
        self.assertIn("AEGIS_PRIVATE_CHROME151_SHA256", source)
        self.assertNotIn(PRIVATE_LEAF, source)
        self.assertIn("private_chrome_capture_custody.py", source)
        self.assertNotIn("std::fs::read(&path)", source)

    def test_shell_private_capture_is_runtime_gated_and_pinned(self):
        source = SHELL.read_text()
        self.assertIn("AEGIS_PRIVATE_CHROME157_CLIENTHELLO", source)
        self.assertIn("AEGIS_PRIVATE_CHROME157_SHA256", source)
        self.assertNotIn(PRIVATE_LEAF, source)
        self.assertIn("private_chrome_capture_custody.py", source)
        self.assertIn("private Chrome capture not supplied", source)

    def test_shell_compares_the_enrolled_path_with_the_capture_and_claims_nothing_more(self):
        source = SHELL.read_text()
        self.assertIn("enrolled_outer_clienthello_is_the_live_chrome_157_family", source)
        self.assertIn('"${WORK}/reference.raw" "${WORK}/enrolled.raw" "${TSHARK}" || fail', source)
        self.assertNotIn("tls-probe --addr", source)
        self.assertEqual(source.count('echo "PASS:'), 1)
        self.assertIn("(ClientHello only)", source)
        self.assertNotIn('"identical to live Chrome"\n', source.split("PASS:")[-1])
        fixture = ROOT / "aegis-chrome-profile/fixtures/chrome-157-tcp-clienthellos-sni.hex"
        records = [bytes.fromhex(line) for line in fixture.read_text().split() if line.startswith("1603")]
        spec = importlib.util.spec_from_file_location("chrome_parity_receipt", ROOT / "scripts/lib/chrome_parity_receipt.py")
        compare = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compare)
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            fake = base / "tshark"
            fake.write_text("#!/bin/sh\nexit 1\n")
            fake.chmod(0o755)
            (base / "a").write_bytes(records[0])
            (base / "b").write_bytes(compare.contract.without(records[1], 0xca34))
            self.assertEqual(compare.main([str(base / "a"), str(base / "b"), str(fake)]), 1)
            (base / "b").write_bytes(records[1])
            self.assertEqual(compare.main([str(base / "a"), str(base / "b"), str(fake)]), 1, "a second reader is required")
            with unittest.mock.patch.object(compare, "tshark_ja4", side_effect=lambda record, _: compare.contract.ja4(record)):
                self.assertEqual(compare.main([str(base / "a"), str(base / "b"), str(fake)]), 0)

    def test_parent_symlink_and_leaf_swap_refuse_before_private_path_read(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            private = directory / "private"
            private.mkdir(mode=0o700)
            capture = private / "capture.raw"
            capture.write_bytes(b"synthetic held record")
            capture.chmod(0o600)
            outside = private / "outside.raw"
            outside.write_bytes(b"synthetic outside record")
            outside.chmod(0o600)
            expected = hashlib.sha256(capture.read_bytes()).hexdigest()
            self.assertEqual(CUSTODY.read_private_capture(capture, expected),
                             b"synthetic held record")

            alias = directory / "alias"
            alias.symlink_to(private, target_is_directory=True)
            # The r1 leaf-only O_NOFOLLOW route traversed this parent alias.
            old_fd = os.open(alias / "capture.raw", os.O_RDONLY | os.O_NOFOLLOW)
            try:
                self.assertEqual(os.read(old_fd, 64), b"synthetic held record")
            finally:
                os.close(old_fd)
            with self.assertRaises((OSError, ValueError)):
                CUSTODY.read_private_capture(alias / "capture.raw", expected)

            preserved = private / "preserved.raw"

            def swap_leaf():
                capture.rename(preserved)
                capture.symlink_to(outside)

            with self.assertRaises((OSError, ValueError)):
                CUSTODY.read_private_capture(capture, expected, before_read=swap_leaf)
            self.assertEqual(preserved.read_bytes(), b"synthetic held record")

    def test_missing_private_capture_fails_and_public_ci_makes_no_parity_claim(self):
        environment = os.environ.copy()
        environment.pop("AEGIS_PRIVATE_CHROME157_CLIENTHELLO", None)
        environment.pop("AEGIS_PRIVATE_CHROME157_SHA256", None)
        result = subprocess.run(["bash", str(SHELL)], env=environment,
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("private Chrome capture not supplied", result.stderr)
        workflow = WORKFLOW.read_text()
        self.assertNotIn("bash scripts/test-chrome-canonical-ja4-parity-contract.sh",
                         workflow)
        self.assertIn("structural JA4 checks", workflow)

    def test_public_sweep_excludes_private_parity_by_name_with_reason(self):
        # Removing the named CI step put the contract into the generic sweep,
        # where its intended fail-closed refusal failed public CI. The sweep
        # must exclude it by name, state why and keep running the contract
        # file nowhere in public workflows.
        sweep = SWEEP.read_text()
        block = sweep.split("declare -a EXCLUDE=(", 1)[1].split("\n)\n", 1)[0]
        entries = [line.strip().strip('"') for line in block.splitlines()
                   if line.strip().startswith('"chrome-canonical-ja4-parity:')]
        self.assertEqual(len(entries), 1, entries)
        reason = entries[0].split(":", 1)[1]
        self.assertIn("private", reason)
        self.assertIn("fails closed", reason)
        self.assertIn("never to public CI", reason)
        self.assertIn("contract: %s EXCLUDED (%s)", sweep)
        for workflow in WORKFLOW.parent.glob("*.yml"):
            self.assertNotIn(SHELL.name, workflow.read_text(), workflow.name)

    def test_private_reader_copies_exact_bytes_once_to_mode_0600(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            source = directory / "synthetic.raw"
            source.write_bytes(b"synthetic private record")
            source.chmod(0o600)
            output = directory / "copy.raw"
            pin = hashlib.sha256(source.read_bytes()).hexdigest()
            command = [sys.executable, str(HELPER), str(source), pin, str(output)]
            subprocess.run(command, check=True, capture_output=True, text=True)
            self.assertEqual(output.read_bytes(), source.read_bytes())
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
            again = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(again.returncode, 0)


if __name__ == "__main__":
    unittest.main()
