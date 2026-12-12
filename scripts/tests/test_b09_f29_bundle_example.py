"""F29: inspect the extracted bundle, not a source cp string as payload proof."""
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'scripts/test-public-example-transport-priority.py'
EXAMPLE = (ROOT / 'config.example.toml').read_bytes()


class BundleExample(unittest.TestCase):
    def invoke(self, root, optimized=False, extra=()):
        return subprocess.run([sys.executable, '-I', '-B', *(['-O'] if optimized else []),
                               str(SCRIPT), '--bundle-root', str(root), *extra],
                              capture_output=True, text=True, timeout=60)

    def candidate(self, raw=EXAMPLE):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        if raw is not None:
            (root / 'config.example.toml').write_bytes(raw)
        return root

    def test_exact_packaged_example_is_a_positive_control(self):
        self.assertEqual(self.invoke(self.candidate()).returncode, 0)

    def test_source_only_invocation_remains_a_positive_control(self):
        run = subprocess.run([sys.executable, '-I', '-B', str(SCRIPT)], capture_output=True, timeout=60)
        self.assertEqual(run.returncode, 0)

    def test_packaged_active_legacy_is_not_validated_by_clean_source(self):
        raw = EXAMPLE.replace(b'transport_priority = [', b'transport_priority = ["legacy_tls", ', 1)
        self.assertNotEqual(raw, EXAMPLE)
        self.assertNotEqual(self.invoke(self.candidate(raw)).returncode, 0,
                            'clean source incorrectly attested a legacy-active bundle example')

    def test_missing_packaged_example_is_not_a_source_pass(self):
        self.assertNotEqual(self.invoke(self.candidate(None)).returncode, 0,
                            'bundle without an example was accepted by source-only checks')

    def test_packaged_bytes_must_match_the_builder_copy_contract(self):
        self.assertNotEqual(self.invoke(self.candidate(EXAMPLE + b'\n# synthetic change\n')).returncode, 0,
                            'different packaged bytes silently borrowed source example approval')

    def test_symlink_member_cannot_borrow_an_external_example(self):
        root = self.candidate(None)
        (root / 'config.example.toml').symlink_to(ROOT / 'config.example.toml')
        self.assertNotEqual(self.invoke(root).returncode, 0,
                            'symlink member was accepted instead of held regular bundle bytes')

    def test_optimized_python_cannot_skip_artifact_validation(self):
        raw = EXAMPLE.replace(b'transport_priority = [', b'transport_priority = ["legacy_tls", ', 1)
        self.assertNotEqual(self.invoke(self.candidate(raw), optimized=True).returncode, 0,
                            'optimized Python skipped the default transport gate')

    def test_unknown_option_is_not_silently_ignored(self):
        self.assertNotEqual(self.invoke(self.candidate(), extra=('--unknown',)).returncode, 0,
                            'unknown artifact-check arguments were ignored')

    def test_positive_receipt_does_not_claim_wire_or_installed_acceptance(self):
        receipt = json.loads(self.invoke(self.candidate()).stdout)
        self.assertEqual(receipt['scope'], 'extracted_bundle_example_only')
        for flag in ('qualified', 'installed', 'wire_measured'):
            self.assertIs(receipt[flag], False)

    def test_alias_directory_is_not_a_canonical_bundle_root(self):
        root = self.candidate()
        alias = root / 'alias'
        alias.symlink_to(root, target_is_directory=True)
        self.assertNotEqual(self.invoke(alias).returncode, 0)

    def test_hardlinked_member_is_refused(self):
        root = self.candidate()
        os.link(root / 'config.example.toml', root / 'second-name')
        self.assertNotEqual(self.invoke(root).returncode, 0)

    def test_writable_parent_or_member_is_refused(self):
        for member in (False, True):
            root = self.candidate()
            (root / 'config.example.toml' if member else root).chmod(0o777)
            with self.subTest(member=member):
                self.assertNotEqual(self.invoke(root).returncode, 0)

    def test_fifo_member_refuses_without_waiting_for_a_writer(self):
        root = self.candidate(None)
        os.mkfifo(root / 'config.example.toml', 0o600)
        self.assertNotEqual(self.invoke(root).returncode, 0)

    def test_oversized_member_refuses(self):
        self.assertNotEqual(self.invoke(self.candidate(b'#' * (128 * 1024 + 1))).returncode, 0)

    def test_malformed_or_wrong_shaped_toml_is_a_fixed_refusal(self):
        for raw in (b'not valid TOML', b'[relay]\ntransport_priority=1\n', b'\xff'):
            with self.subTest(size=len(raw)):
                run = self.invoke(self.candidate(raw))
                self.assertEqual(run.returncode, 1)
                self.assertEqual(run.stdout, 'REFUSED: default transport example contract\n')
                self.assertEqual(run.stderr, '')
