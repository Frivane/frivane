#!/usr/bin/env python3
"""Synthetic credential containment and redacted-diagnostic contracts."""
from pathlib import Path
import importlib.util
import json
import os
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("evidence_guard", Path(__file__).with_name("check-tracked-evidence-secrets.py"))
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


class EvidenceGuardTests(unittest.TestCase):
    def check(self, content, name="scripts/tests/fixtures/evidence/fixture/client.toml"):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / name
            path.parent.mkdir(parents=True)
            path.write_text(content)
            return guard.scan(root, [name])

    def test_live_shaped_toml_and_json_rejected_without_value_in_diagnostic(self):
        value = "c0" * 32  # Synthetic, never used as a credential.
        for content in (f'auth_token = "{value}"', f'{{"auth_token": "{value}"}}'):
            report = self.check(content)
            self.assertEqual(report["findings"][0]["kind"], "unredacted_relay_credential")
            self.assertNotIn(value, json.dumps(report))

    def test_private_url_and_key_rejected_without_contents(self):
        for name, content, kind in (
            ("scripts/tests/fixtures/evidence/x/bundle-url.private", "https://example.invalid/private/SYNTHETIC", "private_bundle_url"),
            ("scripts/tests/fixtures/evidence/x/key.pem", "-----BEGIN PRIVATE KEY-----\nSYNTHETIC", "private_key_material"),
            ("scripts/tests/fixtures/evidence/x/.env.local", "-----BEGIN RSA PRIVATE KEY-----\nSYNTHETIC", "private_key_material"),
        ):
            report = self.check(content, name)
            self.assertEqual(report["findings"][0]["kind"], kind)
            self.assertNotIn("SYNTHETIC", json.dumps(report))

    def test_semantic_toml_quoted_keys_and_multiline_values_are_rejected(self):
        value = "c0" * 32
        for key in ('auth_token', '"auth_token"', "'auth_token'", '"\\u0061uth_token"'):
            for quoted in ('"' + value + '"', "'" + value + "'",
                           '"""\n' + value + '"""', "'''\n" + value + "'''"):
                report = self.check('[relay]\n' + key + ' = ' + quoted + '\n')
                self.assertTrue(report["findings"], "valid TOML credential must be refused")
                self.assertNotIn(value, json.dumps(report))

    def test_semantic_json_escaped_keys_and_values_are_rejected(self):
        value = "c0" * 32
        encoded = '{"relay":{"\\u0061uth_token":"' + value + '"}}'
        report = self.check(encoded, "scripts/tests/fixtures/evidence/fixture/client.json")
        self.assertTrue(report["findings"])
        self.assertNotIn(value, json.dumps(report))

    def test_explicit_redactions_and_empty_token_admitted(self):
        for content in ('auth_token = ""', 'auth_token="REDACTED_RELAY_CREDENTIAL"', 'auth_token="<REDACTED>"'):
            self.assertEqual(self.check(content)["findings"], [])
        report = self.check("https://redacted.invalid/private-bundle-url-removed", "scripts/tests/fixtures/evidence/x/bundle-url.private")
        self.assertEqual(report["findings"], [])

    def test_misleading_redaction_prefix_not_admitted(self):
        self.assertTrue(self.check('auth_token="REDACTED_followed.by.real.material"')["findings"])

    def test_parser_source_is_not_mistaken_for_a_literal_configuration(self):
        self.assertEqual(self.check("token = text.split('auth_token = \\\"').split('\\\"')[0]", "scripts/tests/fixtures/evidence/x/parser.py")["findings"], [])
        self.assertEqual(self.check('auth_token="${AEGIS_TEST_AUTH_TOKEN}"', "scripts/tests/fixtures/evidence/x/template.sh")["findings"], [])
        self.assertTrue(self.check('auth_token="secret-${AEGIS_TEST_AUTH_TOKEN}"', "scripts/tests/fixtures/evidence/x/template.sh")["findings"])

    def test_windows_unicode_configuration_is_inspected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "scripts/tests/fixtures/evidence/x/client.log"
            path.parent.mkdir(parents=True)
            path.write_bytes(('auth_token = "' + "c0" * 32 + '"').encode("utf-16"))
            self.assertEqual(guard.scan(root, ["scripts/tests/fixtures/evidence/x/client.log"])["findings"][0]["kind"], "unredacted_relay_credential")

    def test_oversized_text_refuses_without_a_history_claim(self):
        report = self.check("x" * (guard.MAX_TEXT_BYTES + 1))
        self.assertEqual(report["inspected_files"], 0)
        self.assertEqual(report["excluded_binary_large_or_other_files"], 0)
        self.assertEqual(report["findings"][0]["kind"], "oversized_text_evidence")
        self.assertFalse(report["history_archives_and_credential_revocation_verified"])

    def test_oversized_recognized_text_with_synthetic_credential_refuses(self):
        marker = "SYNTHETIC_INERT_MARKER"
        report = self.check("x" * guard.MAX_TEXT_BYTES + '\nauth_token="' + marker + '"')
        self.assertEqual(report["findings"][0]["kind"], "oversized_text_evidence")
        self.assertNotIn(marker, json.dumps(report))

    def test_oversized_secret_shaped_filename_is_opaque(self):
        marker = "cfat_" + "INVALID" * 8  # Synthetic filename only.
        name = "scripts/tests/fixtures/evidence/x/" + marker + ".txt"
        report = self.check("x" * (guard.MAX_TEXT_BYTES + 1), name)
        self.assertEqual(report["findings"], [
            {"file_index": 1, "kind": "oversized_text_evidence"}
        ])
        self.assertNotIn(marker, json.dumps(report))

    def test_tracked_symlink_and_symlink_ancestor_refuse_opaquely(self):
        marker = "cfat_" + "INVALID" * 8  # Synthetic filename only.
        name = "scripts/tests/fixtures/evidence/x/" + marker + ".txt"
        for ancestor in (False, True):
            with self.subTest(ancestor=ancestor), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                outside = root / "outside"
                outside.mkdir()
                (outside / (marker + ".txt")).write_text("ordinary text")
                path = root / name
                if ancestor:
                    path.parent.parent.mkdir(parents=True)
                    path.parent.symlink_to(outside, target_is_directory=True)
                else:
                    path.parent.mkdir(parents=True)
                    path.symlink_to(outside / (marker + ".txt"))
                report = guard.scan(root, [name])
                self.assertEqual(report["findings"], [
                    {"file_index": 1, "kind": "evidence_text_unreadable"}
                ])
                self.assertEqual(report["excluded_binary_large_or_other_files"], 0)
                self.assertNotIn(marker, json.dumps(report))

    def test_name_swap_after_held_read_refuses_without_disclosure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            name = "scripts/tests/fixtures/evidence/x/receipt.txt"
            path = root / name
            path.parent.mkdir(parents=True)
            path.write_text("ordinary text")
            outside = root / "SYNTHETIC_SECRET.txt"
            outside.write_text('auth_token = "' + "c0" * 32 + '"')
            original_path_open = Path.open
            original_os_open = os.open
            swapped = False

            def swap():
                nonlocal swapped
                if not swapped:
                    swapped = True
                    path.unlink()
                    path.symlink_to(outside)

            def old_read(target, *args, **kwargs):
                if target == path:
                    swap()  # Old Path.stat has completed; Path.open follows the new name.
                return original_path_open(target, *args, **kwargs)

            def held_read(target, *args, **kwargs):
                if target == path.name and kwargs.get("dir_fd") is not None:
                    swap()  # New read has a held parent and refuses this symlink.
                return original_os_open(target, *args, **kwargs)

            with mock.patch.object(Path, "open", old_read), \
                    mock.patch.object(os, "open", held_read), \
                    mock.patch.object(os, "supports_dir_fd", os.supports_dir_fd | {held_read}):
                report = guard.scan(root, [name])
            self.assertTrue(swapped)
            self.assertEqual(report["findings"], [
                {"file_index": 1, "kind": "evidence_text_unreadable"}
            ])
            self.assertNotIn("c0" * 32, json.dumps(report))

    def test_platform_without_dirfd_refuses_recognized_evidence_opaquely(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            name = "scripts/tests/fixtures/evidence/x/receipt.txt"
            path = root / name
            path.parent.mkdir(parents=True)
            path.write_text("ordinary text")
            with mock.patch.object(os, "supports_dir_fd", frozenset()):
                report = guard.scan(root, [name])
            self.assertEqual(report["findings"], [
                {"file_index": 1, "kind": "evidence_text_unreadable"}
            ])
            self.assertEqual(report["inspected_files"], 0)

    def test_all_legacy_findings_hide_credential_shaped_filename(self):
        marker = "cfat_" + "INVALID" * 8  # Synthetic filename only.
        base = "scripts/tests/fixtures/evidence/x/"
        cases = (
            (base + marker + ".txt", None, "evidence_text_unreadable"),
            (base + marker + ".toml", 'auth_token="SYNTHETIC_INERT_MARKER"',
             "unredacted_relay_credential"),
            (base + marker + ".pem", "-----BEGIN PRIVATE KEY-----\nSYNTHETIC",
             "private_key_material"),
            (base + marker + "/bundle-url.private",
             "https://example.invalid/private/SYNTHETIC", "private_bundle_url"),
        )
        for name, content, kind in cases:
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                if content is not None:
                    path = root / name
                    path.parent.mkdir(parents=True)
                    path.write_text(content)
                report = guard.scan(root, [name])
                self.assertEqual(report["findings"], [{"file_index": 1, "kind": kind}])
                self.assertNotIn(marker, json.dumps(report))


if __name__ == "__main__":
    unittest.main()
