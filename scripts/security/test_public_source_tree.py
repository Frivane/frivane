#!/usr/bin/env python3
"""Inert temporary fixtures only; never inspect the working source tree."""

import contextlib
from datetime import datetime, timedelta, timezone
import gzip
import zipfile
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    "public_source_tree", Path(__file__).with_name("check-public-source-tree.py")
)
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)
INVALID_PRIVATE_VALUE = "INVALID_PRIVATE_EXACT_MARKER_1"


def synthetic_reviews(payload, domains=()):
    """Only inert test controls get synthetic people/deadlines, never real ones."""
    payload.setdefault("schema", "aegis-public-tree-exceptions/2")
    sections = {name: payload.get(name, ()) for name in GATE.EXCEPTION_SECTIONS}
    sections["approved_domains"] = domains
    payload["reviews"] = {
        name: {key: {"owner": "synthetic-reviewer",
                     "expiry": (datetime.now(timezone.utc) + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "reason": "Inert %s case for %s; exercises only isolated scanner fixtures." % (name, key)} for key in entries}
        for name, entries in sections.items()
    }
    return payload


class PublicSourceTreeTests(unittest.TestCase):
    def setUp(self):
        # macOS /tmp can be a symlink: fixture parents themselves must be real.
        self.temp = tempfile.TemporaryDirectory(
            prefix="aegis-public-tree-inert-", dir=os.path.realpath(tempfile.gettempdir())
        )
        self.base = Path(self.temp.name)
        self.tree = self.base / "candidate"
        self.tree.mkdir()
        self.manifest = self.base / "manifest.json"
        self.denylist = self.base / "private-denylist.json"
        self.controls()

    def tearDown(self):
        self.temp.cleanup()

    def controls(self, manifest=None, denylist=None):
        self.manifest.write_text(json.dumps(
            ["README.md"] if manifest is None else manifest
        ), encoding="utf-8")
        self.denylist.write_text(json.dumps(
            [INVALID_PRIVATE_VALUE] if denylist is None else denylist
        ), encoding="utf-8")

    def write(self, relative="README.md", text="Approved inert example.\n"):
        path = self.tree / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(text, bytes):
            path.write_bytes(text)
        else:
            path.write_text(text, encoding="utf-8")
        return path

    def run_gate(self, tree=None, manifest=None, denylist=None):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = GATE.main([
                "--tree", str(self.tree if tree is None else tree),
                "--manifest-file", str(self.manifest if manifest is None else manifest),
                "--denylist-file", str(self.denylist if denylist is None else denylist),
            ])
        return code, json.loads(output.getvalue()), output.getvalue()

    def classes(self, result):
        return {item["class"] for item in result["findings"]}

    def assert_failure(self, category, **kwargs):
        code, result, output = self.run_gate(**kwargs)
        self.assertNotEqual(code, 0)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn(category, self.classes(result))
        return result, output

    def test_exact_nested_manifest_passes_utf8_text_and_empty_files(self):
        self.controls(["README.md", "src/example.rs", "empty.txt"])
        self.write(text="Approved café example.\nhttps://example.invalid/docs\n")
        self.write("src/example.rs", "// Inert example.\n")
        self.write("empty.txt", "")
        code, result, output = self.run_gate()
        self.assertEqual(code, 0)
        self.assertEqual(result, {"status": "PASS", "checked_files": 3, "findings": []})
        self.assertNotIn(str(self.base), output)

    def test_manifest_file_must_be_present(self):
        self.assert_failure("missing-manifest-file")

    def test_personal_home_paths_refuse_without_private_list_match(self):
        for prefix in ('Users', 'home'):
            private_path = '/' + prefix + '/synthetic-operator/source'
            self.write(text=private_path)
            _, output = self.assert_failure('personal-home-path')
            self.assertNotIn(private_path, output)

    def test_gzip_does_not_hide_personal_home_from_general_check(self):
        path = '/' + 'home/synthetic-fixture/source'
        self.write(text=gzip.compress(path.encode(), mtime=0))
        _, output = self.assert_failure('personal-home-path')
        self.assertNotIn(path, output)

    def test_zip_and_packed_packet_addresses_cannot_bypass_external_denylist(self):
        self.controls(denylist=['192.0.2.73'])
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('nested/source', b'192.0.2.73')
        for body in (stream.getvalue(), b'\xd4\xc3\xb2\xa1' + bytes([192, 0, 2, 73])):
            self.write(text=body)
            _, output = self.assert_failure('denylist-content-match')
            self.assertNotIn('192.0.2.73', output)

    def test_only_trusted_exact_home_fixture_is_allowed_and_denylist_wins(self):
        relative = 'tools/macos/aegis-network-extension/src/menu_diagnostics_tests.rs'
        fixture = '/' + 'Users/fixture-owner'
        self.controls([relative])
        self.write(relative, fixture + '/example')
        trusted = self.base / 'trusted-homes.json'
        trusted.write_text(json.dumps({relative: {'forms': [fixture]}}))
        with patch.object(GATE, 'HOME_FIXTURES', trusted):
            code, _, _ = self.run_gate()
            self.assertEqual(code, 0)
            self.write(relative, fixture + '-different/example')
            self.assert_failure('personal-home-path')
            self.write(relative, fixture + '/example')
            self.controls([relative], [fixture])
            _, output = self.assert_failure('denylist-content-match')
            self.assertNotIn(fixture, output)

    def test_unknown_file_rejected_without_reading_it(self):
        self.write()
        self.write("unknown.txt", INVALID_PRIVATE_VALUE)
        result, output = self.assert_failure("unlisted-file")
        self.assertNotIn("denylist-content-match", self.classes(result))
        self.assertEqual(result["checked_files"], 1)
        self.assertNotIn(INVALID_PRIVATE_VALUE, output)

    def test_unknown_directory_rejected_without_descent(self):
        self.write()
        self.write("unknown/hidden.txt", INVALID_PRIVATE_VALUE)
        result, output = self.assert_failure("unlisted-directory")
        self.assertNotIn("denylist-content-match", self.classes(result))
        self.assertNotIn("hidden.txt", output)

    def test_empty_unknown_directory_also_rejected(self):
        self.write()
        (self.tree / "unknown").mkdir()
        self.assert_failure("unlisted-directory")

    def test_control_arrays_must_be_nonempty_unique_strings(self):
        self.write()
        invalid_arrays = [[], {}, "INVALID_EXAMPLE", [""], ["  "], [17], [["README.md"]], ["\ud800"], ["README.md", "README.md"]]
        for category, control in [("manifest", self.manifest), ("denylist", self.denylist)]:
            for invalid in invalid_arrays:
                with self.subTest(category=category, invalid=invalid):
                    self.controls()
                    control.write_text(json.dumps(invalid), encoding="utf-8")
                    result, output = self.assert_failure("invalid-" + category)
                    self.assertEqual(result["checked_files"], 0)
                    self.assertNotIn(str(control), output)

    def test_malformed_private_json_never_echoes_its_content(self):
        self.write()
        self.denylist.write_text('["' + INVALID_PRIVATE_VALUE, encoding="utf-8")
        _, output = self.assert_failure("invalid-denylist")
        self.assertNotIn(INVALID_PRIVATE_VALUE, output)

    def test_missing_control_is_an_input_failure(self):
        self.write()
        self.denylist.unlink()
        code, result, output = self.run_gate()
        self.assertEqual(code, 2)
        self.assertIn("invalid-denylist", self.classes(result))
        self.assertNotIn(str(self.denylist), output)

    def test_control_input_reads_are_size_bounded(self):
        self.write()
        with patch.object(GATE, "MAX_INPUT_BYTES", 8):
            self.assert_failure("invalid-denylist")

    def test_unsafe_manifest_paths_rejected_before_tree_scan(self):
        self.write()
        for value in ["/README.md", "../README.md", "x/../README.md", "./README.md", "x//file", "README.md/", "*.rs", "file?.rs", "[ab].rs", "x\\file", ".git/HEAD", "x/.hg/file", "bad\nfile", "bad\x00file"]:
            with self.subTest(value=value):
                self.controls([value])
                result, _ = self.assert_failure("invalid-manifest-path")
                self.assertEqual(result["checked_files"], 0)

    def test_controls_must_be_outside_candidate(self):
        self.write()
        inside = self.tree / "private.json"
        inside.write_text(json.dumps([INVALID_PRIVATE_VALUE]), encoding="utf-8")
        result, output = self.assert_failure("control-input-inside-tree", denylist=inside)
        self.assertEqual(result["checked_files"], 0)
        self.assertNotIn(INVALID_PRIVATE_VALUE, output)

    def test_same_control_path_rejected(self):
        self.assert_failure("unsafe-control-inputs", denylist=self.manifest)

    def test_blank_and_root_inputs_rejected(self):
        self.assert_failure("unsafe-input-path", tree=" ")
        self.assert_failure("unsafe-input-path", tree="INVALID_\x7f_PATH")
        self.assert_failure("unsafe-control-inputs", tree=os.sep)

    def test_missing_safe_filesystem_api_fails_closed(self):
        self.write()
        with patch.object(GATE.os, "supports_fd", set()):
            result, _ = self.assert_failure("unsupported-safe-filesystem-api")
        self.assertEqual(result["checked_files"], 0)

    def test_symlink_control_file_rejected(self):
        self.write()
        alias = self.base / "denylist-link.json"
        alias.symlink_to(self.denylist)
        result, _ = self.assert_failure("invalid-denylist", denylist=alias)
        self.assertEqual(result["checked_files"], 0)

    def test_symlink_control_parent_rejected(self):
        self.write()
        directory = self.base / "controls"
        directory.mkdir()
        control = directory / "denylist.json"
        control.write_text(json.dumps([INVALID_PRIVATE_VALUE]), encoding="utf-8")
        alias = self.base / "control-parent-link"
        alias.symlink_to(directory, target_is_directory=True)
        self.assert_failure("invalid-denylist", denylist=alias / "denylist.json")

    def test_symlink_candidate_root_rejected(self):
        self.write()
        alias = self.base / "candidate-link"
        alias.symlink_to(self.tree, target_is_directory=True)
        result, _ = self.assert_failure("symlink", tree=alias)
        self.assertEqual(result["checked_files"], 0)

    def test_symlink_candidate_parent_rejected(self):
        self.write()
        alias = self.base / "parent-link"
        alias.symlink_to(self.base, target_is_directory=True)
        self.assert_failure("symlink", tree=alias / "candidate")

    def test_symlink_parent_dotdot_inputs_rejected_before_normalization(self):
        self.write()
        other = self.base / "other"
        nested = other / "nested"
        nested.mkdir(parents=True)
        (other / "candidate").mkdir()
        (other / "candidate" / "README.md").write_text(
            INVALID_PRIVATE_VALUE, encoding="utf-8"
        )
        (other / "manifest.json").write_text(
            json.dumps(["INVALID_UNAPPROVED_FILE.txt"]), encoding="utf-8"
        )
        (other / "private-denylist.json").write_text(
            json.dumps(["Approved"]), encoding="utf-8"
        )
        alias = self.base / "symlink-parent"
        alias.symlink_to(nested, target_is_directory=True)
        for argument, leaf in [
            ("tree", "candidate"),
            ("manifest", "manifest.json"),
            ("denylist", "private-denylist.json"),
        ]:
            with self.subTest(argument=argument):
                code, result, output = self.run_gate(
                    **{argument: alias / ".." / leaf}
                )
                self.assertEqual(code, 2)
                self.assertEqual(result, {
                    "status": "FAIL", "checked_files": 0,
                    "findings": [{"class": "unsafe-input-path"}],
                })
                self.assertNotIn(INVALID_PRIVATE_VALUE, output)
                self.assertNotIn(str(self.base), output)

    def test_symlink_file_not_followed(self):
        outside = self.base / "outside.txt"
        outside.write_text(INVALID_PRIVATE_VALUE, encoding="utf-8")
        (self.tree / "README.md").symlink_to(outside)
        result, output = self.assert_failure("symlink")
        self.assertEqual(result["checked_files"], 0)
        self.assertNotIn("denylist-content-match", self.classes(result))
        self.assertNotIn(INVALID_PRIVATE_VALUE, output)

    def test_symlink_directory_not_followed(self):
        self.controls(["src/example.rs"])
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "example.rs").write_text(INVALID_PRIVATE_VALUE, encoding="utf-8")
        (self.tree / "src").symlink_to(outside, target_is_directory=True)
        result, _ = self.assert_failure("symlink")
        self.assertEqual(result["checked_files"], 0)
        self.assertNotIn("denylist-content-match", self.classes(result))

    def test_file_replaced_by_symlink_at_open_cannot_escape(self):
        candidate = self.write()
        outside = self.base / "outside.txt"
        outside.write_text(INVALID_PRIVATE_VALUE, encoding="utf-8")
        original_open = os.open
        changed = False

        def changing_open(name, flags, *args, **kwargs):
            nonlocal changed
            if name == "README.md" and not changed:
                candidate.unlink()
                candidate.symlink_to(outside)
                changed = True
            return original_open(name, flags, *args, **kwargs)

        with patch.object(GATE.os, "open", side_effect=changing_open):
            # Platform capability membership depends on the original function.
            with patch.object(GATE, "_require_platform"):
                result, _ = self.assert_failure("unreadable")
        self.assertTrue(changed)
        self.assertEqual(result["checked_files"], 0)
        self.assertNotIn("denylist-content-match", self.classes(result))

    def test_vcs_metadata_rejected_without_descent(self):
        self.write()
        self.write(".git/HEAD", INVALID_PRIVATE_VALUE)
        result, output = self.assert_failure("version-control-metadata")
        self.assertNotIn("denylist-content-match", self.classes(result))
        self.assertNotIn("HEAD", output)

    def test_nonregular_fifo_rejected_without_blocking(self):
        os.mkfifo(self.tree / "README.md")
        self.assert_failure("non-regular-file")

    def test_unreadable_text_rejected(self):
        candidate = self.write()
        candidate.chmod(0)
        try:
            result, _ = self.assert_failure("unreadable")
            self.assertEqual(result["checked_files"], 0)
        finally:
            candidate.chmod(0o600)

    def test_binary_and_unsupported_encodings_rejected(self):
        for value in [b"a\x00b", b"\xff", b"escape\x1b", "inert".encode("utf-16")]:
            with self.subTest(value=value):
                self.write(text=value)
                result, _ = self.assert_failure("binary-or-unsupported-text")
                self.assertEqual(result["checked_files"], 0)

    def test_oversize_text_rejected(self):
        self.write(text="123456789")
        with patch.object(GATE, "MAX_FILE_BYTES", 8):
            self.assert_failure("too-large")

    def test_growing_file_read_remains_bounded(self):
        candidate = self.write(text="tiny")
        inode = candidate.stat().st_ino
        original_read = os.read
        sizes = []
        changed = False

        def growing_read(fd, size):
            nonlocal changed
            if os.fstat(fd).st_ino == inode:
                sizes.append(size)
                if not changed:
                    with candidate.open("a", encoding="utf-8") as target:
                        target.write("INVALID_GROWTH_EXAMPLE")
                    changed = True
            return original_read(fd, size)

        with patch.object(GATE, "MAX_FILE_BYTES", 8), patch.object(GATE.os, "read", side_effect=growing_read):
            self.assert_failure("too-large")
        self.assertTrue(changed)
        self.assertLessEqual(sum(sizes), 9)

    def test_total_text_budget_rejected(self):
        self.controls(["README.md", "second.txt"])
        self.write(text="123456")
        self.write("second.txt", "123456")
        with patch.object(GATE, "MAX_TOTAL_BYTES", 10):
            self.assert_failure("too-large")

    def test_entry_budget_rejected(self):
        self.controls(["README.md", "second.txt"])
        self.write()
        self.write("second.txt")
        with patch.object(GATE, "MAX_TREE_ENTRIES", 1):
            self.assert_failure("tree-entry-limit")

    def test_hardlinked_control_file_rejected(self):
        os.link(self.denylist, self.tree / "README.md")
        result, output = self.assert_failure("control-file-in-tree")
        self.assertEqual(result["checked_files"], 0)
        self.assertNotIn(INVALID_PRIVATE_VALUE, output)

    def test_exact_string_match_is_case_sensitive_substring(self):
        self.write(text="before " + INVALID_PRIVATE_VALUE + " after")
        _, output = self.assert_failure("denylist-content-match")
        self.assertNotIn(INVALID_PRIVATE_VALUE, output)
        self.write(text=INVALID_PRIVATE_VALUE.lower())
        self.assertEqual(self.run_gate()[0], 0)

    def test_multiline_and_unicode_denylist_match_without_echo(self):
        denied = "INVALID_multiline_é\nexample"
        self.controls(denylist=[denied])
        self.write(text="before " + denied + " after")
        _, output = self.assert_failure("denylist-content-match")
        self.assertNotIn("INVALID_multiline", output)
        self.assertNotIn("example", output)

    def test_denied_filename_is_withheld_in_every_finding(self):
        self.write()
        self.write(INVALID_PRIVATE_VALUE + ".txt", "Inert example")
        result, output = self.assert_failure("denylist-path-match")
        self.assertIn("unlisted-file", self.classes(result))
        self.assertNotIn(INVALID_PRIVATE_VALUE, output)
        self.assertTrue(all("path" not in item for item in result["findings"]))
        self.assertNotIn("sha256", output)

    def test_missing_denied_manifest_path_is_withheld(self):
        self.controls([INVALID_PRIVATE_VALUE + ".txt"])
        _, output = self.assert_failure("missing-manifest-file")
        self.assertNotIn(INVALID_PRIVATE_VALUE, output)

    def test_private_key_forms_are_supplementary_to_denylist(self):
        for kind in ["", "RSA ", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED "]:
            with self.subTest(kind=kind):
                header = "-----BEGIN " + kind + "PRIVATE KEY-----"
                self.write(text=header + "\nINVALID_NOT_A_KEY\n")
                _, output = self.assert_failure("private-key-form")
                self.assertNotIn(header, output)

    def test_private_pgp_block_is_rejected_without_echo(self):
        marker = "-----BEGIN PGP PRIVATE KEY BLOCK-----"
        self.write(text=marker + "\nINVALID_NOT_A_KEY\n")
        _, output = self.assert_failure("private-key-form")
        self.assertNotIn(marker, output)

    def test_public_ipv4_rejected_and_not_printed(self):
        # A lexical fixture only: no network request is ever made.
        value = "8.8.8.8"
        self.write(text="endpoint = " + value)
        _, output = self.assert_failure("public-ipv4-form")
        self.assertNotIn(value, output)

    def test_reserved_and_private_ipv4_are_not_global_findings(self):
        self.write(text="127.0.0.1 192.0.2.1 198.51.100.2 203.0.113.3 10.0.0.1")
        self.assertEqual(self.run_gate()[0], 0)

    def test_nonreserved_domain_requires_external_exact_approval(self):
        self.write(text="https://documentation.python.org/fixture")
        _, output = self.assert_failure("unapproved-domain-form")
        self.assertNotIn("documentation.python.org", output)
        approved = self.base / "approved-domains.json"
        approved.write_text(json.dumps(["documentation.python.org"]), encoding="utf-8")
        review = self.base / "reviews.json"
        review.write_text(json.dumps(synthetic_reviews({}, ["documentation.python.org"])))
        result, code = GATE.check_tree(str(self.tree), str(self.manifest), str(self.denylist), str(approved), str(review))
        self.assertEqual(code, 0)
        self.assertEqual(result["status"], "PASS")

    def test_domain_approval_cannot_override_private_denylist(self):
        domain = "documentation.python.org"
        self.controls(denylist=[domain])
        self.write(text="https://" + domain)
        approved = self.base / "approved-domains.json"
        approved.write_text(json.dumps([domain]), encoding="utf-8")
        review = self.base / "reviews.json"
        review.write_text(json.dumps(synthetic_reviews({}, [domain])))
        result, code = GATE.check_tree(str(self.tree), str(self.manifest), str(self.denylist), str(approved), str(review))
        self.assertEqual(code, 1)
        self.assertIn("denylist-content-match", self.classes(result))

    def test_domain_control_reuses_safe_external_file_contract(self):
        self.write()
        control = self.tree / "approved-domains.json"
        control.write_text('["documentation.python.org"]', encoding="utf-8")
        result, code = GATE.check_tree(str(self.tree), str(self.manifest), str(self.denylist), str(control))
        self.assertEqual(code, 2)
        self.assertIn("control-input-inside-tree", self.classes(result))

    def test_domain_control_rejects_globs_uppercase_and_missing_input(self):
        self.write()
        control = self.base / "approved-domains.json"
        for values in [[], ["*.python.org"], ["PYTHON.ORG"], ["python.org/path"]]:
            with self.subTest(values=values):
                control.write_text(json.dumps(values), encoding="utf-8")
                result, code = GATE.check_tree(str(self.tree), str(self.manifest), str(self.denylist), str(control))
                self.assertEqual(code, 2)
                self.assertIn("invalid-approved-domains", self.classes(result))
        control.unlink()
        result, code = GATE.check_tree(str(self.tree), str(self.manifest), str(self.denylist), str(control))
        self.assertEqual(code, 2)
        self.assertIn("invalid-approved-domains", self.classes(result))

    def test_domain_control_rejects_symlink(self):
        self.write()
        control = self.base / "approved-domains.json"
        control.write_text('["documentation.python.org"]', encoding="utf-8")
        alias = self.base / "approved-alias.json"
        alias.symlink_to(control)
        result, code = GATE.check_tree(str(self.tree), str(self.manifest), str(self.denylist), str(alias))
        self.assertEqual(code, 2)
        self.assertIn("invalid-approved-domains", self.classes(result))

    def test_oversized_malformed_domain_candidate_is_bounded(self):
        self.write(text="a." * 10000 + "!")
        self.assertEqual(self.run_gate()[0], 0)

    def test_every_diagnostic_path_is_opaque_not_a_hash(self):
        self.write()
        self.write("unreviewed-personal-identity.txt")
        result, output = self.assert_failure("unlisted-file")
        self.assertNotIn("unreviewed-personal-identity", output)
        self.assertNotIn("sha256", output)
        self.assertTrue(all("path" not in item for item in result["findings"]))

    def test_token_forms_are_supplementary_to_denylist(self):
        for token in ["ghp_" + "INVALID" * 4, "github_pat_" + "INVALID_" * 4, "AKIA" + "INVALID0" * 2, "xoxb-" + "INVALID-" * 4, "sk-" + "INVALID_" * 4]:
            with self.subTest(token=token):
                self.write(text=token)
                _, output = self.assert_failure("token-form")
                self.assertNotIn(token, output)

    def test_cloudflare_prefixed_token_form_is_opaque(self):
        token = "cfat_" + "INVALID" * 8  # Synthetic marker, not an API credential.
        self.write(text=token)
        _, output = self.assert_failure("token-form")
        self.assertNotIn(token, output)

    def test_credential_url_forms_are_supplementary_to_denylist(self):
        for url in ["https://INVALID_USER:INVALID_PASSWORD@example.invalid/", "https://example.invalid/?token=INVALID_TOKEN", "https://example.invalid/?%61ccess_token=INVALID_TOKEN", "https://example.invalid/?X-Amz-Signature=INVALID_SIGNATURE"]:
            with self.subTest(url=url):
                self.write(text=url)
                _, output = self.assert_failure("credential-url-form")
                self.assertNotIn(url, output)

    def test_malformed_url_is_not_silently_admitted(self):
        self.write(text="https://[INVALID_EXAMPLE/")
        self.assert_failure("malformed-url-form")

    def test_token_filename_is_withheld_even_when_not_in_denylist(self):
        self.write()
        token = "ghp_" + "INVALID" * 4
        self.write(token, "Inert example")
        _, output = self.assert_failure("token-form")
        self.assertNotIn(token, output)

    def test_diagnostic_count_is_bounded_and_still_fails(self):
        self.write()
        for index in range(4):
            self.write("unknown-" + str(index))
        with patch.object(GATE, "MAX_FINDINGS", 2):
            result, _ = self.assert_failure("unlisted-file")
        self.assertEqual(len(result["findings"]), 2)
        self.assertEqual(result["omitted_findings"], 2)

    def test_omitted_findings_count_survives_an_early_verification_failure(self):
        self.write()
        self.write("unknown-one")
        self.write("unknown-two")
        with patch.object(GATE, "MAX_FINDINGS", 1), patch.object(GATE, "MAX_TREE_ENTRIES", 2):
            code, result, _ = self.run_gate()
        self.assertEqual(code, 2)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(len(result["findings"]), 1)
        self.assertGreaterEqual(result["omitted_findings"], 1)

    def test_cli_required_inputs_and_unrecognized_arguments_do_not_echo(self):
        for argv in [[], ["--tree", str(self.tree)], ["--INVALID_" + INVALID_PRIVATE_VALUE]]:
            with self.subTest(argv=argv):
                output = io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                    with self.assertRaises(SystemExit) as exit_value:
                        GATE.main(argv)
                self.assertEqual(exit_value.exception.code, 2)
                self.assertEqual(json.loads(output.getvalue())["findings"], [{"class": "invalid-cli"}])
                self.assertNotIn(INVALID_PRIVATE_VALUE, output.getvalue())


class ReviewedExceptionTests(unittest.TestCase):
    """D-01/D-15/D-16 reviewed exceptions: never a bypass of the exact denylist."""

    tearDown = PublicSourceTreeTests.tearDown
    controls = PublicSourceTreeTests.controls
    write = PublicSourceTreeTests.write
    classes = PublicSourceTreeTests.classes

    def setUp(self):
        PublicSourceTreeTests.setUp(self)
        self.exceptions = self.base / "reviewed-exceptions.json"
        self.domains = self.base / "approved-domains.json"
        self.domains.write_text(json.dumps(["approved.invalid-example.org"]), encoding="utf-8")

    def exceptions_file(self, **sections):
        payload = synthetic_reviews(dict(sections), json.loads(self.domains.read_text()))
        self.exceptions.write_text(json.dumps(payload), encoding="utf-8")

    def run_reviewed(self, domains=True):
        output = io.StringIO()
        argv = [
            "--tree", str(self.tree), "--manifest-file", str(self.manifest),
            "--denylist-file", str(self.denylist),
            "--reviewed-exceptions-file", str(self.exceptions),
        ]
        if domains:
            argv += ["--approved-domains-file", str(self.domains)]
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = GATE.main(argv)
        return code, json.loads(output.getvalue()), output.getvalue()

    def assert_reviewed_failure(self, category):
        code, result, output = self.run_reviewed()
        self.assertNotEqual(code, 0, output)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn(category, self.classes(result))
        return result, output

    def assert_reviewed_pass(self):
        code, result, output = self.run_reviewed()
        self.assertEqual((code, result["status"]), (0, "PASS"), output)
        return result

    @staticmethod
    def digest(data):
        return GATE.hashlib.sha256(data).hexdigest()

    # --- D-16: binaries only by an external SHA-256 manifest -------------------------

    def test_unlabelled_binary_is_rejected_even_with_an_exceptions_file(self):
        self.controls(["README.md", "assets/logo.png"])
        self.write()
        self.write("assets/logo.png", b"\x89PNG\r\n\x1a\n\x00\x00INERT")
        self.exceptions_file(binary_files={})
        self.assert_reviewed_failure("binary-or-unsupported-text")

    def test_reviewed_binary_passes_only_with_exact_digest(self):
        data = b"\x89PNG\r\n\x1a\n\x00\x00INERT"
        self.controls(["README.md", "assets/logo.png"])
        self.write()
        self.write("assets/logo.png", data)
        self.exceptions_file(binary_files={"assets/logo.png": self.digest(data)})
        self.assert_reviewed_pass()
        self.exceptions_file(binary_files={"assets/logo.png": self.digest(data + b"x")})
        self.assert_reviewed_failure("reviewed-digest-mismatch")

    def test_real_denylist_value_inside_reviewed_binary_is_rejected(self):
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            with self.subTest(encoding=encoding):
                data = b"\x00\x01" + INVALID_PRIVATE_VALUE.encode(encoding) + b"\xff"
                self.controls(["README.md", "assets/blob.bin"])
                self.write()
                self.write("assets/blob.bin", data)
                self.exceptions_file(binary_files={"assets/blob.bin": self.digest(data)})
                _, output = self.assert_reviewed_failure("denylist-content-match")
                self.assertNotIn(INVALID_PRIVATE_VALUE, output)

    def test_real_denylist_value_inside_reviewed_gzip_is_rejected(self):
        import gzip
        data = gzip.compress(("prefix " + INVALID_PRIVATE_VALUE).encode("utf-8"), mtime=0)
        self.controls(["README.md", "fixtures/readback.json.gz"])
        self.write()
        self.write("fixtures/readback.json.gz", data)
        self.exceptions_file(binary_files={"fixtures/readback.json.gz": self.digest(data)})
        self.assert_reviewed_failure("denylist-content-match")

    def test_reviewed_multimember_gzip_checks_every_member(self):
        import gzip
        data = (gzip.compress(b"inert first member", mtime=0)
                + gzip.compress(INVALID_PRIVATE_VALUE.encode("utf-8"), mtime=0))
        self.controls(["fixtures/readback.json.gz"])
        self.write("fixtures/readback.json.gz", data)
        self.exceptions_file(binary_files={"fixtures/readback.json.gz": self.digest(data)})
        self.assert_reviewed_failure("denylist-content-match")

    def test_reviewed_multimember_gzip_without_denylist_value_passes(self):
        import gzip
        data = (gzip.compress(b"inert first member", mtime=0)
                + gzip.compress(b"inert second member", mtime=0))
        self.controls(["fixtures/readback.json.gz"])
        self.write("fixtures/readback.json.gz", data)
        self.exceptions_file(binary_files={"fixtures/readback.json.gz": self.digest(data)})
        self.assert_reviewed_pass()

    def test_reviewed_gzip_excess_member_count_fails_closed(self):
        import gzip
        data = gzip.compress(b"inert", mtime=0) * (GATE.MAX_GZIP_MEMBERS + 1)
        self.controls(["fixtures/readback.json.gz"])
        self.write("fixtures/readback.json.gz", data)
        self.exceptions_file(binary_files={"fixtures/readback.json.gz": self.digest(data)})
        self.assert_reviewed_failure("too-large")

    def test_reviewed_gzip_trailing_garbage_fails_closed(self):
        import gzip
        data = gzip.compress(b"inert first member", mtime=0) + b"unframed tail"
        self.controls(["fixtures/readback.json.gz"])
        self.write("fixtures/readback.json.gz", data)
        self.exceptions_file(binary_files={"fixtures/readback.json.gz": self.digest(data)})
        self.assert_reviewed_failure("unreadable-compressed-binary")

    def test_reviewed_truncated_gzip_fails_closed(self):
        import gzip
        data = gzip.compress(b"inert member", mtime=0)[:-3]
        self.controls(["fixtures/readback.json.gz"])
        self.write("fixtures/readback.json.gz", data)
        self.exceptions_file(binary_files={"fixtures/readback.json.gz": self.digest(data)})
        self.assert_reviewed_failure("unreadable-compressed-binary")

    def test_reviewed_exception_for_an_absent_file_fails_closed(self):
        self.write()
        self.exceptions_file(binary_files={"assets/absent.png": "0" * 64})
        self.assert_reviewed_failure("unused-reviewed-exception")

    # --- D-01: vendored third_party by upstream checksums plus patch scan ----------

    def vendored(self, upstream_files, local=(), extra_manifest=(), record_digest=None, mods=()):
        record = {
            "name": "inert", "version": "0.0.0",
            "upstream_files_sha256": {name: self.digest(data) for name, data in upstream_files.items()},
            "local_modifications": list(mods),
        }
        raw = json.dumps(record, sort_keys=True).encode("utf-8")
        files = ["README.md", "third_party/inert/UPSTREAM.json"]
        self.write()
        self.write("third_party/inert/UPSTREAM.json", raw)
        for name, data in {**upstream_files, **dict(local)}.items():
            files.append("third_party/inert/" + name)
            self.write("third_party/inert/" + name, data)
        self.controls(files + list(extra_manifest))
        self.exceptions_file(vendored_roots={
            "third_party/inert": record_digest or self.digest(raw)
        })
        return raw

    def test_verified_upstream_file_skips_heuristics_and_text_budget(self):
        pad = b"/* inert upstream padding */\n" * 160
        upstream = {
            "src/test_key.pem": b"-----BEGIN RSA PRIVATE KEY-----\nINERT\n" + pad,
            "src/oid.c": b"/* 2.5.4.3 see https://unreviewed-upstream.example-docs.org/ */\n" + pad,
            "src/asm.S": b"\x00\x1b binary upstream generator output" + pad,
        }
        self.vendored(upstream)
        # Each verified file alone exceeds both text limits; the record does not.
        with patch.object(GATE, "MAX_TOTAL_BYTES", 2048), patch.object(GATE, "MAX_FILE_BYTES", 1024):
            self.assert_reviewed_pass()

    def test_real_denylist_value_inside_verified_upstream_file_is_rejected(self):
        self.vendored({"src/lib.rs": ("// " + INVALID_PRIVATE_VALUE + "\n").encode("utf-8")})
        _, output = self.assert_reviewed_failure("denylist-content-match")
        self.assertNotIn(INVALID_PRIVATE_VALUE, output)

    def test_unrecorded_change_to_upstream_file_is_rejected(self):
        self.vendored({"src/lib.rs": b"// upstream\n"})
        self.write("third_party/inert/src/lib.rs", "// silently changed\n")
        self.assert_reviewed_failure("vendored-unrecorded-change")

    def test_local_patch_and_added_files_receive_full_text_scan(self):
        cases = [
            ({"src/lib.rs": b"// patched https://unreviewed-patch.example-docs.org/\n"},
             {"src/lib.rs": b"// upstream\n"}, ["src/lib.rs"], "unapproved-domain-form"),
            ({"AEGIS-PATCH.diff": b"+-----BEGIN PRIVATE KEY-----\n"}, {}, [], "private-key-form"),
            ({"AEGIS-PATCH.bin": b"\x00\x01"}, {}, [], "binary-or-unsupported-text"),
        ]
        for local, upstream, mods, category in cases:
            with self.subTest(category=category):
                self.temp.cleanup()
                self.setUp()
                files = dict(upstream)
                self.vendored(files, local=local, mods=mods)
                self.assert_reviewed_failure(category)

    def test_vendored_record_must_match_reviewed_digest(self):
        self.vendored({"src/lib.rs": b"// upstream\n"}, record_digest="f" * 64)
        self.assert_reviewed_failure("vendored-record-mismatch")

    # --- D-01: domain forms only in URL and host contexts ------------------------

    def test_code_identifiers_are_not_domain_findings(self):
        self.write(text="self.assertEqual(json.dumps(x), ctx.get('readme.md'))\nuse std::io;\n")
        self.exceptions_file()
        self.assert_reviewed_pass()

    def test_domains_in_url_and_host_contexts_require_approval(self):
        self.exceptions_file()
        for text in [
            "see https://unreviewed.example-docs.org/path",
            "wss://unreviewed.example-docs.org:443/x",
            'host = "unreviewed.example-docs.org"',
            "server_name: unreviewed.example-docs.org",
            "Host: unreviewed.example-docs.org",
            "--sni unreviewed.example-docs.org",
            "ssh operator@unreviewed.example-docs.org",
        ]:
            with self.subTest(text=text):
                self.write(text=text + "\n")
                _, output = self.assert_reviewed_failure("unapproved-domain-form")
                self.assertNotIn("unreviewed", output)
        self.write(text="https://approved.invalid-example.org/x\n")
        self.assert_reviewed_pass()

    def test_real_denylist_domain_outside_any_url_context_is_rejected(self):
        denied = "relay.private-marker-example.org"
        self.controls(denylist=[denied])
        self.write(text="let relay_label = relay.private-marker-example.org;\n")
        self.exceptions_file()
        _, output = self.assert_reviewed_failure("denylist-content-match")
        self.assertNotIn(denied, output)

    # --- D-01: IPv4 forms by an approved list ------------------------------------

    def test_ipv4_forms_require_exact_approval(self):
        self.write(text="resolver 9.9.9.9 and oid 2.5.4.3\n")
        self.exceptions_file(approved_ipv4=["9.9.9.9"])
        self.assert_reviewed_failure("public-ipv4-form")
        self.exceptions_file(approved_ipv4=["9.9.9.9", "2.5.4.3"])
        self.assert_reviewed_pass()

    def test_ipv4_approval_cannot_override_denylist(self):
        self.controls(denylist=["9.9.9.9"])
        self.write(text="resolver 9.9.9.9\n")
        self.exceptions_file(approved_ipv4=["9.9.9.9"])
        self.assert_reviewed_failure("denylist-content-match")

    # --- D-15: fixture key/credential forms by SHA-256 --------------------------

    def test_fixture_allowlist_suppresses_only_listed_classes_for_exact_digest(self):
        text = "-----BEGIN PRIVATE KEY-----\nINERT\nhttps://INVALID_USER:INVALID_PASS@example.invalid/\n"
        self.write(text=text)
        digest = self.digest(text.encode("utf-8"))
        self.exceptions_file(fixture_files={"README.md": {
            "sha256": digest, "classes": ["private-key-form", "credential-url-form"]}})
        self.assert_reviewed_pass()
        self.exceptions_file(fixture_files={"README.md": {
            "sha256": digest, "classes": ["private-key-form"]}})
        self.assert_reviewed_failure("credential-url-form")
        self.exceptions_file(fixture_files={"README.md": {
            "sha256": "0" * 64, "classes": ["private-key-form", "credential-url-form"]}})
        result, _ = self.assert_reviewed_failure("private-key-form")
        self.assertIn("reviewed-digest-mismatch", self.classes(result))

    def test_fixture_allowlist_never_suppresses_denylist_or_tokens(self):
        text = "-----BEGIN PRIVATE KEY-----\n" + INVALID_PRIVATE_VALUE + "\n"
        self.write(text=text)
        self.exceptions_file(fixture_files={"README.md": {
            "sha256": self.digest(text.encode("utf-8")), "classes": ["private-key-form"]}})
        self.assert_reviewed_failure("denylist-content-match")
        self.exceptions_file(fixture_files={"README.md": {
            "sha256": "0" * 64, "classes": ["token-form"]}})
        code, result, _ = self.run_reviewed()
        self.assertEqual(code, 2)
        self.assertIn("invalid-reviewed-exceptions", self.classes(result))

    def test_unused_fixture_class_fails_closed(self):
        text = "-----BEGIN PRIVATE KEY-----\nINERT\n"
        self.write(text=text)
        self.exceptions_file(fixture_files={"README.md": {
            "sha256": self.digest(text.encode("utf-8")),
            "classes": ["private-key-form", "credential-url-form"]}})
        self.assert_reviewed_failure("unused-reviewed-exception")

    # --- control-file contract ---------------------------------------------------

    def test_legacy_v1_controls_refuse_before_scanning_without_conversion(self):
        self.write()
        payload = {"schema": "aegis-public-tree-exceptions/1",
                   "reviews": {name: {} for name in GATE.REVIEW_SECTIONS}}
        domain = json.loads(self.domains.read_text())[0]
        payload["reviews"]["approved_domains"][domain] = {
            "owner": "synthetic-reviewer",
            "expiry": (datetime.now(timezone.utc) + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "reason": "Documentation domain occurs only in the inert legacy-schema rejection fixture."}
        without_reviews = dict(payload); without_reviews.pop("reviews")
        for raw in (without_reviews, payload):
            with self.subTest(has_reviews="reviews" in raw):
                text = json.dumps(raw); self.exceptions.write_text(text)
                code, result, output = self.run_reviewed()
                self.assertEqual(code, 2, output)
                self.assertEqual(result["checked_files"], 0)
                self.assertEqual(self.classes(result), {"invalid-reviewed-exceptions"})
                self.assertEqual(self.exceptions.read_text(), text)

    def test_exceptions_control_rejects_malformed_entries(self):
        self.write()
        invalid = [
            {"schema": "other"},
            {"schema": "aegis-public-tree-exceptions/2", "unknown": []},
            {"schema": "aegis-public-tree-exceptions/2", "approved_ipv4": ["09.9.9.9"]},
            {"schema": "aegis-public-tree-exceptions/2", "approved_ipv4": ["9.9.9.9", "9.9.9.9"]},
            {"schema": "aegis-public-tree-exceptions/2", "binary_files": {"../x": "0" * 64}},
            {"schema": "aegis-public-tree-exceptions/2", "binary_files": {"a/*.png": "0" * 64}},
            {"schema": "aegis-public-tree-exceptions/2", "binary_files": {"a.png": "ABC"}},
            {"schema": "aegis-public-tree-exceptions/2", "vendored_roots": {"third_party": "0" * 64, "third_party/x": "0" * 64}},
            {"schema": "aegis-public-tree-exceptions/2", "fixture_files": {"a.rs": {"sha256": "0" * 64, "classes": []}}},
            ["not", "an", "object"],
        ]
        for payload in invalid:
            with self.subTest(payload=payload):
                if isinstance(payload, dict) and payload.get("schema") != "other":
                    payload = synthetic_reviews(payload, json.loads(self.domains.read_text()))
                self.exceptions.write_text(json.dumps(payload), encoding="utf-8")
                code, result, output = self.run_reviewed()
                self.assertEqual(code, 2, output)
                self.assertIn("invalid-reviewed-exceptions", self.classes(result))

    def test_exceptions_control_must_be_external_and_not_a_symlink(self):
        self.write()
        self.exceptions_file()
        inside = self.tree / "reviewed-exceptions.json"
        inside.write_text(self.exceptions.read_text(), encoding="utf-8")
        result, code = GATE.check_tree(str(self.tree), str(self.manifest), str(self.denylist),
                                       None, str(inside))
        self.assertEqual(code, 2)
        self.assertIn("control-input-inside-tree", self.classes(result))
        inside.unlink()
        alias = self.base / "exceptions-alias.json"
        alias.symlink_to(self.exceptions)
        result, code = GATE.check_tree(str(self.tree), str(self.manifest), str(self.denylist),
                                       None, str(alias))
        self.assertEqual(code, 2)
        self.assertIn("invalid-reviewed-exceptions", self.classes(result))


if __name__ == "__main__":
    unittest.main()
