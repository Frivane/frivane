#!/usr/bin/env python3
"""Inert temporary Git fixtures for the public-tree exporter.

Every repository, control file and output directory here is created under a
private temporary directory. The suite never reads the working source tree
except the committed rules file, which it only validates structurally.
"""

import base64
import bz2
import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import zipfile
import zlib


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "export_public_source_tree", HERE / "export-public-source-tree.py"
)
EXPORTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EXPORTER)

# Synthetic markers only; none is an operational identity.
PRIVATE_VALUE = "INVALID_PRIVATE_EXACT_MARKER_7"
SECOND_VALUE = "INVALID_SECOND_PRIVATE_MARKER_9"
PLACEHOLDER = "relay.example.invalid"
SECOND_PLACEHOLDER = "builder.example.invalid"


def git(repo, *args, data=None):
    env = dict(os.environ)
    env.update({
        "GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
        "GIT_CONFIG_NOSYSTEM": "1", "HOME": str(repo.parent),
    })
    return subprocess.run(
        ["git", "-C", str(repo), *args], input=data, env=env, check=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ).stdout


class ExportFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(
            prefix="aegis-public-export-inert-", dir=os.path.realpath(tempfile.gettempdir())
        )
        self.base = Path(self.temp.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        git(self.repo, "init", "-q", "-b", "main")
        git(self.repo, "config", "commit.gpgsign", "false")
        self.controls = self.base / "controls"
        self.controls.mkdir()
        self.rules_file = self.controls / "rules.json"
        self.denylist_file = self.controls / "denylist.json"
        self.rewrites_file = self.controls / "rewrites.json"
        self.out = self.base / "candidate"
        self.report = self.controls / "report.json"
        self.manifest = self.controls / "manifest.json"
        self.write_controls()

    def tearDown(self):
        self.temp.cleanup()

    def write_controls(self, rules=None, denylist=None, rewrites=None):
        self.rules_file.write_text(json.dumps({
            "schema": EXPORTER.RULES_SCHEMA,
            "rules": rules if rules is not None else [
                {"match": "README.md", "class": "a", "reason": "fixture"},
                {"match": "src/**", "class": "a", "reason": "fixture"},
                {"match": "ops/**", "class": "b", "reason": "fixture"},
                {"match": "tests/relay.txt", "class": "c", "reason": "fixture"},
            ],
        }), encoding="utf-8")
        self.denylist_file.write_text(json.dumps(
            denylist if denylist is not None else [PRIVATE_VALUE, SECOND_VALUE]
        ), encoding="utf-8")
        self.rewrites_file.write_text(json.dumps({
            "schema": EXPORTER.REWRITES_SCHEMA,
            "rewrites": rewrites if rewrites is not None else [
                {"id": "relay-1", "class": "relay-endpoint", "find": PRIVATE_VALUE, "replace": PLACEHOLDER},
                {"id": "builder-1", "class": "host-alias", "find": SECOND_VALUE, "replace": SECOND_PLACEHOLDER},
            ],
        }), encoding="utf-8")

    def commit(self, files, executable=()):
        for relative, content in files.items():
            path = self.repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                path.write_bytes(content)
            else:
                path.write_text(content, encoding="utf-8")
            path.chmod(0o755 if relative in executable else 0o644)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "fixture")
        return git(self.repo, "rev-parse", "HEAD").decode().strip()

    def baseline(self):
        return self.commit({
            "README.md": "Inert public readme.\n",
            "src/lib.rs": "// inert\n",
            "src/run.sh": "#!/bin/sh\necho inert\n",
            "ops/journal.md": "relay " + PRIVATE_VALUE + "\n",
            "tests/relay.txt": "endpoint=" + PRIVATE_VALUE + " builder=" + SECOND_VALUE + "\n",
        }, executable={"src/run.sh"})

    def run_export(self, commit, out=None, report=None, manifest=None):
        argv = [
            "--repo", str(self.repo), "--commit", commit,
            "--rules", str(self.rules_file),
            "--denylist-file", str(self.denylist_file),
            "--rewrites-file", str(self.rewrites_file),
            "--out", str(self.out if out is None else out),
            "--report", str(self.report if report is None else report),
            "--manifest-out", str(self.manifest if manifest is None else manifest),
        ]
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = EXPORTER.main(argv)
        return code, output.getvalue()

    def read_report(self):
        return json.loads(self.report.read_text(encoding="utf-8"))

    def assert_no_private_values(self, *texts):
        for text in texts:
            self.assertNotIn(PRIVATE_VALUE, text)
            self.assertNotIn(SECOND_VALUE, text)

    def tree_digest(self, root):
        digest = hashlib.sha256()
        for path in sorted(p for p in Path(root).rglob("*")):
            relative = path.relative_to(root).as_posix()
            digest.update(relative.encode() + b"\0")
            if path.is_file():
                digest.update(oct(path.stat().st_mode & 0o777).encode() + b"\0")
                digest.update(path.read_bytes() + b"\0")
        return digest.hexdigest()


class ExportGateTests(ExportFixture):
    def test_compressed_private_values_refuse_before_candidate_creation(self):
        payload = PRIVATE_VALUE.encode()
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as stream:
            stream.writestr('fixture.txt', payload)
        forms = {
            'gzip': gzip.compress(payload, mtime=0),
            'gzip-members': gzip.compress(b'inert', mtime=0) + gzip.compress(payload, mtime=0),
            'bz2': bz2.compress(payload),
            'zlib': zlib.compress(payload),
            'zip': archive.getvalue(),
            'nested': gzip.compress(archive.getvalue(), mtime=0),
            'base64-gzip': base64.b64encode(gzip.compress(payload, mtime=0)),
            'utf16-gzip': gzip.compress(PRIVATE_VALUE.encode('utf-16-le'), mtime=0),
        }
        self.baseline()
        for name, raw in forms.items():
            with self.subTest(form=name):
                commit = self.commit({'src/fixture.bin': raw})
                out = self.base / ('candidate-' + name)
                report = self.controls / ('report-' + name + '.json')
                manifest = self.controls / ('manifest-' + name + '.json')
                code, output = self.run_export(commit, out, report, manifest)
                self.assertEqual(code, 1)
                self.assertFalse(out.exists())
                self.assertFalse(manifest.exists())
                doc = json.loads(report.read_text())
                self.assertIn('denylist-content-match', {r['class'] for r in doc['failures']})
                self.assert_no_private_values(output, report.read_text())

    def test_incomplete_compressed_scan_refuses_export(self):
        forms = {
            'truncated': gzip.compress(b'inert', mtime=0)[:-4],
            'opaque-tail': gzip.compress(b'inert', mtime=0) + b'tail',
            'too-many-members': gzip.compress(b'inert', mtime=0) * 65,
            'unsupported-xz': b'\xfd7zXZ\0' + b'inert',
        }
        self.baseline()
        for name, raw in forms.items():
            with self.subTest(form=name):
                commit = self.commit({'src/fixture.bin': raw})
                out = self.base / ('candidate-' + name)
                report = self.controls / ('report-' + name + '.json')
                manifest = self.controls / ('manifest-' + name + '.json')
                code, output = self.run_export(commit, out, report, manifest)
                self.assertEqual(code, 1)
                self.assertFalse(out.exists())
                self.assertFalse(manifest.exists())
                doc = json.loads(report.read_text())
                self.assertIn('unreadable-compressed-binary', {r['class'] for r in doc['failures']})
                self.assert_no_private_values(output, report.read_text())

    def test_neutral_compressed_fixture_is_preserved(self):
        payload = b'{"fixture":"neutral"}'
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as stream:
            stream.writestr('fixture.txt', payload)
        forms = {'gzip': gzip.compress(payload, mtime=0), 'bz2': bz2.compress(payload),
                 'zlib': zlib.compress(payload), 'zip': archive.getvalue()}
        self.baseline()
        for name, raw in forms.items():
            with self.subTest(form=name):
                commit = self.commit({'src/fixture.bin': raw})
                out = self.base / ('candidate-' + name)
                report = self.controls / ('report-' + name + '.json')
                manifest = self.controls / ('manifest-' + name + '.json')
                code, _ = self.run_export(commit, out, report, manifest)
                self.assertEqual(code, 0)
                self.assertEqual((out / 'src/fixture.bin').read_bytes(), raw)

    def test_unknown_path_refuses_export_and_is_reported(self):
        self.baseline()
        commit = self.commit({"unreviewed/notes.txt": "inert\n"})
        code, output = self.run_export(commit)
        self.assertEqual(code, 1)
        self.assertFalse(self.out.exists())
        self.assertFalse(self.manifest.exists())
        report = self.read_report()
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["unclassified"], ["unreviewed/notes.txt"])
        self.assertIn("unclassified-path", {item["class"] for item in report["failures"]})
        self.assertNotIn("unreviewed/notes.txt", output)

    def test_forbidden_value_in_verbatim_file_refuses_export(self):
        self.baseline()
        commit = self.commit({"src/config.rs": "const HOST: &str = \"" + PRIVATE_VALUE + "\";\n"})
        code, output = self.run_export(commit)
        self.assertEqual(code, 1)
        self.assertFalse(self.out.exists())
        report_text = self.report.read_text(encoding="utf-8")
        report = json.loads(report_text)
        self.assertIn({"class": "denylist-content-match", "path": "src/config.rs", "entries": [1]},
                      report["failures"])
        self.assert_no_private_values(output, report_text)

    def test_forbidden_value_in_included_path_refuses_export_without_echo(self):
        self.baseline()
        commit = self.commit({"src/" + PRIVATE_VALUE + ".rs": "// inert\n"})
        code, output = self.run_export(commit)
        self.assertEqual(code, 1)
        self.assertFalse(self.out.exists())
        report_text = self.report.read_text(encoding="utf-8")
        self.assertIn("denylist-path-match", report_text)
        self.assert_no_private_values(output, report_text)

    def test_forbidden_value_left_after_rewrite_refuses_export(self):
        self.baseline()
        # The rewrite map knows only the first value; the second survives.
        self.write_controls(rewrites=[
            {"id": "relay-1", "class": "relay-endpoint", "find": PRIVATE_VALUE, "replace": PLACEHOLDER},
        ])
        code, output = self.run_export(self.repo_head())
        self.assertEqual(code, 1)
        self.assertFalse(self.out.exists())
        report_text = self.report.read_text(encoding="utf-8")
        report = json.loads(report_text)
        self.assertIn({"class": "denylist-content-match", "path": "tests/relay.txt", "entries": [2]},
                      report["failures"])
        self.assert_no_private_values(output, report_text)

    def test_binary_rewrite_target_refuses_export(self):
        self.baseline()
        commit = self.commit({"tests/relay.txt": b"\xff\xfe" + PRIVATE_VALUE.encode()})
        code, _ = self.run_export(commit)
        self.assertEqual(code, 1)
        self.assertIn("rewrite-requires-utf8-text", {item["class"] for item in self.read_report()["failures"]})

    def test_symlink_is_refused_unless_excluded(self):
        self.baseline()
        os.symlink("lib.rs", self.repo / "src" / "alias.rs")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "link")
        code, _ = self.run_export(self.repo_head())
        self.assertEqual(code, 1)
        self.assertIn("symlink", {item["class"] for item in self.read_report()["failures"]})

    def test_submodule_gitlink_is_refused(self):
        self.baseline()
        sha = self.repo_head()
        git(self.repo, "update-index", "--add", "--cacheinfo", "160000," + sha + ",src/vendored")
        git(self.repo, "commit", "-q", "-m", "gitlink")
        code, _ = self.run_export(self.repo_head())
        self.assertEqual(code, 1)
        self.assertIn("non-blob-entry", {item["class"] for item in self.read_report()["failures"]})

    def repo_head(self):
        return git(self.repo, "rev-parse", "HEAD").decode().strip()


class ExportOutputTests(ExportFixture):
    def test_pass_writes_history_free_tree_with_rewrites_and_manifest(self):
        commit = self.baseline()
        code, output = self.run_export(commit)
        self.assertEqual(code, 0, output)
        self.assertFalse((self.out / ".git").exists())
        self.assertFalse((self.out / "ops").exists())
        rewritten = (self.out / "tests" / "relay.txt").read_text(encoding="utf-8")
        self.assertEqual(rewritten, "endpoint=" + PLACEHOLDER + " builder=" + SECOND_PLACEHOLDER + "\n")
        self.assertEqual((self.out / "src" / "run.sh").stat().st_mode & 0o777, 0o755)
        self.assertEqual((self.out / "README.md").stat().st_mode & 0o777, 0o644)
        self.assertEqual(json.loads(self.manifest.read_text(encoding="utf-8")),
                         ["README.md", "src/lib.rs", "src/run.sh", "tests/relay.txt"])
        self.assertEqual(self.manifest.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.report.stat().st_mode & 0o777, 0o600)
        report_text = self.report.read_text(encoding="utf-8")
        report = json.loads(report_text)
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["commit"], commit)
        self.assertEqual(report["counts"], {"a": 3, "b": 1, "c": 1, "o": 0, "unclassified": 0})
        self.assertEqual(report["rewrites"]["by_class"], {"host-alias": 1, "relay-endpoint": 1})
        self.assertEqual(report["rewrites"]["files"], 1)
        self.assertEqual(report["excluded"], ["ops/journal.md"])
        self.assert_no_private_values(output, report_text)
        for path in self.out.rglob("*"):
            if path.is_file():
                self.assert_no_private_values(path.read_text(encoding="utf-8"))

    def test_rewritten_file_pinned_by_digest_is_reported(self):
        original = "endpoint=" + PRIVATE_VALUE + "\n"
        pin = hashlib.sha256(original.encode()).hexdigest()
        commit = self.commit({
            "README.md": "Inert public readme.\n",
            "tests/relay.txt": original,
            "src/pins.json": json.dumps({"tests/relay.txt": pin}) + "\n",
        })
        self.assertEqual(self.run_export(commit)[0], 0)
        report = self.read_report()
        self.assertEqual(report["pinned_rewrites"], {"tests/relay.txt": ["src/pins.json"]})
        self.assertIn({"class": "rewritten-file-digest-pinned", "path": "tests/relay.txt"}, report["warnings"])

    def test_private_controls_inside_repository_are_refused(self):
        commit = self.baseline()
        inside = self.repo / "private-denylist.json"
        inside.write_text(json.dumps([PRIVATE_VALUE]), encoding="utf-8")
        self.denylist_file = inside
        self.assertEqual(self.run_export(commit)[0], 2)
        self.assertFalse(self.out.exists())
        self.assertFalse(self.report.exists())

    def test_export_is_deterministic(self):
        commit = self.baseline()
        self.assertEqual(self.run_export(commit)[0], 0)
        first = self.tree_digest(self.out)
        second_out = self.base / "candidate-2"
        self.assertEqual(self.run_export(
            commit, out=second_out, report=self.controls / "report-2.json",
            manifest=self.controls / "manifest-2.json",
        )[0], 0)
        self.assertEqual(first, self.tree_digest(second_out))

    def test_export_reads_commit_not_working_tree(self):
        commit = self.baseline()
        (self.repo / "README.md").write_text("uncommitted " + PRIVATE_VALUE, encoding="utf-8")
        (self.repo / "untracked.txt").write_text("inert", encoding="utf-8")
        self.assertEqual(self.run_export(commit)[0], 0)
        self.assertEqual((self.out / "README.md").read_text(encoding="utf-8"), "Inert public readme.\n")
        self.assertFalse((self.out / "untracked.txt").exists())

    def test_first_matching_rule_wins(self):
        self.write_controls(rules=[
            {"match": "src/secret-ops.sh", "class": "b", "reason": "host-specific"},
            {"match": "src/**", "class": "a", "reason": "fixture"},
            {"match": "**", "class": "b", "reason": "default exclusion"},
        ])
        commit = self.commit({"src/secret-ops.sh": PRIVATE_VALUE, "src/ok.rs": "// inert\n", "other.md": "x"})
        self.assertEqual(self.run_export(commit)[0], 0)
        self.assertTrue((self.out / "src" / "ok.rs").exists())
        self.assertFalse((self.out / "src" / "secret-ops.sh").exists())
        self.assertFalse((self.out / "other.md").exists())

    def test_output_inside_repository_is_refused(self):
        commit = self.baseline()
        code, _ = self.run_export(commit, out=self.repo / "candidate")
        self.assertEqual(code, 2)
        self.assertFalse((self.repo / "candidate").exists())

    def test_existing_output_is_refused(self):
        commit = self.baseline()
        self.out.mkdir()
        code, _ = self.run_export(commit)
        self.assertEqual(code, 2)
        self.assertEqual(list(self.out.iterdir()), [])

    def test_report_or_manifest_inside_output_is_refused(self):
        commit = self.baseline()
        for kwargs in [{"report": self.out / "report.json"}, {"manifest": self.out / "manifest.json"}]:
            with self.subTest(kwargs=list(kwargs)):
                self.assertEqual(self.run_export(commit, **kwargs)[0], 2)
                self.assertFalse(self.out.exists())

    def test_existing_report_or_manifest_is_not_overwritten(self):
        commit = self.baseline()
        self.manifest.write_text("[]", encoding="utf-8")
        self.assertEqual(self.run_export(commit)[0], 2)
        self.assertEqual(self.manifest.read_text(encoding="utf-8"), "[]")
        self.assertFalse(self.out.exists())

    def test_abbreviated_or_unknown_commit_is_refused(self):
        commit = self.baseline()
        self.assertEqual(self.run_export(commit[:12])[0], 2)
        self.assertEqual(self.run_export("0" * 40)[0], 2)
        self.assertFalse(self.out.exists())


class ControlValidationTests(ExportFixture):
    def test_rules_reject_unknown_class_bad_glob_and_missing_reason(self):
        commit = self.baseline()
        for rule in [
            {"match": "src/**", "class": "x", "reason": "r"},
            {"match": "/src/**", "class": "a", "reason": "r"},
            {"match": "src/../x", "class": "a", "reason": "r"},
            {"match": "src/a**b", "class": "a", "reason": "r"},
            {"match": "src/**", "class": "a"},
            {"match": "src/**", "class": "a", "reason": " "},
        ]:
            with self.subTest(rule=rule):
                self.write_controls(rules=[rule])
                self.assertEqual(self.run_export(commit)[0], 2)
                self.assertFalse(self.out.exists())

    def test_rewrite_replacement_may_not_contain_denied_value(self):
        commit = self.baseline()
        self.write_controls(rewrites=[
            {"id": "relay-1", "class": "relay-endpoint", "find": PRIVATE_VALUE, "replace": "x" + SECOND_VALUE},
        ])
        code, output = self.run_export(commit)
        self.assertEqual(code, 2)
        self.assert_no_private_values(output)

    def test_rewrites_are_single_pass_and_longest_first(self):
        longer = PRIVATE_VALUE + "_SUFFIX"
        self.write_controls(denylist=[PRIVATE_VALUE], rewrites=[
            {"id": "short", "class": "relay-endpoint", "find": PRIVATE_VALUE, "replace": "short.example.invalid"},
            {"id": "long", "class": "relay-endpoint", "find": longer, "replace": "long.example.invalid"},
        ])
        commit = self.commit({
            "README.md": "inert\n",
            "tests/relay.txt": longer + " " + PRIVATE_VALUE + "\n",
        })
        self.assertEqual(self.run_export(commit)[0], 0)
        self.assertEqual((self.out / "tests" / "relay.txt").read_text(encoding="utf-8"),
                         "long.example.invalid short.example.invalid\n")

    def test_committed_rules_file_is_well_formed_and_default_deny(self):
        if not (HERE / "public-export-rules.json").exists():
            self.skipTest("the export rules stay in the private repository")
        rules = EXPORTER.load_rules(HERE / "public-export-rules.json")
        self.assertGreater(len(rules), 0)
        # A catch-all rule would hide new paths instead of reporting them.
        self.assertNotIn("**", [rule.pattern for rule in rules])
        self.assertTrue({rule.cls for rule in rules} <= {"a", "b", "c", "o"})
        for rule in rules:
            if rule.cls == "o":
                # Every public overlay source stays private-repository-only.
                source_rule = EXPORTER.classify(rule.source, rules)
                self.assertIsNotNone(source_rule, rule.source)
                self.assertEqual(source_rule.cls, "b", rule.source)

    def test_macos_exit67_rewrite_scope_is_three_exact_paths_not_directories(self):
        if not (HERE / "public-export-rules.json").exists():
            self.skipTest("the export rules stay in the private repository")
        rules = EXPORTER.load_rules(HERE / "public-export-rules.json")
        for path in (
            "tools/macos/aegis-network-extension/src/identity_authorization/tests/report.rs",
            "tools/macos/aegis-network-extension/src/menu_flow/tests/setup.rs",
            "tools/macos/aegis-network-extension/src/menu_model/tests/parsing.rs",
        ):
            with self.subTest(path=path):
                rule = EXPORTER.classify(path, rules)
                self.assertEqual((rule.cls, rule.pattern), ("c", path))
                self.assertEqual(sum(row.pattern == path for row in rules), 1)
                sibling = path.rsplit("/", 1)[0] + "/unreviewed.rs"
                self.assertEqual(EXPORTER.classify(sibling, rules).cls, "a")


class OverlayTests(ExportFixture):
    """Class o: a tracked private file is replaced by a reviewed public overlay."""

    PUBLIC_WORKFLOW = "name: public\njobs:\n  test:\n    runs-on: ubuntu-24.04\n"

    def overlay_rules(self, **extra):
        rule = {"match": ".github/workflows/ci.yml", "class": "o",
                "source": "public-overlay/.github/workflows/ci.yml", "reason": "fixture"}
        rule.update(extra)
        return [
            rule,
            {"match": ".github/**", "class": "a", "reason": "fixture"},
            {"match": "public-overlay/**", "class": "b", "reason": "fixture"},
            {"match": "README.md", "class": "a", "reason": "fixture"},
            {"match": "src/**", "class": "a", "reason": "fixture"},
        ]

    def overlay_commit(self, overlay_text=None, extra=None):
        files = {
            "README.md": "Inert public readme.\n",
            "src/lib.rs": "// inert\n",
            ".github/workflows/ci.yml": "runs-on: [self-hosted, " + PRIVATE_VALUE + "]\n",
            "public-overlay/.github/workflows/ci.yml": (
                self.PUBLIC_WORKFLOW if overlay_text is None else overlay_text),
        }
        files.update(extra or {})
        return self.commit(files, executable={"public-overlay/.github/workflows/ci.yml"})

    def test_overlay_replaces_private_file_verbatim_and_source_stays_private(self):
        self.write_controls(rules=self.overlay_rules())
        commit = self.overlay_commit()
        code, output = self.run_export(commit)
        self.assertEqual(code, 0, output)
        published = self.out / ".github" / "workflows" / "ci.yml"
        self.assertEqual(published.read_text(encoding="utf-8"), self.PUBLIC_WORKFLOW)
        self.assertEqual(published.stat().st_mode & 0o777, 0o755)
        self.assertFalse((self.out / "public-overlay").exists())
        report = self.read_report()
        self.assertEqual(report["counts"]["o"], 1)
        self.assertEqual(report["overlays"], [{
            "path": ".github/workflows/ci.yml",
            "source": "public-overlay/.github/workflows/ci.yml"}])
        manifest = json.loads(self.manifest.read_text(encoding="utf-8"))
        self.assertIn(".github/workflows/ci.yml", manifest)
        self.assertNotIn("public-overlay/.github/workflows/ci.yml", manifest)
        self.assert_no_private_values(output, self.report.read_text(encoding="utf-8"))

    def test_overlay_with_private_value_refuses_export(self):
        self.write_controls(rules=self.overlay_rules())
        commit = self.overlay_commit(overlay_text="runs-on: " + PRIVATE_VALUE + "\n")
        code, output = self.run_export(commit)
        self.assertEqual(code, 1)
        self.assertFalse(self.out.exists())
        report_text = self.report.read_text(encoding="utf-8")
        self.assertIn("denylist-content-match", report_text)
        self.assert_no_private_values(output, report_text)

    def test_overlay_source_must_be_tracked_and_excluded(self):
        for rules, category in [
            (self.overlay_rules(source="public-overlay/missing.yml"), "overlay-source-missing"),
            ([{"match": ".github/workflows/ci.yml", "class": "o", "source": "src/lib.rs",
               "reason": "fixture"}] + self.overlay_rules()[1:], "overlay-source-not-excluded"),
        ]:
            with self.subTest(category=category):
                self.temp.cleanup()
                self.setUp()
                self.write_controls(rules=rules)
                code, _ = self.run_export(self.overlay_commit())
                self.assertEqual(code, 1)
                self.assertFalse(self.out.exists())
                self.assertIn(category, {f["class"] for f in self.read_report()["failures"]})

    def test_overlay_without_tracked_target_refuses_export(self):
        rules = self.overlay_rules(match=".github/workflows/public-only.yml")
        self.write_controls(rules=rules)
        code, _ = self.run_export(self.overlay_commit())
        self.assertEqual(code, 1)
        self.assertIn("overlay-target-missing", {f["class"] for f in self.read_report()["failures"]})

    def test_overlay_rule_shape_is_validated(self):
        commit = self.overlay_commit()
        for rule in [
            {"match": ".github/workflows/*.yml", "class": "o", "source": "public-overlay/x", "reason": "r"},
            {"match": ".github/workflows/ci.yml", "class": "o", "reason": "r"},
            {"match": ".github/workflows/ci.yml", "class": "a", "source": "public-overlay/x", "reason": "r"},
            {"match": ".github/workflows/ci.yml", "class": "o", "source": "../x", "reason": "r"},
            {"match": ".github/workflows/ci.yml", "class": "o", "source": ".github/workflows/ci.yml", "reason": "r"},
        ]:
            with self.subTest(rule=rule):
                self.write_controls(rules=[rule] + self.overlay_rules()[1:])
                self.assertEqual(self.run_export(commit)[0], 2)
                self.assertFalse(self.out.exists())

    def test_included_workflow_referencing_excluded_path_refuses_export(self):
        rules = [
            {"match": ".github/workflows/ci.yml", "class": "a", "reason": "fixture"},
            {"match": "README.md", "class": "a", "reason": "fixture"},
            {"match": "scripts/private-contract.sh", "class": "b", "reason": "fixture"},
        ]
        self.write_controls(rules=rules)
        commit = self.commit({
            "README.md": "inert\n",
            ".github/workflows/ci.yml": "steps:\n  - run: bash scripts/private-contract.sh\n",
            "scripts/private-contract.sh": "#!/bin/sh\n",
        })
        code, _ = self.run_export(commit)
        self.assertEqual(code, 1)
        self.assertFalse(self.out.exists())
        self.assertIn({"class": "workflow-references-excluded-path",
                       "path": ".github/workflows/ci.yml"}, self.read_report()["failures"])


if __name__ == "__main__":
    unittest.main()
