#!/usr/bin/env python3
"""Synthetic, offline tests for private bundle-status query preparation."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

source = Path(__file__).with_name("prepare-bundle-status-queries.py")
spec = importlib.util.spec_from_file_location("prepare_bundle_status_queries", source)
subject = importlib.util.module_from_spec(spec)
spec.loader.exec_module(subject)


class PrepareBundleStatusQueriesTests(unittest.TestCase):
    def fixture(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name) / "repo"
        root.mkdir()
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        private = Path(work.name) / "private"
        private.mkdir(mode=0o700)
        return root, private

    def tracked(self, root, name, contents):
        path = root / "scripts/tests/fixtures/evidence" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents)
        subprocess.run(["git", "add", "--", str(path.relative_to(root))], cwd=root,
                       check=True, stdout=subprocess.DEVNULL)

    def test_exact_bundle_capabilities_are_digest_only_and_deduplicated(self):
        root, private = self.fixture()
        token = "ab" * 32
        url = "https://example.invalid/bundle/download?token=" + token
        self.tracked(root, "one/receipt.raw", url + "\n" + url)
        self.tracked(root, "two/receipt.json", json.dumps({"url": url}))
        self.tracked(root, "three/other.raw", "https://example.invalid/relay?token=" + "cd" * 32)
        self.assertEqual(subject.prepare(root, private), (1, 2, 0))
        batch = (private / "status-queries.json").read_text()
        mapping = (private / "case-map.json").read_text()
        self.assertNotIn(token, batch + mapping)
        self.assertEqual(json.loads(batch)["queries"], [{
            "opaque_id": "case-001", "digest": hashlib.sha256(token.encode()).hexdigest()}])
        self.assertEqual(len(json.loads(mapping)["cases"][0]["tracked_files"]), 2)
        for name in ("status-queries.json", "case-map.json"):
            self.assertEqual((private / name).stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            subject.prepare(root, private)

    def test_public_destination_and_partial_output_refuse(self):
        root, private = self.fixture()
        self.tracked(root, "one/receipt.raw", "https://example.invalid/bundle?token=" + "ef" * 32)
        public = Path(private.parent) / "public"
        public.mkdir(mode=0o755)
        with self.assertRaises(ValueError):
            subject.prepare(root, public)
        (private / "case-map.json").write_text("occupied")
        with self.assertRaises(FileExistsError):
            subject.prepare(root, private)
        self.assertFalse((private / "status-queries.json").exists())


if __name__ == "__main__":
    unittest.main()
