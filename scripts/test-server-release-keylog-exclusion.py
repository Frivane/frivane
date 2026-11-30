#!/usr/bin/env python3
"""Causal release-message checks for the stand-only server keylog feature."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


SCRIPT = Path(__file__).parent / "security/verify-server-release-keylog-exclusion.py"
SPEC = importlib.util.spec_from_file_location("server_release_keylog_gate", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class ServerReleaseKeylogGate(unittest.TestCase):
    def test_actual_compiler_artifact_must_be_feature_free_release_binary(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = root / "aegis-server/Cargo.toml"
            manifest.parent.mkdir()
            manifest.write_text("[package]\nname = 'aegis-server'\n")
            binary = root / "target/release/aegis-server"
            binary.parent.mkdir(parents=True)
            binary.write_bytes(b"synthetic executable bytes")
            messages = root / "build.jsonl"
            record = {
                "reason": "compiler-artifact",
                "manifest_path": str(manifest),
                "target": {"name": "aegis-server", "kind": ["bin"]},
                "features": [],
                "profile": {"debug_assertions": False, "opt_level": "3"},
                "executable": str(binary),
            }
            messages.write_text(json.dumps(record) + "\n")
            digest = MODULE.verify(messages, manifest, binary)
            copy = root / "package-server"
            copy.write_bytes(binary.read_bytes())
            MODULE.verify_copy(copy, digest)
            copy.write_bytes(b"other executable bytes")
            with self.assertRaises(ValueError):
                MODULE.verify_copy(copy, digest)
            for change in (
                {"features": ["privacy-stand-h3-keylog"]},
                {"features": ["default"]},
                {"profile": {"debug_assertions": True, "opt_level": "0"}},
                {"executable": str(root / "other")},
                {"manifest_path": str(root / "other/Cargo.toml")},
            ):
                bad = dict(record, **change)
                messages.write_text(json.dumps(bad) + "\n")
                with self.assertRaises(ValueError):
                    MODULE.verify(messages, manifest, binary)


if __name__ == "__main__":
    unittest.main()
