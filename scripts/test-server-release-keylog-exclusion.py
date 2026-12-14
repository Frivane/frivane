#!/usr/bin/env python3
"""Causal release-message checks for the stand-only server keylog feature."""

import importlib.util
import hashlib
import json
from pathlib import Path
import subprocess
import sys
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


class SfuServerReleaseKeylogGate(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        root = Path(self.directory.name)
        self.manifest = root / "Cargo.toml"
        self.manifest.write_text("[package]\nname = 'aegis-server'\n")
        self.binary = root / "aegis-server"
        self.binary.write_bytes(b"synthetic SFU executable, not a native build")
        self.messages = root / "messages.jsonl"
        self.record = {
            "reason": "compiler-artifact",
            "manifest_path": str(self.manifest),
            "target": {"name": "aegis-server", "kind": ["bin"]},
            "features": ["sfu-media-vp8", "webrtc-carrier"],
            "profile": {"debug_assertions": False, "opt_level": "3"},
            "executable": str(self.binary),
        }
        self.write_record()

    def write_record(self, **changes):
        self.messages.write_text(json.dumps(dict(self.record, **changes)) + "\n")

    def verify(self):
        return MODULE.verify(self.messages, self.manifest, self.binary,
                             sfu_media_vp8=True)

    def test_media_requires_explicit_opt_in(self):
        with self.assertRaises(ValueError):
            MODULE.verify(self.messages, self.manifest, self.binary)
        self.assertEqual(self.verify(), hashlib.sha256(self.binary.read_bytes()).hexdigest())

    def test_media_variant_rejects_missing_duplicate_and_extra_features(self):
        for features in (
            [], ["webrtc-carrier"], ["sfu-media-vp8"],
            ["sfu-media-vp8", "webrtc-carrier", "webrtc-carrier"],
            ["default", "sfu-media-vp8", "webrtc-carrier"],
            ["research-export", "sfu-media-vp8", "webrtc-carrier"],
            ["privacy-stand-h3-keylog", "sfu-media-vp8", "webrtc-carrier"],
            ["privacy-stand-h3-keylog"], None, "sfu-media-vp8,webrtc-carrier",
        ):
            with self.subTest(features=features):
                self.write_record(features=features)
                with self.assertRaises(ValueError):
                    self.verify()

    def test_media_keeps_artifact_identity_and_release_checks(self):
        for change in (
            {"profile": {"debug_assertions": True, "opt_level": "3"}},
            {"profile": {"debug_assertions": False, "opt_level": "0"}},
            {"executable": str(self.binary.with_name("other"))},
            {"manifest_path": str(self.manifest.with_name("other.toml"))},
            {"target": {"name": "aegis-server", "kind": ["lib"]}},
        ):
            with self.subTest(change=change):
                self.write_record(**change)
                with self.assertRaises(ValueError):
                    self.verify()
        self.write_record()
        self.messages.write_text(self.messages.read_text() * 2)
        with self.assertRaises(ValueError):
            self.verify()

    def test_media_copy_still_requires_the_checked_bytes(self):
        digest = self.verify()
        copy = self.binary.with_name("packaged-server")
        copy.write_bytes(self.binary.read_bytes())
        MODULE.verify_copy(copy, digest)
        copy.write_bytes(b"different package executable")
        with self.assertRaises(ValueError):
            MODULE.verify_copy(copy, digest)

    def test_cli_media_flag_is_explicit_and_keylog_stays_forbidden(self):
        command = [sys.executable, "-I", "-B", str(SCRIPT),
                   "--messages", str(self.messages), "--manifest", str(self.manifest),
                   "--binary", str(self.binary)]
        self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
        result = subprocess.run(command + ["--sfu-media-vp8"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), self.verify())
        self.write_record(features=["privacy-stand-h3-keylog", *self.record["features"]])
        self.assertNotEqual(
            subprocess.run(command + ["--sfu-media-vp8"], capture_output=True).returncode, 0)


if __name__ == "__main__":
    unittest.main()
