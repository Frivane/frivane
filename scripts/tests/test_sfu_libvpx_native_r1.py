#!/usr/bin/env python3
"""Source/archive controls for the optional native SFU build recipe."""

import contextlib
import io
import os
from pathlib import Path
import sys
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock


SCRIPT = Path(__file__).resolve().parents[1] / "qa/sfu-libvpx-native-r1.py"
scope = {"__name__": "sfu_libvpx_recipe_test"}
exec(compile(SCRIPT.read_bytes(), str(SCRIPT), "exec"), scope)


class NativeSourceControls(unittest.TestCase):
    def test_linux_x86_64_profile_is_fixed_and_host_bounded(self):
        profile = scope["linux_x86_64_profile"]("linux", "x86_64")
        self.assertEqual(profile["target"], "x86_64-linux-gcc")
        self.assertEqual(profile["source_archive_sha256"],
                         "d7f22e7ca80ba6cfbe16e867400e9cb28e7349efd1eb823836ab45c23a8ee0b1")
        self.assertEqual(profile["configure_flags"], ["--target=x86_64-linux-gcc"])
        for platform, machine in (("darwin", "arm64"), ("linux", "aarch64"),
                                  ("linux", "i686")):
            with self.subTest(platform=platform, machine=machine):
                with self.assertRaisesRegex(RuntimeError, "native_linux_x86_64_host_refusal"):
                    scope["linux_x86_64_profile"](platform, machine)

    def test_linux_profile_refuses_wrong_source_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "source.tar"
            archive.write_bytes(b"tampered archive")
            with self.assertRaisesRegex(RuntimeError, "native_source_archive_pin_refusal"):
                scope["verify_linux_source_archive"](archive)

    def test_linux_profile_refuses_host_before_execution_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "execution"
            receipt = root / "receipt.json"
            argv = [str(SCRIPT), "--source-repo", str(root / "source"),
                    "--execution-dir", str(output), "--receipt", str(receipt),
                    "--profile", "linux-x86_64"]
            with mock.patch.object(sys, "argv", argv), \
                    mock.patch.object(scope["platform"], "machine", return_value="aarch64"), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as raised:
                scope["main"]()
            self.assertEqual(raised.exception.code, 2)
            self.assertFalse(output.exists())
            self.assertFalse(receipt.exists())

    def test_linux_profile_requires_toolchain_inventory(self):
        # Absolute root-owned /usr/bin resolution, never PATH search: empty bindir -> refusal.
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp).resolve()
            with self.assertRaisesRegex(RuntimeError, "native_linux_tool_missing_refusal"):
                scope["linux_toolchain_inventory"](directory=empty, owner=os.getuid(), trusted=empty)

    def test_recipe_bytes_must_match_committed_operator(self):
        with tempfile.TemporaryDirectory() as tmp:
            operator = Path(tmp)
            script = operator / "scripts/qa/sfu-libvpx-native-r1.py"
            script.parent.mkdir(parents=True)
            script.write_bytes(b"pinned recipe\n")
            subprocess.run(["git", "init", "-q", str(operator)], check=True,
                           capture_output=True, timeout=10)
            subprocess.run(["git", "-C", str(operator), "add", "--", str(script)],
                           check=True, capture_output=True, timeout=10)
            subprocess.run(["git", "-C", str(operator),
                            "-c", "user.name=Aegis Test", "-c", "user.email=test@example.invalid",
                            "commit", "-qm", "pin"], check=True,
                           capture_output=True, timeout=10)
            accepted = scope["committed_recipe_identity"](operator, script)
            self.assertEqual(len(accepted["operator_source_commit"]), 40)
            script.write_bytes(b"modified recipe\n")
            with self.assertRaisesRegex(RuntimeError, "native_recipe_source_refusal"):
                scope["committed_recipe_identity"](operator, script)

    def test_exact_upstream_identity(self):
        self.assertEqual(scope["TAG"], "v1.17.0")
        self.assertEqual(scope["COMMIT"], "6df3ec34557879fff673706f4a1d9fbd0f3a6f0e")
        self.assertEqual(scope["TREE"], "f83d33a1ba18b3a203e43596b5223042b62417a3")
        self.assertEqual(scope["REQUIRED_LINK_SYMBOLS"], {
            "vpx_codec_vp8_cx", "vpx_codec_vp8_dx",
            "vpx_codec_vp9_cx", "vpx_codec_vp9_dx",
        })
        self.assertEqual(scope["link_symbols_for_platform"]("darwin"), {
            "_vpx_codec_vp8_cx", "_vpx_codec_vp8_dx",
            "_vpx_codec_vp9_cx", "_vpx_codec_vp9_dx",
        })
        self.assertEqual(scope["link_symbols_for_platform"]("linux"),
                         scope["REQUIRED_LINK_SYMBOLS"])
        self.assertNotEqual(scope["link_symbols_for_platform"]("darwin"),
                            scope["REQUIRED_LINK_SYMBOLS"])

    def test_archive_rejects_traversal_and_symlink_escape(self):
        for name, kind, link in [("../escape", tarfile.REGTYPE, ""),
                                 ("inside", tarfile.SYMTYPE, "../../escape")]:
            with self.subTest(name=name, kind=kind), tempfile.TemporaryDirectory() as tmp:
                source = Path(tmp) / "source.tar"
                with tarfile.open(source, "w:") as archive:
                    entry = tarfile.TarInfo(name)
                    entry.type = kind
                    entry.linkname = link
                    if kind == tarfile.REGTYPE:
                        entry.size = 1
                        archive.addfile(entry, io.BytesIO(b"x"))
                    else:
                        archive.addfile(entry)
                with self.assertRaises((RuntimeError, tarfile.TarError)):
                    scope["unpack"](source, Path(tmp) / "unpacked")
                self.assertFalse((Path(tmp) / "escape").exists())

    def test_fake_git_source_refused_before_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            source.mkdir()
            with self.assertRaises(RuntimeError):
                scope["source_archive"](source, Path(tmp) / "source.tar")
            self.assertFalse((Path(tmp) / "source.tar").exists())


if __name__ == "__main__":
    unittest.main()
