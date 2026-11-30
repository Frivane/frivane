"""An unqualified Chrome capture cannot replace the checked-in profile."""

import importlib.util
import contextlib
import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "refresh_chrome_profile", ROOT / "scripts" / "refresh-chrome-profile.py"
)
assert SPEC and SPEC.loader
REFRESH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REFRESH)


class IsolatedCaptureOutput(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-chrome-output-test-")
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name).resolve() / "new-capture"
        self.directory.mkdir(mode=0o700)
        # Direct writer tests use the active version; future versions require
        # their own raw DNS-SNI and QUIC witness in the CLI path.
        self.profile = 'measured_chrome = "157.0.8103.38"\n'
        self.preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
        self.baseline = REFRESH.PROFILE.read_bytes()
        self.chrome = Path(self.temp.name).resolve() / "Google Chrome for Testing"
        self.chrome.write_bytes(b"fake-chrome-158")
        self.chrome.chmod(0o700)

    def write(self, directory=None):
        return REFRESH.write_isolated_capture(
            directory or self.directory,
            self.profile,
            self.preface,
            "157.0.8103.38",
            "macos-arm64",
            "15.7.1",
            hashlib.sha256(self.baseline).hexdigest(),
            hashlib.sha256(b"fake-chrome-158").hexdigest(),
        )

    def test_private_exclusive_candidate_preserves_checked_in_profile(self):
        self.write()
        self.assertEqual(REFRESH.PROFILE.read_bytes(), self.baseline)
        candidate = self.directory / "candidate-profile.toml"
        fixture = self.directory / "h2-connection-preface.hex"
        metadata = self.directory / "capture-metadata.json"
        self.assertEqual(candidate.read_text(), self.profile)
        self.assertEqual(fixture.read_text(), self.preface.hex() + "\n")
        record = json.loads(metadata.read_text())
        self.assertEqual(record["chrome_version"], "157.0.8103.38")
        self.assertEqual(record["host_os"], "macos-arm64")
        self.assertEqual(record["host_os_release"], "15.7.1")
        self.assertFalse(record["qualified"])
        self.assertIn("webrtc_dtls_ice_rtp", record["not_captured"])
        self.assertIn("inherited_unmeasured_chrome_157_fields", record["not_captured"])
        for path in (candidate, fixture, metadata):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(path.stat().st_nlink, 1)
        with self.assertRaises((ValueError, OSError)):
            self.write()
        self.assertEqual(REFRESH.PROFILE.read_bytes(), self.baseline)

    def test_writer_rejects_malformed_executable_digest_without_output(self):
        with self.assertRaisesRegex(ValueError, "executable digest"):
            REFRESH.write_isolated_capture(
                self.directory, self.profile, self.preface, "157.0.8103.38",
                "macos-arm64", "15.7.1", hashlib.sha256(self.baseline).hexdigest(),
                "AB" * 32,
            )
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_cli_refuses_executable_mutated_during_capture_without_marker(self):
        captures = self.captured()
        argv = [
            "refresh-chrome-profile.py", "--chrome", str(self.chrome),
            "--require-chrome", "--write", "--output-dir", str(self.directory),
        ]
        def mutate_during_capture(*_args):
            self.chrome.write_bytes(b"changed-chrome-158")
            return captures["quic"]
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(REFRESH, "chrome_version", return_value="158" ".0.0.1"), \
             mock.patch.object(REFRESH, "capture_tcp_hello", return_value=captures["tcp"]), \
             mock.patch.object(REFRESH, "capture_h2", return_value=captures["h2"]), \
             mock.patch.object(REFRESH, "capture_quic", side_effect=mutate_during_capture), \
             mock.patch.object(REFRESH, "capture_fetch_post", return_value=captures["fetch"]), \
             mock.patch.object(REFRESH, "capture_dns_sni_hello", return_value=b""):
            with self.assertRaisesRegex(RuntimeError, "Chrome executable changed"):
                REFRESH.main()
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_linux_candidate_refuses_host_network_before_output_or_browser(self):
        argv = [
            "refresh-chrome-profile.py", "--chrome", str(self.chrome),
            "--require-chrome", "--write", "--output-dir", str(self.directory),
        ]
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(REFRESH.platform, "system", return_value="Linux"), \
             mock.patch.object(REFRESH.socket, "if_nameindex",
                               return_value=[(1, "lo"), (2, "eth0")]), \
             mock.patch.object(REFRESH, "_open_private_capture_directory",
                               side_effect=AssertionError("output opened on host network")), \
             mock.patch.object(REFRESH, "_capture_main",
                               side_effect=AssertionError("browser launched on host network")):
            with self.assertRaisesRegex(RuntimeError, "loopback-only network"):
                REFRESH.main()

    def test_linux_candidate_network_guard_accepts_only_one_loopback_interface(self):
        with mock.patch.object(REFRESH.socket, "if_nameindex", return_value=[(1, "lo")]):
            REFRESH.require_linux_loopback_only_network()
        for interfaces in ([], [(1, "lo"), (2, "tun0")], [(1, "eth0")]):
            with self.subTest(interfaces=interfaces), \
                 mock.patch.object(REFRESH.socket, "if_nameindex", return_value=interfaces):
                with self.assertRaisesRegex(RuntimeError, "loopback-only network"):
                    REFRESH.require_linux_loopback_only_network()

    def test_rejects_world_readable_directory(self):
        self.directory.chmod(0o755)
        with self.assertRaises((ValueError, OSError)):
            self.write()
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_rejects_symlink_directory(self):
        link = Path(self.temp.name) / "link"
        link.symlink_to(self.directory, target_is_directory=True)
        with self.assertRaises((ValueError, OSError)):
            self.write(link)
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_rejects_symlink_parent(self):
        parent_link = Path(self.temp.name).resolve() / "parent-link"
        parent_link.symlink_to(self.directory.parent, target_is_directory=True)
        with self.assertRaises((ValueError, OSError)):
            self.write(parent_link / self.directory.name)
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_rejects_relative_and_tracked_output(self):
        with self.assertRaises((ValueError, OSError)):
            self.write(Path("relative-capture"))
        with self.assertRaises((ValueError, OSError)):
            self.write(ROOT / "aegis-chrome-profile")

    def test_rejects_oversized_candidate_before_write(self):
        self.profile = "x" * (64 * 1024 + 1)
        with self.assertRaises((ValueError, OSError)):
            self.write()
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_refuses_mismatched_or_missing_profile_version_before_write(self):
        for candidate in ('measured_chrome = "158' '.0.0.1"\n', '[metadata]\nname = "candidate"\n'):
            with self.subTest(candidate=candidate):
                self.profile = candidate
                with self.assertRaisesRegex(ValueError, "version"):
                    self.write()
                self.assertEqual(list(self.directory.iterdir()), [])

    def test_refuses_replaced_output_name_with_held_directory_fd(self):
        held = REFRESH._open_private_capture_directory(self.directory)
        moved = Path(self.temp.name) / "moved"
        self.directory.rename(moved)
        self.directory.mkdir(mode=0o700)
        try:
            with self.assertRaisesRegex(ValueError, "changed"):
                REFRESH.write_isolated_capture(
                    self.directory, self.profile, self.preface,
                    "157.0.8103.38", "macos-arm64", "15.7.1",
                    hashlib.sha256(self.baseline).hexdigest(),
                    hashlib.sha256(b"fake-chrome-158").hexdigest(), held,
                )
        finally:
            os.close(held)
        self.assertEqual(list(self.directory.iterdir()), [])
        self.assertEqual(list(moved.iterdir()), [])

    def captured(self):
        profile = tomllib.loads(REFRESH.PROFILE.read_text())
        tcp = profile["tls"]
        quic = profile["quic"]
        h2 = profile["http2"]
        captures = {
            "tcp": {
                "tls13": tcp["tls13_ciphers"],
                "tls12": tcp["tls12_ciphers"],
                "groups": tcp["groups"],
                "sigalgs": tcp["signature_algorithms"],
                "alpn": tcp["alpn_h2_http11"],
                "grease": tcp["grease"],
            },
            "h2": {
                "settings": [(item["id"], item["value"]) for item in h2["settings"]],
                "window_increment": h2["connection_window_increment"],
                "headers_priority": None,
                "alpn": "h2",
                "preview": b"",
            },
            "quic": {
                "tls13": quic["tls13_ciphers"],
                "groups": quic["groups"],
                "sigalgs": quic["signature_algorithms"],
                "alpn": ["h3"],
                "grease": quic["grease"],
                "grease_extensions": False,
                "transport": quic["transport"],
            },
            "fetch": {
                "ordinary": h2["header_order"],
                "weight": h2["headers_priority"]["weight"] + 1,
                "exclusive": True,
                "dependency": 0,
            },
        }
        return captures

    def test_cli_writes_separate_candidate_even_without_drift(self):
        captures = self.captured()
        profile = tomllib.loads(REFRESH.PROFILE.read_text())
        argv = [
            "refresh-chrome-profile.py", "--chrome", str(self.chrome),
            "--require-chrome", "--write", "--output-dir", str(self.directory),
        ]
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(REFRESH, "find_chrome", return_value=str(self.chrome)), \
             mock.patch.object(REFRESH, "chrome_version", return_value=profile["measured_chrome"]), \
             mock.patch.object(REFRESH, "capture_tcp_hello", return_value=captures["tcp"]), \
             mock.patch.object(REFRESH, "capture_h2", return_value=captures["h2"]), \
             mock.patch.object(REFRESH, "capture_quic", return_value=captures["quic"]), \
             mock.patch.object(REFRESH, "capture_fetch_post", return_value=captures["fetch"]), \
             mock.patch.object(REFRESH, "capture_dns_sni_hello", return_value=b""):
            self.assertEqual(REFRESH.main(), 2)
        self.assertEqual(REFRESH.PROFILE.read_bytes(), self.baseline)
        self.assertTrue((self.directory / "capture-metadata.json").is_file())
        metadata = json.loads((self.directory / "capture-metadata.json").read_text())
        self.assertEqual(metadata["chrome_executable_sha256"], hashlib.sha256(b"fake-chrome-158").hexdigest())

    def report(self, captures, version=None):
        """Exercise the actual report-only CLI, without starting a browser."""
        profile = tomllib.loads(self.baseline.decode())
        output = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(contextlib.redirect_stdout(output))
            stack.enter_context(mock.patch.object(sys, "argv", [
                "refresh-chrome-profile.py", "--require-chrome",
                "--chrome", str(self.chrome),
            ]))
            stack.enter_context(mock.patch.object(REFRESH, "find_chrome", return_value=str(self.chrome)))
            stack.enter_context(mock.patch.object(REFRESH, "chrome_version",
                                                  return_value=version or profile["measured_chrome"]))
            for name, value in captures.items():
                function = {"tcp": "capture_tcp_hello", "h2": "capture_h2",
                            "quic": "capture_quic", "fetch": "capture_fetch_post"}[name]
                stack.enter_context(mock.patch.object(REFRESH, function, return_value=value))
            try:
                result = REFRESH.main()
            finally:
                self.assertEqual(REFRESH.PROFILE.read_bytes(), self.baseline)
                self.assertEqual(list(self.directory.iterdir()), [])
        return result, output.getvalue()

    def test_report_complete_match_is_read_only(self):
        result, output = self.report(self.captured())
        self.assertEqual(result, 0)
        self.assertIn("OK: profile matches this Chrome", output)

    def test_report_future_build_reports_drift_without_release_write(self):
        result, output = self.report(self.captured(), "158.0.8127.18")
        self.assertEqual(result, 2)
        self.assertIn("DRIFT:", output)

    def test_report_missing_surfaces_cannot_claim_match_or_drift(self):
        # Previous code silently skipped each missing field, returning MATCH
        # for synthetic matching survivors. Missing QUIC must not mean 'no drift'.
        for missing in ("h2_settings", "h2_window", "h2_alpn", "quic", "quic_tp", "fetch"):
            for version in (None, "158.0.8127.18"):
                with self.subTest(missing=missing, version=version):
                    captures = self.captured()
                    if missing == "h2_settings":
                        captures["h2"]["settings"] = []
                    elif missing == "h2_window":
                        captures["h2"]["window_increment"] = None
                    elif missing == "h2_alpn":
                        captures["h2"]["alpn"] = None
                    elif missing == "quic_tp":
                        captures["quic"]["transport"] = {}
                    else:
                        captures[missing] = None
                    with self.assertRaisesRegex(RuntimeError, "Chrome capture incomplete"):
                        self.report(captures, version)

    def test_cli_refuses_template_changed_before_completion_marker(self):
        captures = self.captured()
        profile = tomllib.loads(REFRESH.PROFILE.read_text())
        mutable_template = Path(self.temp.name).resolve() / "mutable-template.toml"
        mutable_template.write_bytes(self.baseline)
        original_writer = REFRESH.write_isolated_capture

        def mutate_then_write(*args):
            mutable_template.write_text('measured_chrome = "159' '.0.0.1"\n')
            return original_writer(*args)

        argv = [
            "refresh-chrome-profile.py", "--chrome", str(self.chrome),
            "--require-chrome", "--write", "--output-dir", str(self.directory),
        ]
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(REFRESH, "PROFILE", mutable_template), \
             mock.patch.object(REFRESH, "find_chrome", return_value=str(self.chrome)), \
             mock.patch.object(REFRESH, "chrome_version", return_value=profile["measured_chrome"]), \
             mock.patch.object(REFRESH, "capture_tcp_hello", return_value=captures["tcp"]), \
             mock.patch.object(REFRESH, "capture_h2", return_value=captures["h2"]), \
             mock.patch.object(REFRESH, "capture_quic", return_value=captures["quic"]), \
             mock.patch.object(REFRESH, "capture_fetch_post", return_value=captures["fetch"]), \
             mock.patch.object(REFRESH, "write_isolated_capture", side_effect=mutate_then_write):
            with self.assertRaisesRegex(ValueError, "source template changed"):
                REFRESH.main()
        self.assertEqual(list(self.directory.iterdir()), [])
        self.assertNotEqual(mutable_template.read_bytes(), self.baseline)
        self.assertEqual(REFRESH.PROFILE.read_bytes(), self.baseline)

    def test_writer_keeps_partial_attempt_when_template_changes_mid_write(self):
        mutable_template = Path(self.temp.name).resolve() / "mutable-mid-write.toml"
        mutable_template.write_bytes(self.baseline)
        original_writer = REFRESH._write_exclusive_capture_file

        def mutate_after_candidate(directory_fd, name, payload):
            original_writer(directory_fd, name, payload)
            if name == "candidate-profile.toml":
                mutable_template.write_text('measured_chrome = "159' '.0.0.1"\n')

        with mock.patch.object(REFRESH, "PROFILE", mutable_template), \
             mock.patch.object(REFRESH, "_write_exclusive_capture_file",
                               side_effect=mutate_after_candidate):
            with self.assertRaisesRegex(ValueError, "source template changed before completion"):
                self.write()
        self.assertTrue((self.directory / "candidate-profile.toml").is_file())
        self.assertFalse((self.directory / "capture-metadata.json").exists())

    def test_cli_refuses_incomplete_capture_without_output(self):
        captures = self.captured()
        captures["h2"]["settings"] = []
        argv = [
            "refresh-chrome-profile.py", "--chrome", str(self.chrome),
            "--require-chrome", "--write", "--output-dir", str(self.directory),
        ]
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(REFRESH, "find_chrome", return_value=str(self.chrome)), \
             mock.patch.object(REFRESH, "chrome_version", return_value="158" ".0.0.1"), \
             mock.patch.object(REFRESH, "capture_tcp_hello", return_value=captures["tcp"]), \
             mock.patch.object(REFRESH, "capture_h2", return_value=captures["h2"]), \
             mock.patch.object(REFRESH, "capture_quic", return_value=captures["quic"]), \
             mock.patch.object(REFRESH, "capture_fetch_post", return_value=captures["fetch"]), \
             mock.patch.object(REFRESH, "capture_dns_sni_hello", return_value=b""):
            with self.assertRaisesRegex(RuntimeError, "incomplete"):
                REFRESH.main()
        self.assertEqual(list(self.directory.iterdir()), [])
        self.assertEqual(REFRESH.PROFILE.read_bytes(), self.baseline)

    def test_default_write_still_updates_its_profile_and_preface_fixture(self):
        captures = self.captured()
        captures["h2"]["window_increment"] += 1
        mutable_template = Path(self.temp.name).resolve() / "default-profile.toml"
        mutable_fixture = Path(self.temp.name).resolve() / "default-preface.hex"
        mutable_template.write_bytes(self.baseline)
        argv = ["refresh-chrome-profile.py", "--chrome", str(self.chrome), "--require-chrome", "--write"]
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(REFRESH, "ROOT", Path(self.temp.name).resolve()), \
             mock.patch.object(REFRESH, "PROFILE", mutable_template), \
             mock.patch.object(REFRESH, "PREFACE_FIXTURE", mutable_fixture), \
             mock.patch.object(REFRESH, "find_chrome", return_value=str(self.chrome)), \
             mock.patch.object(REFRESH, "chrome_version", return_value="157.0.8103.38"), \
             mock.patch.object(REFRESH, "capture_tcp_hello", return_value=captures["tcp"]), \
             mock.patch.object(REFRESH, "capture_h2", return_value=captures["h2"]), \
             mock.patch.object(REFRESH, "capture_quic", return_value=captures["quic"]), \
             mock.patch.object(REFRESH, "capture_fetch_post", return_value=captures["fetch"]):
            self.assertEqual(REFRESH.main(), 2)
        self.assertIn('measured_chrome = "157.0.8103.38"', mutable_template.read_text())
        self.assertNotEqual(mutable_template.read_bytes(), self.baseline)
        self.assertEqual(
            mutable_fixture.read_text(),
            REFRESH.h2_preface(captures["h2"]["settings"], captures["h2"]["window_increment"]).hex() + "\n",
        )
        self.assertEqual(list(self.directory.iterdir()), [])
        self.assertEqual(REFRESH.PROFILE.read_bytes(), self.baseline)


if __name__ == "__main__":
    unittest.main()
