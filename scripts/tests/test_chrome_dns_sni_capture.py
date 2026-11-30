"""A DNS-SNI reference is private evidence, never a release profile."""

import importlib.util
import hashlib
import json
import stat
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "refresh_chrome_profile_dns", ROOT / "scripts" / "refresh-chrome-profile.py"
)
assert SPEC and SPEC.loader
REFRESH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REFRESH)
HOST = "aegis-profile-capture.invalid"
EXEC_SHA = "ab" * 32


def client_hello(host: str | None = HOST) -> bytes:
    extensions = b""
    if host is not None:
        name = host.encode("ascii")
        entry = b"\x00" + struct.pack(">H", len(name)) + name
        names = struct.pack(">H", len(entry)) + entry
        extensions = b"\x00\x00" + struct.pack(">H", len(names)) + names
    hello = (
        b"\x03\x03" + b"\x00" * 32 + b"\x00"
        + b"\x00\x02\x13\x01" + b"\x01\x00"
        + struct.pack(">H", len(extensions)) + extensions
    )
    handshake = b"\x01" + len(hello).to_bytes(3, "big") + hello
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


class DnsSniCapture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="aegis-chrome-sni-test-")
        self.addCleanup(self.tmp.cleanup)
        self.output = Path(self.tmp.name).resolve() / "candidate"
        self.output.mkdir(mode=0o700)
        self.original_profile = REFRESH.PROFILE.read_bytes()

    def test_sni_parser_requires_complete_exact_hostname(self):
        self.assertEqual(REFRESH.parse_client_hello(client_hello(HOST))["server_name"], HOST)
        self.assertIsNone(REFRESH.parse_client_hello(client_hello(None))["server_name"])
        with self.assertRaises(ValueError):
            REFRESH.parse_client_hello(client_hello(HOST)[:-1])

    def test_dns_navigation_is_reserved_local_and_bypasses_proxies(self):
        url, flags = REFRESH.dns_sni_navigation(41443)
        self.assertEqual(url, f"https://{HOST}:41443/")
        self.assertIn(f"--host-resolver-rules=MAP {HOST} 127.0.0.1", flags)
        self.assertIn("--no-proxy-server", flags)
        with self.assertRaises(ValueError):
            REFRESH.dns_sni_navigation(0)

    def test_dns_writer_is_private_unqualified_and_does_not_edit_profile(self):
        REFRESH.write_dns_sni_capture(self.output, "158.0.8127.18", HOST, client_hello(HOST), EXEC_SHA)
        raw = self.output / "dns-sni-clienthello.bin"
        marker = self.output / "dns-sni-metadata.json"
        self.assertEqual(raw.read_bytes(), client_hello(HOST))
        data = json.loads(marker.read_text())
        self.assertEqual(data["chrome_version"], "158.0.8127.18")
        self.assertEqual(data["server_name"], HOST)
        self.assertFalse(data["qualified"])
        self.assertEqual(data["capture_scope"], ["loopback_dns_sni_tcp_clienthello"])
        self.assertIn("completed_h3", data["not_captured"])
        for path in (raw, marker):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(REFRESH.PROFILE.read_bytes(), self.original_profile)
        with self.assertRaises((ValueError, OSError)):
            REFRESH.write_dns_sni_capture(self.output, "158.0.8127.18", HOST, client_hello(HOST), EXEC_SHA)

    def test_writer_rejects_malformed_executable_digest_without_output(self):
        with self.assertRaisesRegex(ValueError, "executable digest"):
            REFRESH.write_dns_sni_capture(
                self.output, "158.0.8127.18", HOST, client_hello(HOST), "AB" * 32
            )
        self.assertEqual(list(self.output.iterdir()), [])

    def test_wrong_sni_and_truncated_record_leave_no_completion_marker(self):
        for raw in (client_hello("other.invalid"), client_hello(HOST)[:-1]):
            with self.subTest(raw=raw[-8:]):
                with self.assertRaises(ValueError):
                    REFRESH.write_dns_sni_capture(self.output, "158.0.8127.18", HOST, raw, EXEC_SHA)
                self.assertEqual(list(self.output.iterdir()), [])

    def test_replaced_output_name_after_marker_is_refused(self):
        moved = Path(self.tmp.name).resolve() / "moved-at-completion"
        original = REFRESH._write_exclusive_capture_file

        def replace_after_marker(directory_fd, name, payload):
            original(directory_fd, name, payload)
            if name == "dns-sni-metadata.json":
                self.output.rename(moved)
                self.output.mkdir(mode=0o700)

        with mock.patch.object(REFRESH, "_write_exclusive_capture_file", side_effect=replace_after_marker):
            with self.assertRaisesRegex(ValueError, "changed"):
                REFRESH.write_dns_sni_capture(
                    self.output, "158.0.8127.18", HOST, client_hello(HOST), EXEC_SHA
                )
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertTrue((moved / "dns-sni-metadata.json").is_file())
        self.assertEqual(REFRESH.PROFILE.read_bytes(), self.original_profile)

    def test_hash_refuses_continuously_growing_executable_with_bounded_reads(self):
        binary = Path(self.tmp.name) / "Google Chrome for Testing"
        binary.write_bytes(b"seed")
        binary.chmod(0o700)
        real_read = REFRESH.os.read
        calls = 0

        def growing_read(descriptor, length):
            nonlocal calls
            calls += 1
            if calls > 3:
                raise AssertionError("unbounded executable read")
            chunk = real_read(descriptor, length)
            with binary.open("ab") as output:
                output.write(b"x")
            return chunk

        with mock.patch.object(REFRESH.os, "read", side_effect=growing_read):
            with self.assertRaisesRegex(RuntimeError, "Chrome executable changed"):
                REFRESH.chrome_executable_pin(str(binary))
        self.assertLessEqual(calls, 2)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_cli_binds_stable_executable_digest_before_completion(self):
        binary = Path(self.tmp.name) / "Google Chrome for Testing"
        binary.write_bytes(b"chrome-158-binary-v1")
        binary.chmod(0o700)
        argv = [
            "refresh-chrome-profile.py", "--chrome", str(binary),
            "--require-chrome", "--dns-sni-only", "--output-dir", str(self.output),
        ]
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(REFRESH, "chrome_version", return_value="158.0.8127.18"), \
             mock.patch.object(REFRESH, "capture_dns_sni_hello", return_value=client_hello(HOST)):
            self.assertEqual(REFRESH.main(), 0)
        marker = json.loads((self.output / "dns-sni-metadata.json").read_text())
        self.assertEqual(
            marker["chrome_executable_sha256"],
            hashlib.sha256(b"chrome-158-binary-v1").hexdigest(),
        )

    def test_linux_official_chrome_layout_captures_dns_sni_in_loopback_namespace(self):
        linux_dir = Path(self.tmp.name) / "chrome-linux64"
        linux_dir.mkdir()
        binary = linux_dir / "chrome"
        binary.write_bytes(b"chrome-158-linux-binary")
        binary.chmod(0o700)
        argv = [
            "refresh-chrome-profile.py", "--chrome", str(binary),
            "--require-chrome", "--dns-sni-only", "--output-dir", str(self.output),
        ]
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(REFRESH.platform, "system", return_value="Linux"), \
             mock.patch.object(REFRESH.platform, "machine", return_value="x86_64"), \
             mock.patch.object(REFRESH.socket, "if_nameindex", return_value=[(1, "lo")]), \
             mock.patch.object(REFRESH, "chrome_version", return_value="158.0.8127.18"), \
             mock.patch.object(REFRESH, "capture_dns_sni_hello", return_value=client_hello(HOST)):
            self.assertEqual(REFRESH.main(), 0)
        marker = json.loads((self.output / "dns-sni-metadata.json").read_text())
        self.assertEqual(marker["chrome_version"], "158.0.8127.18")
        self.assertFalse(marker["qualified"])

    def test_cli_refuses_executable_changed_during_capture_without_marker(self):
        binary = Path(self.tmp.name) / "Google Chrome for Testing"
        binary.write_bytes(b"chrome-158-binary-v1")
        binary.chmod(0o700)
        argv = [
            "refresh-chrome-profile.py", "--chrome", str(binary),
            "--require-chrome", "--dns-sni-only", "--output-dir", str(self.output),
        ]
        def mutate_during_capture(*_args):
            binary.write_bytes(b"chrome-158-binary-v2")
            return client_hello(HOST)
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(REFRESH, "chrome_version", return_value="158.0.8127.18"), \
             mock.patch.object(REFRESH, "capture_dns_sni_hello", side_effect=mutate_during_capture):
            with self.assertRaisesRegex(RuntimeError, "Chrome executable changed"):
                REFRESH.main()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_cli_refuses_same_bytes_replaced_executable_without_marker(self):
        binary = Path(self.tmp.name) / "Google Chrome for Testing"
        binary.write_bytes(b"chrome-158-binary-v1")
        binary.chmod(0o700)
        argv = [
            "refresh-chrome-profile.py", "--chrome", str(binary),
            "--require-chrome", "--dns-sni-only", "--output-dir", str(self.output),
        ]
        def replace_during_capture(*_args):
            binary.rename(binary.with_name("old-chrome"))
            binary.write_bytes(b"chrome-158-binary-v1")
            binary.chmod(0o700)
            return client_hello(HOST)
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(REFRESH, "chrome_version", return_value="158.0.8127.18"), \
             mock.patch.object(REFRESH, "capture_dns_sni_hello", side_effect=replace_during_capture):
            with self.assertRaisesRegex(RuntimeError, "Chrome executable changed"):
                REFRESH.main()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_dns_only_cli_requires_private_output_and_no_release_write(self):
        binary = Path(self.tmp.name) / "Google Chrome for Testing"
        binary.write_bytes(b"chrome-158-binary-v1")
        binary.chmod(0o700)
        argv = [
            "refresh-chrome-profile.py", "--chrome", str(binary),
            "--require-chrome", "--dns-sni-only", "--output-dir", str(self.output),
        ]
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(REFRESH, "chrome_version", return_value="158.0.8127.18"), \
             mock.patch.object(REFRESH, "capture_dns_sni_hello", return_value=client_hello(HOST)):
            self.assertEqual(REFRESH.main(), 0)
        self.assertTrue((self.output / "dns-sni-metadata.json").is_file())
        self.assertEqual(REFRESH.PROFILE.read_bytes(), self.original_profile)


if __name__ == "__main__":
    unittest.main()
