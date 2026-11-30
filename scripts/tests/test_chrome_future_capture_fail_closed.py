"""A new Chrome version cannot inherit unmeasured Chrome 157 wire fields."""

import hashlib
import importlib.util
import json
import re
import socket
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "refresh_chrome_future", ROOT / "scripts" / "refresh-chrome-profile.py"
)
assert SPEC and SPEC.loader
REFRESH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REFRESH)


def dns_sni_hello() -> bytes:
    profile = tomllib.loads(REFRESH.PROFILE.read_text())
    tls = profile["tls"]
    host = REFRESH.DNS_SNI_HOST.encode("ascii")
    name = b"\x00" + len(host).to_bytes(2, "big") + host
    sni = len(name).to_bytes(2, "big") + name
    cipher_ids = [0x0A0A] + [
        ident for item in tls["tls13_ciphers"] + tls["tls12_ciphers"]
        for ident, label in {**REFRESH.TLS13, **REFRESH.TLS12}.items() if label == item
    ]
    group_ids = [ident for item in tls["groups"]
                 for ident, label in REFRESH.GROUPS.items() if label == item]
    groups = (2 * len(group_ids)).to_bytes(2, "big") + b"".join(
        ident.to_bytes(2, "big") for ident in group_ids)
    sig_ids = [int(item, 16) for item in tls["signature_algorithms"]]
    signatures = (2 * len(sig_ids)).to_bytes(2, "big") + b"".join(
        ident.to_bytes(2, "big") for ident in sig_ids)
    protocols = b"".join(bytes((len(item),)) + item.encode("ascii")
                         for item in tls["alpn_h2_http11"])
    alpn = len(protocols).to_bytes(2, "big") + protocols
    extensions = b"".join(
        ident.to_bytes(2, "big") + len(body).to_bytes(2, "big") + body
        for ident, body in ((0, sni), (0x12E0, b"\x00\x00"), (0xCA34, b"\x00\x00"),
                            (10, groups), (13, signatures), (16, alpn),
                            (27, b"\x02\x00\x02"), (5, b"\x01\x00\x00\x00\x00"),
                            (18, b""), (0x44CD, b"\x00\x03h2\x00"),
                            (0xFE0D, b"\x00"))
    )
    hello = (b"\x03\x03" + b"\x00" * 32 + b"\x00"
             + (2 * len(cipher_ids)).to_bytes(2, "big")
             + b"".join(ident.to_bytes(2, "big") for ident in cipher_ids)
             + b"\x01\x00"
             + len(extensions).to_bytes(2, "big") + extensions)
    handshake = b"\x01" + len(hello).to_bytes(3, "big") + hello
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


def raw_parameter(ident: int, body: bytes) -> bytes:
    return (REFRESH.encode_quic_varint(ident)
            + REFRESH.encode_quic_varint(len(body)) + body)


def complete_transport_raw() -> bytes:
    return b"".join((
        REFRESH.encode_transport_parameter(0x01, 30_000),
        REFRESH.encode_transport_parameter(0x04, 15_728_640),
        REFRESH.encode_transport_parameter(0x05, 6_291_456),
        REFRESH.encode_transport_parameter(0x06, 6_291_456),
        REFRESH.encode_transport_parameter(0x07, 6_291_456),
        REFRESH.encode_transport_parameter(0x08, 100),
        REFRESH.encode_transport_parameter(0x09, 103),
        raw_parameter(0x0F, b""),
        REFRESH.encode_transport_parameter(0x20, 65_536),
        raw_parameter(0x11, b"\x00\x00\x00\x01\x00\x00\x00\x01\x1a\x2a\x3a\x4a"),
        raw_parameter(0x3128, b"ORIGNOIP"),
        REFRESH.encode_transport_parameter(0x0E, 2),
        REFRESH.encode_transport_parameter(0x3127, 10),
    ))


def replace_parameter(raw: bytes, ident: int, old_value: int, new_value: int) -> bytes:
    old = REFRESH.encode_transport_parameter(ident, old_value)
    assert raw.count(old) == 1
    return raw.replace(old, REFRESH.encode_transport_parameter(ident, new_value), 1)


def append_tls_extensions(record: bytes, *extensions: tuple[int, bytes]) -> bytes:
    added = b"".join(
        ident.to_bytes(2, "big") + len(value).to_bytes(2, "big") + value
        for ident, value in extensions
    )
    offset = 9 + 2 + 32
    offset += 1 + record[offset]
    cipher_bytes = int.from_bytes(record[offset:offset + 2], "big")
    offset += 2 + cipher_bytes
    offset += 1 + record[offset]
    assert int.from_bytes(record[offset:offset + 2], "big") == len(record) - offset - 2
    result = bytearray(record + added)
    result[offset:offset + 2] = (len(record) - offset - 2 + len(added)).to_bytes(2, "big")
    result[6:9] = (len(record) - 9 + len(added)).to_bytes(3, "big")
    result[3:5] = (len(record) - 5 + len(added)).to_bytes(2, "big")
    return bytes(result)


class FutureChromeCaptureRefusal(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-chrome-future-refusal-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.output = self.root / "capture"
        self.output.mkdir(mode=0o700)
        self.chrome = self.root / "chrome"
        self.chrome.write_bytes(b"synthetic-chrome-158-executable")
        self.chrome.chmod(0o700)
        profile = tomllib.loads(REFRESH.PROFILE.read_text())
        tls, quic, h2 = profile["tls"], profile["quic"], profile["http2"]
        self.tcp = {
            "tls13": tls["tls13_ciphers"], "tls12": tls["tls12_ciphers"],
            "groups": tls["groups"], "sigalgs": tls["signature_algorithms"],
            "alpn": tls["alpn_h2_http11"], "grease": tls["grease"],
            "unknown_ciphers": [],
            "extension_records": [(0x12E0, b"\x00\x00"), (0xCA34, b"\x00\x00"),
                                  (10, b"\x00\x00"), (13, b"\x00\x00"),
                                  (16, b"\x00\x00"), (27, b"\x02\x00\x02"),
                                  (5, b"\x01\x00\x00\x00\x00"), (18, b""),
                                  (0x44CD, b"\x00\x03h2\x00"),
                                  (0xFE0D, b"\x00")],
        }
        self.dns = dns_sni_hello()
        self.quic = {
            "tls13": quic["tls13_ciphers"], "groups": quic["groups"],
            "sigalgs": quic["signature_algorithms"], "alpn": quic["alpn"],
            "grease": quic["grease"], "grease_extensions": False,
            "unknown_ciphers": [],
            "extension_records": [(0x39, b""), (0x12E0, b"\x00\x00"),
                                  (0xCA34, b"\x00\x00"), (10, b"\x00\x00"),
                                  (13, b"\x00\x00"), (16, b"\x00\x00"),
                                  (27, b"\x02\x00\x02"),
                                  (0x44CD, b"\x00\x03h3\x00"),
                                  (0xFE0D, b"\x00")],
            "transport": quic["transport"],
        }
        self.h2 = {
            "settings": [(entry["id"], entry["value"]) for entry in h2["settings"]],
            "window_increment": h2["connection_window_increment"],
            "headers_priority": None, "alpn": "h2", "preview": b"",
        }
        self.fetch = {
            "ordinary": h2["header_order"],
            "weight": h2["headers_priority"]["weight"] + 1,
            "exclusive": True, "dependency": 0,
        }

    def capture_mocks(self):
        return (
            mock.patch.object(REFRESH, "find_chrome", return_value=str(self.chrome)),
            mock.patch.object(REFRESH, "chrome_version", return_value="158.0.8127.18"),
            mock.patch.object(REFRESH, "capture_tcp_hello", return_value=self.tcp),
            mock.patch.object(REFRESH, "capture_h2", return_value=self.h2),
            mock.patch.object(REFRESH, "capture_quic", return_value=self.quic),
            mock.patch.object(REFRESH, "capture_fetch_post", return_value=self.fetch),
            mock.patch.object(REFRESH, "capture_dns_sni_hello", return_value=self.dns),
        )

    def test_future_constructor_refuses_wrong_observed_tcp_and_quic_lists(self):
        raw = complete_transport_raw()
        self.quic["transport_raw"] = raw
        self.quic["transport"] = REFRESH.parse_quic_transport_parameters(raw)
        self.quic["initial_source_cid"] = b""
        baseline = REFRESH.PROFILE.read_text()
        future = baseline.replace('measured_chrome = "157.0.8103.38"',
                                  'measured_chrome = "158.0.8127.18"', 1)
        for section, key, bad in (
            ("tls", "tls13_ciphers", '["TLS_AES_256_GCM_SHA384"]'),
            ("quic", "groups", '["P-256"]'),
        ):
            wrong = REFRESH.section_array(future, section, key, bad)
            with self.subTest(section=section, key=key), \
                 self.assertRaisesRegex(RuntimeError, "observed.*mismatch"):
                REFRESH.future_profile_from_capture(wrong, self.tcp, self.dns,
                                                    self.quic)

    def test_future_constructor_refuses_wrong_observed_flags_and_dns_lists(self):
        raw = complete_transport_raw()
        self.quic["transport_raw"] = raw
        self.quic["transport"] = REFRESH.parse_quic_transport_parameters(raw)
        self.quic["initial_source_cid"] = b""
        baseline = REFRESH.PROFILE.read_text().replace(
            'measured_chrome = "157.0.8103.38"',
            'measured_chrome = "158.0.8127.18"', 1)
        wrong_ech = baseline.replace("ech_grease = true", "ech_grease = false", 1)
        with self.assertRaisesRegex(RuntimeError, "observed.*ech_grease mismatch"):
            REFRESH.future_profile_from_capture(wrong_ech, self.tcp, self.dns,
                                                self.quic)

        self.quic["grease_extensions"] = True
        with self.assertRaisesRegex(RuntimeError, "observed quic grease mismatch"):
            REFRESH.future_profile_from_capture(baseline, self.tcp, self.dns,
                                                self.quic)
        self.quic["grease_extensions"] = False

        dns = bytearray(self.dns)
        signature = bytes.fromhex("0904")
        dns[dns.index(signature):dns.index(signature) + 2] = bytes.fromhex("0905")
        with self.assertRaisesRegex(RuntimeError, "observed TCP/DNS sigalgs mismatch"):
            REFRESH.future_profile_from_capture(baseline, self.tcp, bytes(dns),
                                                self.quic)

    def test_isolated_future_candidate_refuses_inherited_opaque_and_quic_fields(self):
        argv = ["refresh-chrome-profile.py", "--chrome", str(self.chrome),
                "--require-chrome", "--write", "--output-dir", str(self.output)]
        with mock.patch.object(sys, "argv", argv):
            with self.capture_mocks()[0], self.capture_mocks()[1], \
                 self.capture_mocks()[2], self.capture_mocks()[3], \
                 self.capture_mocks()[4], self.capture_mocks()[5], \
                 self.capture_mocks()[6]:
                with self.assertRaisesRegex(RuntimeError, "unmeasured|incomplete"):
                    REFRESH.main()
        self.assertEqual(list(self.output.iterdir()), [])


    def test_future_default_write_cannot_replace_release_profile(self):
        template = self.root / "release-profile.toml"
        baseline = REFRESH.PROFILE.read_bytes()
        template.write_bytes(baseline)
        argv = ["refresh-chrome-profile.py", "--chrome", str(self.chrome),
                "--require-chrome", "--write"]
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(REFRESH, "PROFILE", template), \
             mock.patch.object(REFRESH, "ROOT", self.root):
            with self.capture_mocks()[0], self.capture_mocks()[1], \
                 self.capture_mocks()[2], self.capture_mocks()[3], \
                 self.capture_mocks()[4], self.capture_mocks()[5], \
                 self.capture_mocks()[6]:
                with self.assertRaisesRegex(RuntimeError, "future Chrome"):
                    REFRESH.main()
        self.assertEqual(template.read_bytes(), baseline)

    def test_complete_quic_recipe_measures_optional_presence_and_absence(self):
        raw = complete_transport_raw()
        recipe = REFRESH.complete_quic_recipe(raw)
        self.assertEqual(len(recipe), 16)
        self.assertEqual(recipe["initial_max_data"], 15_728_640)
        self.assertEqual(recipe["max_datagram_frame_size"], 65_536)
        self.assertTrue(recipe["version_information_grease"])
        self.assertEqual(recipe["google_connection_options"], "ORIGNOIP")
        self.assertEqual(recipe["source_connection_id_length"], 0)
        self.assertTrue(recipe["retain_active_connection_id_limit"])
        self.assertFalse(recipe["retain_min_ack_delay"])
        self.assertTrue(recipe["retain_google_initial_rtt"])
        self.assertFalse(recipe["max_ack_delay_present"])
        self.assertNotIn("max_ack_delay_ms", recipe)

        absent = b"".join((
            REFRESH.encode_transport_parameter(0x01, 30_000),
            REFRESH.encode_transport_parameter(0x04, 15_728_640),
            REFRESH.encode_transport_parameter(0x05, 6_291_456),
            REFRESH.encode_transport_parameter(0x06, 6_291_456),
            REFRESH.encode_transport_parameter(0x07, 6_291_456),
            REFRESH.encode_transport_parameter(0x08, 100),
            REFRESH.encode_transport_parameter(0x09, 103),
            raw_parameter(0x0F, b""),
        ))
        measured_absent = REFRESH.complete_quic_recipe(absent)
        self.assertEqual(measured_absent["max_datagram_frame_size"], 0)
        self.assertFalse(measured_absent["version_information"])
        self.assertEqual(measured_absent["google_connection_options"], "")
        self.assertFalse(measured_absent["grease_quic_bit"])

    def test_complete_recipe_rejects_missing_duplicate_and_unknown_parameters(self):
        raw = complete_transport_raw()
        for damaged in (
            raw.replace(raw_parameter(0x0F, b""), b"", 1),
            raw + REFRESH.encode_transport_parameter(0x04, 1),
            raw + REFRESH.encode_transport_parameter(0x1234, 1),
            raw.replace(b"\x1a\x2a\x3a\x4a", b"\x00\x00\x00\x02", 1),
        ):
            with self.subTest(damaged=hashlib.sha256(damaged).hexdigest()[:8]):
                with self.assertRaisesRegex(ValueError, "future Chrome QUIC"):
                    REFRESH.complete_quic_recipe(damaged)

    def test_future_source_cid_must_match_authenticated_initial_header(self):
        raw = complete_transport_raw()
        self.assertEqual(REFRESH.quic_initial_source_cid_from_tp(raw), b"")
        header = b"\xc0\x00\x00\x00\x01\x01\xaa\x00\x00"
        self.assertEqual(REFRESH.quic_initial_connection_ids(header), (b"\xaa", b""))
        self.quic["transport_raw"] = raw
        self.quic["transport"] = REFRESH.parse_quic_transport_parameters(raw)
        self.quic["initial_source_cid"] = b"\x01"
        with self.assertRaisesRegex(RuntimeError, "header/TP source CID disagrees"):
            REFRESH.future_profile_from_capture(REFRESH.PROFILE.read_text(),
                                                self.tcp, self.dns, self.quic)

    def test_future_tcp_unknown_extension_cannot_be_omitted_from_profile(self):
        raw = complete_transport_raw()
        self.quic["transport_raw"] = raw
        self.quic["transport"] = REFRESH.parse_quic_transport_parameters(raw)
        self.quic["initial_source_cid"] = b""
        self.tcp["extension_records"].append((0x7777, b"future"))
        with self.assertRaisesRegex(RuntimeError, "unmodelled TCP TLS extension"):
            REFRESH.future_profile_from_capture(REFRESH.PROFILE.read_text(),
                                                self.tcp, self.dns, self.quic)

    def test_future_dns_unknown_extension_cannot_be_omitted_from_profile(self):
        raw = complete_transport_raw()
        self.quic["transport_raw"] = raw
        self.quic["transport"] = REFRESH.parse_quic_transport_parameters(raw)
        self.quic["initial_source_cid"] = b""
        self.dns = append_tls_extensions(self.dns, (0x7777, b"future"))
        with self.assertRaisesRegex(RuntimeError, "unmodelled DNS TLS extension"):
            REFRESH.future_profile_from_capture(REFRESH.PROFILE.read_text(),
                                                self.tcp, self.dns, self.quic)

    def test_future_quic_unknown_extension_cannot_be_omitted_from_profile(self):
        raw = complete_transport_raw()
        self.quic["transport_raw"] = raw
        self.quic["transport"] = REFRESH.parse_quic_transport_parameters(raw)
        self.quic["initial_source_cid"] = b""
        self.quic["extension_records"].append((0x7777, b"future"))
        with self.assertRaisesRegex(RuntimeError, "unmodelled QUIC TLS extension"):
            REFRESH.future_profile_from_capture(REFRESH.PROFILE.read_text(),
                                                self.tcp, self.dns, self.quic)

    def test_future_quic_opaque_body_must_match_tcp_profile(self):
        raw = complete_transport_raw()
        self.quic["transport_raw"] = raw
        self.quic["transport"] = REFRESH.parse_quic_transport_parameters(raw)
        self.quic["initial_source_cid"] = b""
        self.quic["extension_records"][1] = (0x12E0, b"\xff\xff")
        with self.assertRaisesRegex(RuntimeError, "QUIC opaque TLS body mismatch"):
            REFRESH.future_profile_from_capture(REFRESH.PROFILE.read_text(),
                                                self.tcp, self.dns, self.quic)

    def test_complete_future_candidate_binds_own_opaque_and_quic_wire_bytes(self):
        raw = complete_transport_raw()
        self.quic["transport_raw"] = raw
        self.quic["transport"] = REFRESH.parse_quic_transport_parameters(raw)
        self.quic["initial_source_cid"] = b""
        baseline = REFRESH.PROFILE.read_text()
        future = baseline.replace('measured_chrome = "157.0.8103.38"',
                                  'measured_chrome = "158.0.8127.18"', 1)
        future = re.sub(r"(?m)^major = 157$", "major = 158", future, count=1)
        candidate, bound_tp = REFRESH.future_profile_from_capture(
            future, self.tcp, self.dns, self.quic,
        )
        self.assertEqual(bound_tp, raw)
        candidate_toml = tomllib.loads(candidate)
        bodies = {item["id"]: item["body"] for item in candidate_toml["tls"]["opaque_extensions"]}
        self.assertEqual(bodies["0xca34"], "0000")
        self.assertEqual(candidate_toml["quic"]["transport"], REFRESH.complete_quic_recipe(raw))
        preface = bytes.fromhex(REFRESH.PREFACE_FIXTURE.read_text().strip())
        chrome_sha = hashlib.sha256(self.chrome.read_bytes()).hexdigest()
        rows = [dict(pid=100 + index, starttime_ticks=200 + index, exe_dev=1,
                     exe_inode=2, exe_sha256=chrome_sha, netns_inode=3,
                     cgroup="0::/aegis", apparmor_label="chrome (unconfined)",
                     uid=1000, stage=stage)
                for index, stage in enumerate(("tcp", "h2", "quic",
                                               "fetch_post", "dns_sni"))]
        with mock.patch.object(REFRESH, "validate_candidate_l4",
                               return_value=(self.dns, b"\x00\x04fake")):
            REFRESH.write_isolated_capture(
                self.output, candidate, preface, "158.0.8127.18", "linux-x86_64", "26.04",
                hashlib.sha256(baseline.encode()).hexdigest(), chrome_sha,
                dns_sni_record=self.dns, quic_tp_raw=raw,
                tcp_l4_record=self.dns, quic_initial_datagrams=[b"fake"],
                process_evidence=rows,
                tcp_l4_tuple={"src_ip": "127.0.0.1", "src_port": 1234,
                              "dst_ip": "127.0.0.1", "dst_port": 5678},
                quic_l4_tuple={"src_ip": "127.0.0.1", "src_port": 2345,
                               "dst_ip": "127.0.0.1", "dst_port": 6789},
            )
        marker = json.loads((self.output / "capture-metadata.json").read_text())
        self.assertFalse(marker["qualified"])
        self.assertEqual(marker["dns_sni_clienthello_sha256"], hashlib.sha256(self.dns).hexdigest())
        self.assertEqual(marker["quic_transport_parameters_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertNotIn("inherited_unmeasured_opaque_tls_extension_bodies", marker["not_captured"])
        self.assertIn("inherited_unmeasured_chrome_157_fields", marker["not_captured"])
        self.assertIn("installed_quic_endpoint_wire_parity", marker["not_captured"])
        self.assertIn("apply", marker["policy_knobs_inferred_from_wire_presence"])
        self.assertEqual((self.output / "dns-sni-clienthello.bin").read_bytes(), self.dns)
        self.assertEqual((self.output / "quic-transport-parameters.bin").read_bytes(), raw)
        self.assertEqual((self.output / "tcp-clienthello-l4.bin").read_bytes(), self.dns)
        self.assertEqual((self.output / "quic-initial-l4.bin").read_bytes(), b"\x00\x04fake")
        self.assertEqual(marker["process_provenance_sha256"], hashlib.sha256(
            (self.output / "process-provenance.json").read_bytes()).hexdigest())

    def test_writer_refuses_opaque_body_mismatch_without_any_output(self):
        raw = complete_transport_raw()
        self.quic["transport_raw"] = raw
        self.quic["transport"] = REFRESH.parse_quic_transport_parameters(raw)
        self.quic["initial_source_cid"] = b""
        future = REFRESH.PROFILE.read_text().replace(
            'measured_chrome = "157.0.8103.38"', 'measured_chrome = "158.0.8127.18"', 1)
        candidate, _ = REFRESH.future_profile_from_capture(future, self.tcp, self.dns, self.quic)
        candidate = candidate.replace('body = "0000"', 'body = "ffff"', 1)
        with self.assertRaisesRegex(ValueError, "opaque TLS capture mismatch"):
            REFRESH.write_isolated_capture(
                self.output, candidate, b"preface", "158.0.8127.18", "linux-x86_64",
                "26.04", hashlib.sha256(REFRESH.PROFILE.read_bytes()).hexdigest(), "b" * 64,
                dns_sni_record=self.dns, quic_tp_raw=raw,
            )
        self.assertEqual(list(self.output.iterdir()), [])

    def test_cli_future_candidate_uses_one_binary_and_writes_bound_raw_evidence(self):
        raw = complete_transport_raw()
        self.quic["transport_raw"] = raw
        self.quic["transport"] = REFRESH.parse_quic_transport_parameters(raw)
        self.quic["initial_source_cid"] = b""
        argv = ["refresh-chrome-profile.py", "--chrome", str(self.chrome),
                "--require-chrome", "--write", "--output-dir", str(self.output)]
        patches = self.capture_mocks()
        with mock.patch.object(sys, "argv", argv), \
             patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6]:
            self.assertEqual(REFRESH.main(), 2)
        self.assertEqual(
            {path.name for path in self.output.iterdir()},
            {"candidate-profile.toml", "h2-connection-preface.hex", "capture-metadata.json",
             "dns-sni-clienthello.bin", "quic-transport-parameters.bin"},
        )
        candidate = tomllib.loads((self.output / "candidate-profile.toml").read_text())
        self.assertEqual(candidate["quic"]["transport"], REFRESH.complete_quic_recipe(raw))
        marker = json.loads((self.output / "capture-metadata.json").read_text())
        self.assertFalse(marker["qualified"])
        self.assertEqual(marker["chrome_executable_sha256"],
                         hashlib.sha256(self.chrome.read_bytes()).hexdigest())

    def test_future_capture_refuses_disagreeing_quic_raw_and_parsed_values(self):
        raw = complete_transport_raw()
        self.quic["transport_raw"] = raw
        self.quic["initial_source_cid"] = b""
        self.quic["transport"]["initial_max_data"] = 1
        argv = ["refresh-chrome-profile.py", "--chrome", str(self.chrome),
                "--require-chrome", "--write", "--output-dir", str(self.output)]
        patches = self.capture_mocks()
        with mock.patch.object(sys, "argv", argv), \
             patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6]:
            with self.assertRaisesRegex(RuntimeError, "QUIC evidence disagrees"):
                REFRESH.main()
        self.assertEqual(list(self.output.iterdir()), [])



class ReviewedFutureCaptureGaps(unittest.TestCase):
    """Causal CHG96b RED against the accepted-but-unclassified CHG96 inputs."""

    def assert_tp_refused(self, raw: bytes) -> None:
        with self.assertRaises(ValueError):
            REFRESH.complete_quic_recipe(raw)

    def test_udp_payload_size_malformed_varint(self):
        self.assert_tp_refused(complete_transport_raw() + raw_parameter(0x03, b"\xff"))

    def test_udp_payload_size_below_1200(self):
        self.assert_tp_refused(complete_transport_raw() + REFRESH.encode_transport_parameter(0x03, 1199))

    def test_ack_delay_exponent_above_20(self):
        self.assert_tp_refused(complete_transport_raw() + REFRESH.encode_transport_parameter(0x0A, 21))

    def test_max_ack_delay_at_16384(self):
        self.assert_tp_refused(complete_transport_raw() + REFRESH.encode_transport_parameter(0x0B, 16384))

    def test_disable_active_migration_nonempty(self):
        self.assert_tp_refused(complete_transport_raw() + raw_parameter(0x0C, b"\x00"))

    def test_grease_quic_bit_nonempty(self):
        self.assert_tp_refused(complete_transport_raw() + raw_parameter(0x2AB2, b"\x00"))

    def test_active_connection_id_limit_below_two(self):
        self.assert_tp_refused(replace_parameter(complete_transport_raw(), 0x0E, 2, 1))

    def test_initial_max_streams_bidi_above_two_to_60(self):
        self.assert_tp_refused(replace_parameter(complete_transport_raw(), 0x08, 100, 2**60 + 1))

    def test_initial_max_streams_uni_above_two_to_60(self):
        self.assert_tp_refused(replace_parameter(complete_transport_raw(), 0x09, 103, 2**60 + 1))

    def test_duplicate_reserved_grease_parameter(self):
        raw = complete_transport_raw() + raw_parameter(27, b"a") + raw_parameter(27, b"b")
        self.assert_tp_refused(raw)

    def test_rfc_boundary_values_and_single_reserved_grease_remain_allowed(self):
        raw = complete_transport_raw()
        raw = replace_parameter(raw, 0x0E, 2, 2**60)
        raw = replace_parameter(raw, 0x08, 100, 2**60)
        raw = replace_parameter(raw, 0x09, 103, 2**60)
        raw += REFRESH.encode_transport_parameter(0x03, 1200)
        raw += REFRESH.encode_transport_parameter(0x0A, 20)
        raw += REFRESH.encode_transport_parameter(0x0B, 16383)
        raw += raw_parameter(0x0C, b"")
        raw += raw_parameter(0x2AB2, b"")
        raw += raw_parameter(27, b"arbitrary reserved content")
        recipe = REFRESH.complete_quic_recipe(raw)
        self.assertEqual(recipe["initial_max_streams_bidi"], 2**60)
        self.assertEqual(recipe["initial_max_streams_uni"], 2**60)
        self.assertEqual(recipe["max_ack_delay_ms"], 16383)
        self.assertTrue(recipe["grease_quic_bit"])

    def test_duplicate_tls_quic_extension_with_empty_first_body(self):
        record = append_tls_extensions(dns_sni_hello(), (57, b""), (57, b"\x01"))
        with self.assertRaisesRegex(ValueError, "duplicate QUIC transport extension"):
            REFRESH.parse_client_hello(record)

    def test_same_cids_from_different_udp_source_tuples_refused(self):
        handshake = dns_sni_hello()[5:]
        midpoint = len(handshake) // 2
        header = b"\xc0\x00\x00\x00\x01\x01\xaa\x00"
        packets = [header + b"\x01", header + b"\x02"]

        class FakeSocket:
            def __init__(self):
                self.received = iter((
                    (packets[0], ("127.0.0.1", 41001)),
                    (packets[1], ("127.0.0.1", 41002)),
                ))

            def bind(self, _address):
                pass

            def settimeout(self, _seconds):
                pass

            def getsockname(self):
                return ("127.0.0.1", 43111)

            def recvfrom(self, _size):
                return next(self.received)

            def close(self):
                pass

        fragments = [
            [(0, handshake[:midpoint])],
            [(midpoint, handshake[midpoint:])],
        ]
        with mock.patch.object(REFRESH.socket, "socket", return_value=FakeSocket()), \
             mock.patch.object(REFRESH, "decrypt_quic_initial", side_effect=fragments), \
             mock.patch.object(REFRESH, "launch_chrome"):
            with self.assertRaisesRegex(RuntimeError, "source tuple"):
                REFRESH.capture_quic("synthetic-chrome", "/private/tmp/synthetic-profile")

if __name__ == "__main__":
    unittest.main()
