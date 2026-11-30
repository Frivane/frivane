#!/usr/bin/env python3
"""The unsigned receipt: what it accepts, what it refuses, and that the gate recomputes it."""
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import chrome_receipt_fixture as fixture
import prepare_chrome_parity_receipt as tool

H = "b" * 40


class Prepare(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-chrome-receipt-test-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.release = fixture.Release(self.base, H)
        self.changes = {}

    def prepare(self, **values):
        clients = {}
        for arch, data in self.release.hellos.items():
            raw, record = self.base / f"{arch}.raw", self.base / f"{arch}.json"
            raw.write_bytes(data)
            record.write_text(json.dumps({
                "schema": tool.CAPTURE_SCHEMA, "arch": arch, "capture_sha256": "c" * 64,
                "archive_sha256": self.release.archives[tool.receipts.CLIENT_MANIFESTS[arch]],
                "program_sha256": tool.receipts.sha(self.release.programs[arch]),
                "hello_sha256": tool.receipts.sha(data), **self.changes.get(arch, {})}))
            clients[arch] = f"{raw},{record}"
        reference = self.base / "chrome.raw"
        reference.write_bytes(self.release.reference)
        arguments = {"source_sha": H, "release_dir": self.release.directory, "reference_path": reference,
                     "clients": clients, "tshark": str(self.release.tshark), **values}
        return tool.prepare(**arguments)

    def refuses(self, reason, **values):
        with self.assertRaisesRegex(tool.Refused, reason):
            self.prepare(**values)

    def test_an_honest_receipt_is_what_the_gate_recomputes(self):
        raw = self.prepare()
        record = json.loads(raw)
        self.assertEqual(record, self.release.record())
        tool.GATE.check_claims(raw, H, self.release.directory, self.release.directory,
                               self.release.reference, str(self.release.tshark))
        with self.assertRaisesRegex(tool.Refused, "unprovisioned"):
            tool.GATE.verify(raw, b"\0" * 64, b"k" * 64, H, self.release.directory, trusted_key_sha256="0" * 64,
                             openssl_bin="/usr/bin/openssl")

    def test_a_hello_of_another_program_archive_or_architecture_refuses(self):
        for change in ({"program_sha256": "0" * 64}, {"hello_sha256": "0" * 64}, {"archive_sha256": "0" * 64},
                       {"arch": "aarch64"}, {"schema": "other"}, {"capture_sha256": 5}):
            self.changes = {"x86_64": change}
            self.refuses("not_from_the_release_program")
        self.changes = {}
        del self.release.hellos["aarch64"]
        self.refuses("both_architectures_required")

    def test_a_different_hello_or_reference_refuses(self):
        chrome = self.release.chrome
        for data in (fixture.without(chrome[1], 0xca34), fixture.without(chrome[1], 0x1b)):
            self.release.hellos["aarch64"] = data
            self.refuses("client_hello_differs")
        self.release.hellos["aarch64"] = fixture.without(chrome[1], 0)
        self.refuses("opening_something_else")
        self.release.hellos["aarch64"] = chrome[1][:-1]
        self.refuses("client_hello_invalid")
        self.release.hellos["aarch64"] = chrome[1]
        self.release.reference = fixture.without(chrome[0], 0xca34)
        self.refuses("reference_is_not")

    def test_clients_of_a_relay_without_a_name_need_chrome_opening_an_address(self):
        self.release.hellos = {arch: self.release.unnamed[1] for arch in self.release.hellos}
        self.refuses("opening_something_else")
        self.release.reference = self.release.unnamed[0]
        receipt = json.loads(self.prepare())
        self.assertEqual({receipt["reference"]["ja4"], receipt["second_reader"]["ja4"],
                          *(item["ja4"] for item in receipt["clients"].values())}, {tool.receipts.family(False)[1]})

    def test_the_release_and_its_source_are_exact(self):
        self.refuses("identity_invalid", source_sha="c" * 40)
        archive = self.release.directory / self.release.names["release.manifest-aarch64.json"]
        archive.write_bytes(archive.read_bytes() + b" ")
        self.refuses("archive_digest_mismatch")

    def test_a_second_reader_that_reads_otherwise_refuses(self):
        self.release.tshark.write_text(self.release.tshark.read_text().replace("h.ciphers if", "h.ciphers[2:] if"))
        self.refuses("second_reader_disagrees")
        self.release.tshark.write_text(f"#!{sys.executable}\n")
        self.refuses("second_reader_unavailable")
        self.refuses("absolute", tshark="tshark")

    @unittest.skipUnless(shutil.which("tshark"), "no tshark")
    def test_the_real_tshark_reads_every_committed_record_the_same(self):
        contract = tool.receipts.contract
        for name in (contract.NAMED_CAPTURE, contract.IP_CAPTURE):
            for record in contract.records(name):
                self.assertEqual(tool.receipts.tshark_ja4(record, shutil.which("tshark")), contract.ja4(record))


if __name__ == "__main__":
    unittest.main()
