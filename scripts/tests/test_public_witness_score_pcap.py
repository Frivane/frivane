"""A public parser fixture must be synthetic and still expose JA3/JA4."""

from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
GENERATOR = ROOT / "scripts/tests/generate_public_tls_clienthello_pcap.py"


class PublicWitnessPcap(unittest.TestCase):
    def test_dangling_output_symlink_does_not_create_target(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp).resolve()
            target = directory / "unexpected.pcap"
            output = directory / "public-fixture.pcap"
            output.symlink_to(target)
            result = subprocess.run([sys.executable, str(GENERATOR), str(output)],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(target.exists())

    def test_generated_client_hello_is_parseable(self):
        with tempfile.TemporaryDirectory() as temp:
            pcap = Path(temp) / "public-fixture.pcap"
            subprocess.run([sys.executable, str(GENERATOR), str(pcap)], check=True)
            raw = pcap.read_bytes()
            self.assertGreater(len(raw), 100)
            self.assertEqual(raw[:4], b"\xd4\xc3\xb2\xa1")
            packet_length = struct.unpack_from("<I", raw, 24 + 8)[0]
            self.assertEqual(packet_length, len(raw) - 40)
            self.assertIn(b"fixture.invalid", raw)
            if shutil.which("tshark"):
                result = subprocess.run(
                    ["tshark", "-r", str(pcap), "-Y", "tls.handshake.type==1",
                     "-T", "fields", "-e", "tls.handshake.ja3",
                     "-e", "tls.handshake.ja4"],
                    check=True, capture_output=True, text=True,
                )
                fields = result.stdout.strip().split("\t")
                self.assertEqual(len(fields), 2)
                self.assertTrue(all(fields))



if __name__ == "__main__":
    unittest.main()
