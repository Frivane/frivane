"""Synthetic packet data only; no private map or capture is read here."""
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location('pcap_rewrite',
    Path(__file__).with_name('rewrite-pcap-fixture-addresses.py'))
pcap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pcap)


def independent_checksum(raw):
    raw += b'\0' * (len(raw) % 2)
    total = sum(int.from_bytes(raw[i:i + 2], 'big') for i in range(0, len(raw), 2))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535


def fixture(protocol=6, udp_disabled=False, endian='<'):
    src, dst = bytes([192, 0, 2, 61]), bytes([198, 51, 100, 62])
    payload = b'synthetic-payload-kept-verbatim'
    transport = (struct.pack('!HHIIHHHH', 12345, 443, 1, 0, 0x5010, 1000, 0, 0)
                 if protocol == 6 else struct.pack('!HHHH', 12345, 443, 8 + len(payload), 0))
    pseudo = src + dst + bytes([0, protocol]) + struct.pack('!H', len(transport) + len(payload))
    transport = bytearray(transport)
    position = 16 if protocol == 6 else 6
    if not udp_disabled:
        struct.pack_into('!H', transport, position,
                         independent_checksum(pseudo + transport + payload) or 65535)
    ip = bytearray(struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(transport) + len(payload),
                               7, 0, 64, protocol, 0, src, dst))
    struct.pack_into('!H', ip, 10, independent_checksum(ip))
    frame = b'\x01' * 12 + b'\x08\x00' + ip + transport + payload
    magic = b'\xd4\xc3\xb2\xa1' if endian == '<' else b'\xa1\xb2\xc3\xd4'
    header = magic + struct.pack(endian + 'HHIIII', 2, 4, 0, 0, 65535, 1)
    return header + struct.pack(endian + 'IIII', 100, 200, len(frame), len(frame)) + frame


class PcapRewriteTests(unittest.TestCase):
    def test_deterministic_headers_payload_and_transport_checksums(self):
        mapping = {'192.0.2.61': '203.0.113.63', '198.51.100.62': '203.0.113.64'}
        for endian in ('<', '>'):
            for protocol, disabled in ((6, False), (17, False), (17, True)):
                raw = fixture(protocol, disabled, endian)
                result, report = pcap.rewrite(raw, mapping)
                self.assertEqual((result, report), pcap.rewrite(raw, mapping))
                self.assertEqual(report, {'packets': 1, 'rewritten_ipv4_fields': 2})
                self.assertEqual(raw[:54], result[:54])  # pcap and Ethernet unchanged.
                ip = 54
                self.assertEqual(independent_checksum(result[ip:ip + 20]), 0)
                body = result[ip + 20:]
                pseudo = result[ip + 12:ip + 20] + bytes([0, protocol]) + struct.pack('!H', len(body))
                if not disabled:
                    self.assertEqual(independent_checksum(pseudo + body), 0)
                else:
                    self.assertEqual(body[6:8], b'\0\0')
                self.assertTrue(result.endswith(b'synthetic-payload-kept-verbatim'))
                self.assertEqual(pcap.rewrite(result, mapping)[1]['rewritten_ipv4_fields'], 0)

    def test_non_documentation_target_or_unknown_payload_match_refuses(self):
        with self.assertRaises(ValueError):
            pcap.rewrite(fixture(), {'192.0.2.61': '127.0.0.1'})
        raw = fixture().replace(b'synt', bytes([192, 0, 2, 61]), 1)
        with self.assertRaises(ValueError):
            pcap.rewrite(raw, {'192.0.2.61': '203.0.113.63'})


if __name__ == '__main__':
    unittest.main()
