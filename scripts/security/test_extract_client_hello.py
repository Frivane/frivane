#!/usr/bin/env python3
"""The first TLS record from a pcap: segments, order, retransmissions and refusals."""
import ipaddress
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import extract_client_hello as tool

SERVER = (ipaddress.ip_address("192.0.2.7"), 443)
CHROME = tool.receipts.contract.captures()


def tcp(body, sequence, flags=24, source=40000, port=443, host="192.0.2.7", version=4):
    head = struct.pack(">HHIIBBHHH", source, port, sequence % 2 ** 32, 1, 5 << 4, flags, 0, 0, 0) + body
    if version == 6:
        return bytes([0x60, 0, 0, 0]) + struct.pack(">HBB", len(head), 6, 64) + bytes(15) + b"\x01" + ipaddress.ip_address(host).packed + head
    return struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(head), 1, 0, 64, 6, 0) + bytes([192, 0, 2, 1]) + ipaddress.ip_address(host).packed + head


def pcap(rows, link=101, order="<"):
    out = struct.pack(order + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, link)
    for row in rows:
        frame = {101: b"", 1: bytes(12) + b"\x08\x00", 113: bytes(14) + b"\x08\x00"}[link] + row
        out += struct.pack(order + "IIII", 1, 2, len(frame), len(frame)) + frame
    return out


def connection(data, source=40000, start=1000, cut=700, **more):
    pieces = [(start + 1 + at, data[at:at + cut]) for at in range(0, len(data), cut)]
    return [tcp(b"", start, 2, source, **more)] + [tcp(body, at, 24, source, **more) for at, body in pieces]


class Extract(unittest.TestCase):
    def run_tool(self, data, server=SERVER):
        return tool.extract(data, server, b"program")

    def refuses(self, reason, data, server=SERVER):
        with self.assertRaisesRegex(tool.receipts.Refused, reason):
            self.run_tool(data, server)

    def test_whole_record_from_segments_in_any_order_on_every_link_type(self):
        rows = connection(CHROME[0])
        answer = [tcp(b"\x16\x03\x03", 5, 24, 443, 40000, "192.0.2.1")]
        for link in (1, 101, 113):
            for order in "<>":
                data = pcap([rows[0], *rows[:0:-1], rows[1], *answer], link, order)
                hello, record = self.run_tool(data)
                self.assertEqual(hello, CHROME[0])
                self.assertEqual((record["connections"], record["hello_sha256"]), (1, tool.receipts.sha(CHROME[0])))
                self.assertEqual(record["program_sha256"], tool.receipts.sha(b"program"))

    def test_sequence_wrap_overlap_and_later_bytes(self):
        rows = connection(CHROME[0] + b"\x17\x03\x03\x00\x01x", start=2 ** 32 - 300)
        self.assertEqual(self.run_tool(pcap(rows))[0], CHROME[0])
        rows = connection(CHROME[0]) + [tcp(CHROME[0][500:900], 1501)]
        self.assertEqual(self.run_tool(pcap(rows))[0], CHROME[0])

    def test_ipv6(self):
        rows = connection(CHROME[0], host="2001:db8::7", version=6)
        self.assertEqual(self.run_tool(pcap(rows), (ipaddress.ip_address("2001:db8::7"), 443))[0], CHROME[0])

    def test_several_connections_must_be_one_family(self):
        rows = connection(CHROME[0]) + connection(CHROME[1], 40001, 77)
        self.assertEqual(self.run_tool(pcap(rows))[1]["connections"], 2)
        changed = tool.receipts.contract.without(CHROME[1], 0x1B)
        self.refuses("different_hellos", pcap(connection(CHROME[0]) + connection(changed, 40001, 77)))

    def test_missing_bytes_other_servers_and_damaged_files_refuse(self):
        rows = connection(CHROME[0])
        self.refuses("first_record_incomplete", pcap(rows[:-1]))
        self.refuses("no_whole_connection", pcap(rows[1:]))
        self.refuses("no_whole_connection", pcap(rows), (ipaddress.ip_address("192.0.2.8"), 443))
        self.refuses("no_whole_connection", pcap(rows), (ipaddress.ip_address("192.0.2.7"), 444))
        self.refuses("not_a_client_hello", pcap(connection(b"GET / HTTP/1.1\r\n")))
        self.refuses("client_hello_invalid", pcap(connection(b"\x16\x03\x01\x00\x04\x02\x00\x00\x00")))
        self.refuses("ambiguous", pcap(rows + connection(CHROME[0], start=9)))
        # A FIN or RST without data and a fragment are not bytes of the record.
        self.assertEqual(self.run_tool(pcap(rows + [tcp(b"", 99999, 17)]))[0], CHROME[0])
        self.assertEqual(tool.hello_count(pcap(rows), SERVER), 1)
        self.assertEqual(tool.hello_count(pcap(rows)[:-1], SERVER), 0)
        self.assertEqual(tool.hello_count(pcap([]), SERVER), 0)
        self.refuses("pcap_truncated", pcap(rows)[:-1])
        self.refuses("pcap_link_type", pcap([])[:20] + struct.pack("<I", 228))
        self.refuses("pcap_invalid", b"\x0a\x0d\x0d\x0a" + bytes(40))


if __name__ == "__main__":
    unittest.main()
