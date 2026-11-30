#!/usr/bin/env python3
"""The first TLS record a program sent to a relay, out of a tcpdump file.

Library of capture_release_client_hello.py: whole records only, every connection to the
relay must carry one canonical ClientHello, and anything ambiguous is a refusal.
"""
import ipaddress
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import chrome_parity_receipt as receipts

need, MAX_PCAP = receipts.need, 256 << 20
ETHERNET, RAW_IP, COOKED = 1, 101, 113


def packets(data):
    """IP packets of a classic little- or big-endian pcap."""
    need(len(data) >= 24, "pcap_invalid")
    order = {b"\xd4\xc3\xb2\xa1": "<", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\xa1\xb2\x3c\x4d": ">"}.get(data[:4])
    need(order is not None, "pcap_invalid")
    link = struct.unpack(order + "I", data[20:24])[0]
    need(link in (ETHERNET, RAW_IP, COOKED), "pcap_link_type_unsupported")
    at = 24
    while at < len(data):
        need(at + 16 <= len(data), "pcap_truncated")
        captured, full = struct.unpack(order + "II", data[at + 8:at + 16])
        at += 16
        need(captured == full and at + captured <= len(data), "pcap_truncated")
        frame, at = data[at:at + captured], at + captured
        if link == RAW_IP:
            yield frame
        else:
            size = 14 if link == ETHERNET else 16
            if frame[size - 2:size] in (b"\x08\x00", b"\x86\xdd"):
                yield frame[size:]


def segment(packet):
    """(source, destination, sequence, flags, payload) of one TCP packet, or None."""
    if len(packet) >= 20 and packet[0] >> 4 == 4:
        size, total = (packet[0] & 15) * 4, int.from_bytes(packet[2:4], "big")
        if packet[9] != 6 or packet[6] & 0x3F or packet[7]:
            return None
        addresses, body = (packet[12:16], packet[16:20]), packet[size:total]
    elif len(packet) >= 40 and packet[0] >> 4 == 6 and packet[6] == 6:
        addresses, body = (packet[8:24], packet[24:40]), packet[40:40 + int.from_bytes(packet[4:6], "big")]
    else:
        return None
    if len(body) < 20:
        return None
    ports = (int.from_bytes(body[:2], "big"), int.from_bytes(body[2:4], "big"))
    ends = [(ipaddress.ip_address(address), port) for address, port in zip(addresses, ports)]
    return ends[0], ends[1], int.from_bytes(body[4:8], "big"), body[13], body[(body[12] >> 4) * 4:]


def first_record(start, chunks):
    """The bytes from the initial sequence number on, as far as one TLS record needs."""
    data = bytearray()
    while True:
        piece = next((body[(start + len(data) - at) % 2 ** 32:] for at, body in chunks
                      if (start + len(data) - at) % 2 ** 32 < len(body)), None)
        need(piece is not None, "first_record_incomplete")
        data += piece
        if len(data) >= 5:
            size = 5 + int.from_bytes(data[3:5], "big")
            need(data[0] == 22 and size <= receipts.MAX_HELLO, "first_bytes_are_not_a_client_hello")
            if len(data) >= size:
                return bytes(data[:size])


def hellos(data, server):
    starts, chunks = {}, {}
    for packet in packets(data):
        found = segment(packet)
        if found is None or found[1] != server:
            continue
        source, _, sequence, flags, body = found
        if flags & 2:
            need(starts.setdefault(source, (sequence + 1) % 2 ** 32) == (sequence + 1) % 2 ** 32, "connection_is_ambiguous")
        elif body:
            chunks.setdefault(source, []).append((sequence, body))
    need(set(chunks) and set(chunks) <= set(starts), "no_whole_connection_to_the_server")
    return [first_record(starts[source], rows) for source, rows in chunks.items()]


def hello_count(data, server):
    """Connections whose first record is already whole; a pcap still being written may end anywhere."""
    try:
        return len(hellos(data, server))
    except receipts.Refused as error:
        if str(error) not in ("pcap_truncated", "first_record_incomplete", "no_whole_connection_to_the_server"):
            raise
        return 0


def extract(pcap, server, program):
    records = [receipts.hello(record) for record in hellos(pcap, server)]
    need(len({receipts.canonical_sha256(record) for record in records}) == 1, "connections_carry_different_hellos")
    return records[0], {"schema": "aegis_client_hello_capture_v1", "program_sha256": receipts.sha(program),
                        "hello_sha256": receipts.sha(records[0]), "capture_sha256": receipts.sha(pcap),
                        "connections": len(records)}
