#!/usr/bin/env python3
"""Generate a harmless local TLS ClientHello PCAP for parser contracts.

This is an OpenSSL synthetic handshake, not a browser or field reference.
The bytes are generated at test time and are never checked into Git.
"""

import argparse
from pathlib import Path
import ssl
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from private_chrome_capture_custody import write_new_private_file


def checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    words = struct.unpack(f"!{len(data) // 2}H", data)
    value = sum(words)
    while value >> 16:
        value = (value & 0xFFFF) + (value >> 16)
    return (~value) & 0xFFFF


def client_hello() -> bytes:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(["h2"])
    outgoing = ssl.MemoryBIO()
    peer = context.wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname="fixture.invalid")
    try:
        peer.do_handshake()
    except ssl.SSLWantReadError:
        pass
    record = outgoing.read()
    if len(record) < 6 or record[0] != 0x16 or record[5] != 0x01:
        raise RuntimeError("synthetic TLS ClientHello was not emitted")
    return record


def pcap_bytes(hello: bytes) -> bytes:
    source = bytes((192, 0, 2, 10))
    destination = bytes((198, 51, 100, 20))
    ethernet = bytes.fromhex("0200000000020200000000010800")
    ip_header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + 20 + len(hello),
                            1, 0x4000, 64, 6, 0, source, destination)
    ip_header = ip_header[:10] + struct.pack("!H", checksum(ip_header)) + ip_header[12:]
    tcp_header = struct.pack("!HHIIBBHHH", 44444, 443, 1, 1, 0x50, 0x18,
                             65535, 0, 0)
    pseudo = source + destination + struct.pack("!BBH", 0, 6, len(tcp_header) + len(hello))
    tcp_sum = checksum(pseudo + tcp_header + hello)
    tcp_header = tcp_header[:16] + struct.pack("!H", tcp_sum) + tcp_header[18:]
    frame = ethernet + ip_header + tcp_header + hello
    global_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    packet_header = struct.pack("<IIII", 1, 0, len(frame), len(frame))
    return global_header + packet_header + frame


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    # macOS exposes a symlinked /var alias for its private temporary root.
    # Resolve only the existing parent; the leaf is still created exclusively.
    output = args.output.parent.resolve(strict=True) / args.output.name
    try:
        write_new_private_file(output, pcap_bytes(client_hello()))
    except (OSError, ValueError):
        raise SystemExit("refusing untrusted or existing fixture output") from None


if __name__ == "__main__":
    main()
