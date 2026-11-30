#!/usr/bin/env python3
"""Deterministically anonymize IPv4 endpoints in an Ethernet pcap fixture.

The external JSON mapping is never echoed. Packet order, timestamps, lengths
and payloads are preserved. Only endpoint fields and their IPv4/TCP/UDP
checksums change. This creates a synthetic fixture, not a new capture receipt.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import struct
import sys


MAGICS = {b'\xd4\xc3\xb2\xa1': '<', b'\xa1\xb2\xc3\xd4': '>',
          b'\x4d\x3c\xb2\xa1': '<', b'\xa1\xb2\x3c\x4d': '>'}
DOCUMENTATION = tuple(ipaddress.ip_network(s) for s in
                      ('192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24'))
MAX_BYTES = 16 * 1024 * 1024


def checksum(raw):
    if len(raw) % 2:
        raw += b'\0'
    total = sum(struct.unpack('!' + 'H' * (len(raw) // 2), raw))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def adjusted_checksum(previous, before, after):
    # RFC 1624: update the pseudo-header even for snaplen-truncated TCP data.
    total = (~previous) & 65535
    for old, new in zip(struct.unpack('!4H', before), struct.unpack('!4H', after)):
        total += ((~old) & 65535) + new
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def rewrite(raw, mapping):
    if not 24 <= len(raw) <= MAX_BYTES or raw[:4] not in MAGICS:
        raise ValueError
    endian = MAGICS[raw[:4]]
    if struct.unpack_from(endian + 'I', raw, 20)[0] != 1:
        raise ValueError  # Explicit Ethernet-only contract, never guess offsets.
    if (not isinstance(mapping, dict) or not 1 <= len(mapping) <= 1000 or
            any(not isinstance(k, str) or not isinstance(v, str) for k, v in mapping.items())):
        raise ValueError
    pairs = {}
    for source, target in mapping.items():
        old, new = ipaddress.IPv4Address(source), ipaddress.IPv4Address(target)
        if not any(new in network for network in DOCUMENTATION):
            raise ValueError
        pairs[old.packed] = new.packed
    if not pairs or set(pairs) & set(pairs.values()):
        raise ValueError
    result = bytearray(raw)
    offset, packets, fields = 24, 0, 0
    located = {old: set() for old in pairs}
    while offset < len(raw):
        if offset + 16 > len(raw):
            raise ValueError
        _, _, captured, wire = struct.unpack_from(endian + 'IIII', raw, offset)
        start, end = offset + 16, offset + 16 + captured
        if captured > wire or end > len(raw) or captured < 14:
            raise ValueError
        packets += 1
        ip = start + 14
        kind = struct.unpack_from('!H', raw, start + 12)[0]
        while kind in (0x8100, 0x88a8):
            if ip + 4 > end:
                raise ValueError
            kind = struct.unpack_from('!H', raw, ip + 2)[0]
            ip += 4
        if kind == 0x0800:
            if ip + 20 > end or raw[ip] >> 4 != 4:
                raise ValueError
            ihl = (raw[ip] & 15) * 4
            total = struct.unpack_from('!H', raw, ip + 2)[0]
            if ihl < 20 or total < ihl or ip + ihl > end:
                raise ValueError
            before = raw[ip + 12:ip + 20]
            for position in (ip + 12, ip + 16):
                old = raw[position:position + 4]
                if old in pairs:
                    located[old].add(position)
                    result[position:position + 4] = pairs[old]
                    fields += 1
            after = bytes(result[ip + 12:ip + 20])
            if before != after:
                fragment = struct.unpack_from('!H', raw, ip + 6)[0] & 0x1fff
                protocol = raw[ip + 9]
                if not fragment and protocol in (6, 17):
                    relative = 16 if protocol == 6 else 6
                    position = ip + ihl + relative
                    if total < ihl + relative + 2 or position + 2 > end:
                        raise ValueError
                    previous = struct.unpack_from('!H', raw, position)[0]
                    if protocol == 6 or previous != 0:  # Preserve disabled UDP checksum.
                        updated = adjusted_checksum(previous, before, after)
                        if protocol == 17 and updated == 0:
                            updated = 65535
                        struct.pack_into('!H', result, position, updated)
                result[ip + 10:ip + 12] = b'\0\0'
                struct.pack_into('!H', result, ip + 10,
                                 checksum(bytes(result[ip:ip + ihl])))
        offset = end
    # Never rewrite a coincidental byte sequence in a payload or unknown layer.
    for old, positions in located.items():
        actual = {i for i in range(len(raw)) if raw.startswith(old, i)}
        if actual != positions:
            raise ValueError
    return bytes(result), {'packets': packets, 'rewritten_ipv4_fields': fields}


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError


def main():
    try:
        parser = SafeParser(description=__doc__)
        parser.add_argument('--input', required=True, type=Path)
        parser.add_argument('--output', required=True, type=Path)
        parser.add_argument('--mapping-file', required=True, type=Path)
        args = parser.parse_args()
        mapping = json.loads(args.mapping_file.read_text())
        body, report = rewrite(args.input.read_bytes(), mapping)
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(body)
        print(json.dumps(report, sort_keys=True))
        return 0
    except Exception:
        print('{"error":"pcap-fixture-rewrite-refused"}')
        return 2


if __name__ == '__main__':
    sys.exit(main())
