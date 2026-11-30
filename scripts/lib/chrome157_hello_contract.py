"""Comparison side of the M2 contract: a captured ClientHello against Chrome 157.

The reference is the committed live capture, never a number written here. A hello
is compared in the canonical form of `aegis-client/src/chrome_157_canonical.rs`:
every byte except the values Chrome draws per connection, with the extensions
between the two GREASE ones sorted because Chrome permutes them.

  enrolled  must be the capture in full
  legacy    must be the capture without trust_anchors (0xca34) and nothing else;
            the legacy path never sends that certificate-selection hint

usage: chrome157_hello_contract.py target
       chrome157_hello_contract.py compare <enrolled|legacy> <record file>
       chrome157_hello_contract.py distinct <record file>
"""
import hashlib
import sys
from pathlib import Path
from typing import NamedTuple

FIXTURES = Path(__file__).resolve().parents[2] / 'aegis-chrome-profile/fixtures'
NAMED_CAPTURE = 'chrome-157-tcp-clienthellos-sni.hex'
IP_CAPTURE = 'chrome-157-tcp-clienthellos.hex'
SERVER_NAME = 'relay.test'
TRUST_ANCHORS = 0xca34
# 32 * random_size(4, 7) + 16, `setup_ech_grease` in BoringSSL and AWS-LC.
GREASE_ECH_PAYLOADS = (144, 176, 208, 240)
PATHS = ('enrolled', 'legacy')


class Mismatch(Exception):
    pass


class Hello(NamedTuple):
    version: bytes
    random: bytes
    session: bytes
    ciphers: tuple
    compression: bytes
    extensions: tuple


def require(value, reason):
    if not value:
        raise Mismatch(reason)


def is_grease(value):
    return value & 0x0f0f == 0x0a0a and value >> 8 == value & 0xff


def be(data, at, size=2):
    require(0 <= at and at + size <= len(data), 'truncated field')
    return int.from_bytes(data[at:at + size], 'big')


def take(data, at, size):
    require(at + size <= len(data), 'truncated field')
    return data[at:at + size]


def u16s(data):
    require(len(data) % 2 == 0, 'odd u16 list')
    return tuple(be(data, at) for at in range(0, len(data), 2))


def parse(record):
    """Exactly one TLS record that holds exactly one ClientHello."""
    require(record[:3] == b'\x16\x03\x01', 'record header')
    require(5 + be(record, 3) == len(record), 'record length')
    require(be(record, 5, 1) == 1 and 9 + be(record, 6, 3) == len(record), 'handshake length')
    hello = record[9:]
    version, random, at = take(hello, 0, 2), take(hello, 2, 32), 34
    size = be(hello, at, 1)
    session, at = take(hello, at + 1, size), at + 1 + size
    size = be(hello, at)
    ciphers, at = u16s(take(hello, at + 2, size)), at + 2 + size
    size = be(hello, at, 1)
    compression, at = take(hello, at + 1, size), at + 1 + size
    require(at + 2 + be(hello, at) == len(hello), 'extension block length')
    at, extensions = at + 2, []
    while at < len(hello):
        size = be(hello, at + 2)
        extensions.append((be(hello, at), take(hello, at + 4, size)))
        at += 4 + size
    return Hello(version, random, session, ciphers, compression, tuple(extensions))


def build(hello):
    """The record for a parsed hello; used by the negative controls."""
    block = b''.join(kind.to_bytes(2, 'big') + len(body).to_bytes(2, 'big') + body
                     for kind, body in hello.extensions)
    ciphers = b''.join(value.to_bytes(2, 'big') for value in hello.ciphers)
    body = (hello.version + hello.random + bytes([len(hello.session)]) + hello.session
            + len(ciphers).to_bytes(2, 'big') + ciphers
            + bytes([len(hello.compression)]) + hello.compression
            + len(block).to_bytes(2, 'big') + block)
    message = b'\x01' + len(body).to_bytes(3, 'big') + body
    return b'\x16\x03\x01' + len(message).to_bytes(2, 'big') + message


def plain(value):
    return 0x0a0a if is_grease(value) else value


def shares(body):
    require(2 + be(body, 0) == len(body), 'key_share length')
    at, out = 2, []
    while at < len(body):
        size = be(body, at + 2)
        take(body, at + 4, size)
        out.append((plain(be(body, at)), size))
        at += 4 + size
    return tuple(out)


def canonical_body(kind, body):
    if kind in (0x000a, 0x000d):
        require(2 + be(body, 0) == len(body), 'list length')
        return tuple(map(plain, u16s(body[2:])))
    if kind == 0x002b:
        require(1 + be(body, 0, 1) == len(body), 'versions length')
        return tuple(map(plain, u16s(body[1:])))
    if kind == 0x0033:
        return shares(body)
    if kind == 0xfe0d:
        enc = be(body, 6)
        payload = be(body, 8 + enc)
        require(body[0] == 0 and 10 + enc + payload == len(body), 'ECH layout')
        require(payload in GREASE_ECH_PAYLOADS, f'ECH payload {payload}')
        return (body[:5].hex(), enc)
    return body.hex()


def canonical(record):
    hello = parse(record)
    require(len(hello.extensions) > 2, 'extensions')
    kinds = [kind for kind, _ in hello.extensions]
    bodies = dict(hello.extensions)
    require(len(bodies) == len(kinds), 'an extension is repeated')
    first, *middle, last = hello.extensions
    rows = [first, *sorted(middle), last]
    groups = u16s(bodies.get(0x000a, b'')[2:])
    share = bodies.get(0x0033, b'')
    return {
        'legacy_version': hello.version.hex(),
        'session_id_length': len(hello.session),
        'ciphers': tuple(map(plain, hello.ciphers)),
        'compression': hello.compression.hex(),
        'extension_set': tuple(sorted(map(plain, kinds))),
        'extensions': tuple((plain(kind), canonical_body(kind, body)) for kind, body in rows),
        # BoringSSL ties: one GREASE value for group and key share, two
        # different GREASE extensions.
        'grease_ties': (bool(groups) and len(share) >= 4 and is_grease(groups[0])
                        and groups[0] == be(share, 2),
                        is_grease(first[0]) and is_grease(last[0]) and first[0] != last[0]),
    }


def digest(values, separator, tail=''):
    text = separator.join(f'{value:04x}' for value in values) + tail
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def ja4(record):
    """Canonical JA4 of a TCP ClientHello."""
    hello = parse(record)
    bodies = dict(hello.extensions)
    ciphers = sorted(value for value in hello.ciphers if not is_grease(value))
    kinds = sorted(kind for kind, _ in hello.extensions if not is_grease(kind))
    versions = [v for v in u16s(bodies.get(0x002b, b'\x00')[1:]) if not is_grease(v)]
    version = {0x0304: '13', 0x0303: '12'}.get(max(versions, default=be(hello.version, 0)), '00')
    alpn = bodies.get(0x0010, b'')
    name = take(alpn, 3, be(alpn, 2, 1)).decode('ascii') if alpn else ''
    schemes = [v for v in u16s(bodies.get(0x000d, b'\x00\x00')[2:]) if not is_grease(v)]
    head = (f"t{version}{'d' if 0 in bodies else 'i'}{len(ciphers):02d}{len(kinds):02d}"
            f"{name[0] + name[-1] if name else '00'}")
    tail = '_' + ','.join(f'{v:04x}' for v in schemes) if schemes else ''
    return '_'.join((head, digest(ciphers, ','),
                     digest([k for k in kinds if k not in (0, 0x0010)], ',', tail)))


def set_hashes(record):
    """The old M2 dialect: sorted ciphers and sorted extensions without SNI."""
    hello = parse(record)
    return (digest(sorted(v for v in hello.ciphers if not is_grease(v)), '-'),
            digest(sorted(k for k, _ in hello.extensions if not is_grease(k) and k), '-'))


def records(name):
    lines = [line.strip() for line in (FIXTURES / name).read_text().splitlines()]
    return [bytes.fromhex(line) for line in lines if line and not line.startswith('#')]


def without(record, kind):
    hello = parse(record)
    kept = tuple(row for row in hello.extensions if row[0] != kind)
    require(len(kept) == len(hello.extensions) - 1, f'{kind:#06x} is not there once')
    return build(hello._replace(extensions=kept))


def captures():
    """The live capture: every record is one family, with and without a name."""
    named, unnamed = records(NAMED_CAPTURE), records(IP_CAPTURE)
    require(named and unnamed, 'no committed capture')
    for record in named:
        require(dict(parse(record).extensions).get(0, b'')[5:] == SERVER_NAME.encode(),
                'the SNI capture names another server')
        require(canonical(record) == canonical(named[0]), 'the SNI captures differ')
    for record in unnamed:
        require(canonical(record) == canonical(without(named[0], 0)), 'the IP captures differ')
    for record in named + unnamed:
        require(canonical(record)['grease_ties'] == (True, True), 'capture GREASE ties')
    return named


def references(path):
    require(path in PATHS, f'path {path}')
    found = captures()
    if path == 'legacy':
        found = [without(record, TRUST_ANCHORS) for record in found]
    return found


def compare(path, record):
    ours = canonical(record)
    for reference in references(path):
        want = canonical(reference)
        for field, value in want.items():
            require(ours[field] == value, f'{field}: {ours[field]!r} != Chrome {value!r}')
        require(ja4(record) == ja4(reference), f'JA4 {ja4(record)} != {ja4(reference)}')
        require(set_hashes(record) == set_hashes(reference), 'set hashes')


def mutations(path, record):
    """One extension dropped or added, from the hello that was really sent."""
    hello = parse(record)
    for index, (kind, _) in enumerate(hello.extensions):
        kept = hello.extensions[:index] + hello.extensions[index + 1:]
        yield f'drop {kind:#06x}', build(hello._replace(extensions=kept))
    extra = [(0x1234, b''), (0x0015, b'\0' * 8)]
    if path == 'legacy':
        extra.append((TRUST_ANCHORS, dict(parse(captures()[0]).extensions)[TRUST_ANCHORS]))
    for row in extra:
        added = hello.extensions[:-1] + (row, hello.extensions[-1])
        yield f'add {row[0]:#06x}', build(hello._replace(extensions=added))
    for other in PATHS:
        if other != path:
            yield f'the {other} reference', references(other)[0]


def refused(path, record):
    """Every mutation must be refused; returns how many were."""
    count = 0
    for name, mutant in mutations(path, record):
        require(mutant != record, f'{name} changed nothing')
        try:
            compare(path, mutant)
        except Mismatch:
            count += 1
        else:
            raise Mismatch(f'negative control accepted: {name}')
    return count


def report(path, record):
    compare(path, record)
    return (f'{path}: {ja4(record)}, {len(parse(record).extensions)} extensions, '
            f'{refused(path, record)} negative controls refused')


def main(argv):
    if argv == ['target']:
        print('JA4C=%s JA4E=%s' % set_hashes(captures()[0]))
        return
    if len(argv) == 3 and argv[0] == 'compare':
        print(report(argv[1], Path(argv[2]).read_bytes()))
        return
    if len(argv) == 2 and argv[0] == 'distinct':
        record = Path(argv[1]).read_bytes()
        for path in PATHS:
            for reference in references(path):
                require(set_hashes(record)[0] != set_hashes(reference)[0], 'the cipher set is Chrome')
                require(ja4(record) != ja4(reference), 'JA4 is Chrome')
        print(f'distinct: {ja4(record)}')
        return
    raise SystemExit(__doc__)


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except (Mismatch, OSError, ValueError) as error:
        raise SystemExit(f'FAIL: {error}')
