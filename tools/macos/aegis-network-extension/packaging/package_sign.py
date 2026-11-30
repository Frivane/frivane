#!/usr/bin/env python3
"""Own-server package of a sealed run, packed on the Mac that holds the key.

The aegis-provision of a sealed run was compiled on another host, so it never
receives the key: an Ed25519 signer that chooses its own nonce could publish
the key inside a valid signature. This committed code builds the same bytes as
`aegis-provision pack` (package_release.rs) and signs them (RFC 8032, pure and
deterministic). The sealed aegis-provision then only verifies the result.
Build tooling only: not shipped, no network, the key is read by `pack`
and `check-key` alone.
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import sys
import tomllib

MAGIC = b'AEGISOWN1\n'
DOMAIN = b'AEGISOWN2-SIGNED-MANIFEST\0'
SCHEMA = 'aegis_provision_package_v2'
REGISTRY = 'aegis-device-registry-v2-package-floor-v1'
FIELDS = ('arch', 'installer_sha256', 'schema', 'server_sha256', 'version',
          'registry_format', 'build_number', 'signing_key_id')
INSTALLER = 'aegis-provision/installer/install-own-server.py'
# ring 0.17 Ed25519 PKCS#8 v2 (RFC 5958): the seed, then [1] the public key.
PKCS8_HEAD = bytes.fromhex('3051020101300506032b657004220420')
PKCS8_MIDDLE = bytes.fromhex('812100')

P = 2**255 - 19
ORDER = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P
ROOT = pow(2, (P - 1) // 4, P)


class Refusal(Exception):
    pass


def need(condition, message):
    if not condition:
        raise Refusal(message)


def add(a, b):
    x = (a[1] - a[0]) * (b[1] - b[0]) % P
    y = (a[1] + a[0]) * (b[1] + b[0]) % P
    t = 2 * a[3] * b[3] * D % P
    z = 2 * a[2] * b[2] % P
    e, f, g, h = y - x, z - t, z + t, y + x
    return e * f % P, g * h % P, f * g % P, e * h % P


def multiply(scalar, point):
    result = (0, 1, 1, 0)
    while scalar:
        if scalar & 1:
            result = add(result, point)
        point = add(point, point)
        scalar >>= 1
    return result


def encode(point):
    inverse = pow(point[2], -1, P)
    x, y = point[0] * inverse % P, point[1] * inverse % P
    return (y | (x & 1) << 255).to_bytes(32, 'little')


def decode(raw):
    value = int.from_bytes(raw, 'little')
    y, sign = value & (1 << 255) - 1, value >> 255
    need(y < P, 'invalid Ed25519 point')
    square = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    x = pow(square, (P + 3) // 8, P)
    if x * x % P != square:
        x = x * ROOT % P
    need(x * x % P == square and not (x == 0 and sign), 'invalid Ed25519 point')
    if x & 1 != sign:
        x = P - x
    return x, y, 1, x * y % P


BASE = decode((4 * pow(5, -1, P) % P).to_bytes(32, 'little'))


def sha512(*parts):
    return int.from_bytes(hashlib.sha512(b''.join(parts)).digest(), 'little')


def expand(seed):
    raw = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(raw[:32], 'little') & (1 << 254) - 8 | 1 << 254
    return scalar, raw[32:]


def public_key(seed):
    return encode(multiply(expand(seed)[0], BASE))


def sign(seed, message):
    scalar, prefix = expand(seed)
    public = encode(multiply(scalar, BASE))
    nonce = sha512(prefix, message) % ORDER
    point = encode(multiply(nonce, BASE))
    s = (nonce + sha512(point, public, message) * scalar) % ORDER
    return point + s.to_bytes(32, 'little')


def verify(public, message, signature):
    """Strict: canonical s, and [s]B recomputes the encoded R exactly."""
    if len(signature) != 64:
        return False
    s = int.from_bytes(signature[32:], 'little')
    if s >= ORDER:
        return False
    try:
        key = decode(public)
    except Refusal:
        return False
    k = sha512(signature[:32], public, message) % ORDER
    negative = (P - key[0], key[1], key[2], P - key[3])
    return encode(add(multiply(s, BASE), multiply(k, negative))) == signature[:32]


def provision_version(root):
    """CARGO_PKG_VERSION of aegis-provision in this tree."""
    package = tomllib.loads((root / 'aegis-provision/Cargo.toml').read_text())['package']
    version = package['version']
    if isinstance(version, dict):
        need(version == {'workspace': True}, 'aegis-provision version is not a literal')
        version = tomllib.loads((root / 'Cargo.toml').read_text())['workspace']['package']['version']
    need(isinstance(version, str) and re.fullmatch(r'[0-9A-Za-z.+-]{1,64}', version),
         'aegis-provision version is unusable')
    return version


def manifest(root, arch, server, public, number):
    need(arch in ('x86_64', 'aarch64') and 0 < number < 2**64, 'arch or build number')
    values = (arch, hashlib.sha256((root / INSTALLER).read_bytes()).hexdigest(), SCHEMA,
              hashlib.sha256(server).hexdigest(), provision_version(root), REGISTRY, number,
              hashlib.sha256(public).hexdigest())
    return json.dumps(dict(zip(FIELDS, values)), separators=(',', ':')).encode()


def package(root, arch, server, public, number, signature):
    """Every byte of the package is fixed by the tree, the ELF and the number."""
    body = manifest(root, arch, server, public, number)
    installer = (root / INSTALLER).read_bytes()
    return (MAGIC + body + b'\n' + signature.hex().encode() + b'\n'
            + b''.join(len(blob).to_bytes(8, 'little') + blob for blob in (server, installer)))


def check_package(raw, root, arch, server, public, number):
    """The package equals the only package possible here, with a valid signature."""
    name = f'own-server-{arch}.aegis'
    body = manifest(root, arch, server, public, number)
    start = len(MAGIC) + len(body) + 1
    text = raw[start:start + 128]
    need(re.fullmatch(rb'[0-9a-f]{128}', text), f'{name}: unexpected framing')
    signature = bytes.fromhex(text.decode())
    need(raw == package(root, arch, server, public, number, signature),
         f'{name}: content differs from the sealed build')
    need(verify(public, DOMAIN + body, signature), f'{name}: signature is not valid')


def read_public(path):
    text = path.read_text().strip()
    need(re.fullmatch('[0-9a-fA-F]{64}', text), 'pub is not a 32-byte hex key')
    return bytes.fromhex(text)


def read_seed(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        raw = stream.read(4096)
    need(len(raw) == 83 and raw.startswith(PKCS8_HEAD) and raw[48:51] == PKCS8_MIDDLE,
         'key is not the PKCS#8 document aegis-provision keygen writes')
    need(public_key(raw[16:48]) == raw[51:], 'key does not match its own public part')
    return raw[16:48]


def read_pair(args):
    public, seed = read_public(pathlib.Path(args.pub)), read_seed(args.key)
    need(public_key(seed) == public, 'pub does not match the key')
    return public, seed


def cmd_check_key(args):
    public, _ = read_pair(args)
    print('key id ' + hashlib.sha256(public).hexdigest())


def cmd_pack(args):
    root, server = pathlib.Path(args.root), pathlib.Path(args.server).read_bytes()
    public, seed = read_pair(args)
    body = manifest(root, args.arch, server, public, args.build_number)
    raw = package(root, args.arch, server, public, args.build_number,
                  sign(seed, DOMAIN + body))
    check_package(raw, root, args.arch, server, public, args.build_number)
    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
    os.chmod(args.output, 0o644)
    print(json.dumps({'bytes': len(raw), 'output': args.output}))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('pack')
    for name in ('root', 'server', 'arch', 'key', 'pub', 'output'):
        p.add_argument('--' + name, required=True)
    p.add_argument('--build-number', type=int, required=True)
    p.set_defaults(func=cmd_pack)
    p = sub.add_parser('check-key')
    p.add_argument('--key', required=True)
    p.add_argument('--pub', required=True)
    p.set_defaults(func=cmd_check_key)
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except (Refusal, OSError, ValueError, KeyError, TypeError) as error:
        print(f'refused: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
