#!/usr/bin/env python3
"""Offline verifier for one exact-source unsigned x86_64 client DEB CI artifact.

The caller must separately verify GitHub run/head, successful package job and
artifact ID before download. This script does not authenticate GitHub.
"""
import hashlib
import json
import lzma
from pathlib import Path
import re
import stat
import subprocess
import sys

PACKAGE_LIMIT = 256 * 1024 * 1024
CONTROL_COMPRESSED_LIMIT = 2 * 1024 * 1024
CONTROL_EXPANDED_LIMIT = 2 * 1024 * 1024
CONTROL_MEMBER_LIMIT = 32
CONTROL_MEMBER_SIZE_LIMIT = 1024 * 1024


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate receipt JSON key')
        result[key] = value
    return result


def bounded_regular(path, maximum):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_size <= maximum, f'unsafe or oversized: {path.name}')
    require(not path.is_symlink(), f'symlink: {path.name}')
    return path.read_bytes()


def ar_members(raw):
    require(raw.startswith(b'!<arch>\n'), 'DEB ar magic missing')
    offset = 8
    members = {}
    while offset < len(raw):
        require(offset + 60 <= len(raw), 'truncated ar header')
        header = raw[offset:offset + 60]
        require(header[58:60] == b'`\n', 'bad ar header')
        name = header[:16].decode('ascii').strip().rstrip('/')
        require(re.fullmatch(r'[A-Za-z0-9_.+-]+', name), 'bad ar member name')
        size_text = header[48:58].decode('ascii').strip()
        require(size_text.isdecimal(), 'bad ar member size')
        size = int(size_text)
        offset += 60
        require(size <= len(raw) - offset and name not in members, 'truncated or duplicate ar member')
        members[name] = raw[offset:offset + size]
        offset += size + (size % 2)
    require(offset == len(raw), 'trailing ar data')
    return members


def bounded_xz(raw):
    require(len(raw) <= CONTROL_COMPRESSED_LIMIT, 'control archive compressed size exceeded')
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=64 * 1024 * 1024)
    expanded = bytearray()
    for start in range(0, len(raw), 16384):
        piece = raw[start:start + 16384]
        while True:
            remaining = CONTROL_EXPANDED_LIMIT - len(expanded)
            out = decoder.decompress(piece, max_length=remaining + 1)
            expanded.extend(out)
            require(len(expanded) <= CONTROL_EXPANDED_LIMIT, 'control archive expanded size exceeded')
            piece = b''
            if decoder.eof:
                require(not decoder.unused_data and start + 16384 >= len(raw),
                        'control archive has trailing/concatenated data')
                break
            if decoder.needs_input:
                break
        if decoder.eof:
            break
    require(decoder.eof, 'truncated control archive')
    return bytes(expanded)


def tar_octal(field, label):
    value = field.rstrip(b'\0 ').lstrip(b' ')
    require(value and re.fullmatch(rb'[0-7]+', value), f'invalid tar {label}')
    return int(value, 8)


def bounded_control_tar(raw):
    require(len(raw) <= CONTROL_EXPANDED_LIMIT and len(raw) % 512 == 0,
            'invalid expanded control archive size')
    offset = 0
    names = set()
    control = None
    total_payload = 0
    count = 0
    while offset < len(raw):
        header = raw[offset:offset + 512]
        if header == b'\0' * 512:
            require(raw[offset:] == b'\0' * (len(raw) - offset), 'nonzero trailing tar data')
            break
        count += 1
        require(count <= CONTROL_MEMBER_LIMIT, 'too many control tar members')
        require(header[257:262] == b'ustar', 'non-ustar control member')
        checksum = tar_octal(header[148:156], 'checksum')
        computed = sum(header[:148]) + 8 * 32 + sum(header[156:])
        require(checksum == computed, 'control member checksum mismatch')
        require(header[345:500].strip(b'\0 ') == b'', 'control member prefix refused')
        name = header[:100].split(b'\0', 1)[0]
        require(name.startswith(b'./'), 'control member must use ./ prefix')
        normalized = name[2:].decode('ascii')
        size = tar_octal(header[124:136], 'member size')
        require(size <= CONTROL_MEMBER_SIZE_LIMIT, 'control member too large')
        offset += 512
        padded = ((size + 511) // 512) * 512
        require(offset + padded <= len(raw), 'truncated control member')
        if normalized == '':
            require(header[156:157] == b'5' and size == 0, 'invalid control root directory')
            normalized = '.'
        else:
            require(re.fullmatch(r'[A-Za-z0-9_.+-]+', normalized) and normalized not in ('.', '..'),
                    'nested or invalid control member name')
            require(header[156:157] in (b'0', b'\0'), 'nonregular control member')
        require(normalized not in names, 'duplicate normalized control member')
        names.add(normalized)
        total_payload += size
        require(total_payload <= CONTROL_EXPANDED_LIMIT, 'control member total size exceeded')
        if normalized == 'control':
            require(size <= 65536, 'control metadata oversized')
            control = raw[offset:offset + size]
        offset += padded
    require(control is not None, 'control metadata missing')
    return control


def main(directory, source_sha, repo):
    require(re.fullmatch(r'[0-9a-f]{40}', source_sha), 'source SHA must be exact 40-hex')
    root = Path(directory)
    require(root.is_dir() and not root.is_symlink(), 'artifact directory missing or symlink')
    files = list(root.iterdir())
    names = {path.name for path in files}
    debs = sorted(name for name in names if re.fullmatch(r'frivane-client_[A-Za-z0-9.+~:-]+_amd64\.deb', name))
    require(len(debs) == 1, 'expected exactly one x86_64 client DEB')
    name = debs[0]
    require(names == {name, name + '.sha256', 'receipt.json'}, 'artifact must have exact DEB, sidecar, receipt')
    raw = bounded_regular(root / name, PACKAGE_LIMIT)
    sidecar = bounded_regular(root / (name + '.sha256'), 256).decode('ascii')
    receipt_raw = bounded_regular(root / 'receipt.json', 65536)
    digest = hashlib.sha256(raw).hexdigest()
    require(sidecar == f'{digest}  {name}\n', 'sidecar SHA/filename mismatch')
    receipt = json.loads(receipt_raw, object_pairs_hook=unique_pairs)
    require(set(receipt) == {'schema', 'source_sha', 'cargo_lock_sha256', 'package',
                             'package_sha256', 'signed', 'installed'}, 'receipt field set mismatch')
    require(receipt.get('schema') == 'aegis_unsigned_x86_64_deb_ci_v1', 'receipt schema mismatch')
    require(receipt.get('source_sha') == source_sha, 'receipt source SHA mismatch')
    require(receipt.get('package') == name and receipt.get('package_sha256') == digest, 'receipt package mismatch')
    require(receipt.get('signed') is False and receipt.get('installed') is False, 'receipt scope mismatch')
    lock = subprocess.run(['git', 'show', f'{source_sha}:Cargo.lock'], cwd=repo,
                          capture_output=True, check=True, timeout=15).stdout
    lock_hash = hashlib.sha256(lock).hexdigest()
    require(receipt.get('cargo_lock_sha256') == lock_hash, 'receipt Cargo.lock hash mismatch')
    members = ar_members(raw)
    require(members.get('debian-binary') == b'2.0\n', 'DEB version mismatch')
    control_names = [n for n in members if n.startswith('control.tar.')]
    data_names = [n for n in members if n.startswith('data.tar.')]
    require(len(control_names) == 1 and len(data_names) == 1 and len(members) == 3,
            'DEB ar member set mismatch')
    require(control_names[0] == 'control.tar.xz', 'unsupported control compression')
    control_raw = bounded_xz(members[control_names[0]])
    text = bounded_control_tar(control_raw).decode('utf-8')
    require(re.search(r'^Package: frivane-client$', text, re.M), 'DEB package name mismatch')
    require(re.search(r'^Architecture: amd64$', text, re.M), 'DEB architecture mismatch')
    print(json.dumps({'source_sha': source_sha, 'package': name, 'package_sha256': digest,
                      'cargo_lock_sha256': lock_hash,
                      'receipt_sha256': hashlib.sha256(receipt_raw).hexdigest(),
                      'unsigned': True}, sort_keys=True))


if __name__ == '__main__':
    if len(sys.argv) != 4:
        raise SystemExit('usage: verify-three-file-artifact.py ARTIFACT_DIR EXACT_SOURCE_SHA REPO')
    main(*sys.argv[1:])
