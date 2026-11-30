#!/usr/bin/env python3
"""Build/QA source and extracted-bundle example contract, not wire acceptance."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import tomllib

ROOT = Path(__file__).resolve().parent.parent
MAX_EXAMPLE = 128 * 1024


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def check_example(raw):
    require(0 < len(raw) <= MAX_EXAMPLE, 'example_size')
    text = raw.decode('utf-8')
    priority = tomllib.loads(text)['relay']['transport_priority']
    require(type(priority) is list and all(type(x) is str for x in priority), 'priority_type')
    require(priority[:2] == ['https_ws', 'grpc_stream'], 'priority_order')
    require('legacy_tls' not in priority, 'active_legacy')
    require('legacy_tls' in text, 'legacy_opt_in_absent')
    require('JA4' in text, 'legacy_warning_absent')


def identity(row):
    return (row.st_dev, row.st_ino, row.st_mode, row.st_uid, row.st_gid, row.st_nlink,
            row.st_size, row.st_mtime_ns, row.st_ctime_ns)


def read_bundle_example(root):
    require(root.is_absolute() and '..' not in root.parts and root.resolve(strict=True) == root,
            'bundle_path')
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        parent = os.fstat(directory)
        require(parent.st_uid in (0, os.getuid()) and not parent.st_mode & 0o022, 'bundle_custody')
        fd = os.open('config.example.toml', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=directory)
        try:
            before = os.fstat(fd)
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
                    before.st_uid in (0, os.getuid()) and not before.st_mode & 0o022 and
                    0 < before.st_size <= MAX_EXAMPLE, 'example_custody')
            data = bytearray()
            while len(data) <= before.st_size:
                block = os.read(fd, min(65536, before.st_size + 1 - len(data)))
                if not block:
                    break
                data.extend(block)
            require(len(data) == before.st_size and identity(before) == identity(os.fstat(fd)) ==
                    identity(os.stat('config.example.toml', dir_fd=directory, follow_symlinks=False)),
                    'example_changed')
            require(identity(parent) == identity(os.fstat(directory)) ==
                    identity(os.stat(root, follow_symlinks=False)), 'bundle_changed')
            return bytes(data)
        finally:
            os.close(fd)
    finally:
        os.close(directory)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError('arguments')  # Never echo supplied paths/arguments.


def main():
    try:
        parser = Parser(description=__doc__)
        parser.add_argument('--bundle-root', type=Path)
        args = parser.parse_args()
        example = (ROOT / 'config.example.toml').read_bytes()
        check_example(example)
        builder = (ROOT / 'scripts/build-release-bundle.sh').read_text(encoding='utf-8')
        require('cp "${ROOT}/config.example.toml" "${BUNDLE_DIR}/config.example.toml"' in builder,
                'builder_copy_contract')
        if args.bundle_root is not None:
            packaged = read_bundle_example(args.bundle_root)
            check_example(packaged)
            require(packaged == example, 'example_copy_mismatch')
            print(json.dumps(dict(status='PASS', scope='extracted_bundle_example_only',
                                  example_sha256=hashlib.sha256(packaged).hexdigest(),
                                  qualified=False, installed=False, wire_measured=False), sort_keys=True))
        else:
            print('PASS: release example defaults exclude legacy TLS; opt-in warning retained')
        return 0
    except (OSError, ValueError, KeyError, TypeError):
        print('REFUSED: default transport example contract')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
