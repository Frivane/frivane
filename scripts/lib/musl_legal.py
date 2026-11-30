#!/usr/bin/env python3
"""Build-only musl notice staging; no compiler, package manager or download."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import tempfile

PROJECT = ('LICENSE-MIT', 'LICENSE-APACHE', 'NOTICE', 'THIRD-PARTY-NOTICES')


def read_source(path, limit=8 * 1024 * 1024):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0 < before.st_size <= limit:
            raise ValueError('musl legal source type/bound rejected')
        data = bytearray()
        while len(data) <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        after = os.fstat(fd)
        if (len(data) != before.st_size or (before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise ValueError('musl legal source changed')
        bytes(data).decode('utf-8')
        return bytes(data)
    finally:
        os.close(fd)


def inputs(root, copyright_file, expected):
    if not re.fullmatch(r'[0-9a-f]{64}', expected):
        raise ValueError('verified musl COPYRIGHT SHA-256 is required')
    copyright_bytes = read_source(copyright_file, 200000)
    if hashlib.sha256(copyright_bytes).hexdigest() != expected:
        raise ValueError('musl COPYRIGHT digest mismatch')
    files = {name: read_source(root / name) for name in PROJECT}
    files['COPYRIGHT'] = copyright_bytes
    return files


def stage(output, files):
    if output.is_symlink():
        raise ValueError('musl legal output directory symlink rejected')
    output.mkdir(parents=True, exist_ok=True)
    for name in files:
        path = output / name
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise ValueError('musl legal output type rejected')
    for name, data in files.items():
        fd, temporary = tempfile.mkstemp(prefix='.legal-', dir=output)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(data)
                stream.flush()
                os.fchmod(stream.fileno(), 0o644)
                os.fsync(stream.fileno())
            os.replace(temporary, output / name)
        finally:
            Path(temporary).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--copyright', type=Path, required=True)
    parser.add_argument('--copyright-sha256', required=True)
    parser.add_argument('--toolchain-copyright', type=Path, required=True)
    parser.add_argument('--toolchain-copyright-sha256', required=True)
    parser.add_argument('--check-inputs-only', action='store_true')
    args = parser.parse_args()
    try:
        files = inputs(args.root, args.copyright, args.copyright_sha256)
        cross = inputs(args.root, args.toolchain_copyright, args.toolchain_copyright_sha256)
        files['COPYRIGHT-MUSL-TOOLCHAIN'] = cross['COPYRIGHT']
        if not args.check_inputs_only:
            if args.output is None:
                raise ValueError('musl legal output required')
            stage(args.output, files)
    except (OSError, ValueError):
        print('musl legal inputs/output rejected; provide exact toolchain COPYRIGHT and trusted SHA-256')
        return 2
    print('musl legal inputs/staging OK (not a provenance or linked-artifact acceptance)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
