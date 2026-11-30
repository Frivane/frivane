#!/usr/bin/env python3
"""Bounded, descriptor-held custody for a private captured ClientHello.

This helper never prints captured bytes. Its command form copies an exact
SHA-bound record to a newly created private file for the JA4 parity test.
"""

from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import stat
import sys


MAX_CAPTURE = 65536
SUPPORTED = all(hasattr(os, name) for name in
                ('O_DIRECTORY', 'O_NOFOLLOW', 'O_CLOEXEC', 'geteuid'))
DIR_FLAGS = (os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) |
             getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0))
FILE_FLAGS = (os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_NOFOLLOW', 0) |
              getattr(os, 'O_CLOEXEC', 0))


def identity(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid,
            stat.S_IMODE(info.st_mode))


def trusted_directory(info: os.stat_result) -> bool:
    mode = stat.S_IMODE(info.st_mode)
    sticky_root = info.st_uid == 0 and bool(mode & stat.S_ISVTX)
    return (stat.S_ISDIR(info.st_mode)
            and info.st_uid in (0, os.geteuid())
            and (mode & 0o022 == 0 or sticky_root))


def open_parent(path: Path, stack: ExitStack) -> tuple[list[int], list[str], str]:
    if not SUPPORTED:
        raise ValueError('no-follow private path custody unavailable')
    if not path.is_absolute() or len(path.parts) < 2:
        raise ValueError('absolute private path required')
    parts = path.parts
    if any(part in ('', '.', '..') for part in parts[1:]):
        raise ValueError('untrusted private path component')
    descriptors = [os.open('/', DIR_FLAGS)]
    stack.callback(os.close, descriptors[0])
    names: list[str] = []
    if not trusted_directory(os.fstat(descriptors[0])):
        raise ValueError('untrusted private path root')
    for part in parts[1:-1]:
        descriptor = os.open(part, DIR_FLAGS, dir_fd=descriptors[-1])
        stack.callback(os.close, descriptor)
        info = os.fstat(descriptor)
        named = os.stat(part, dir_fd=descriptors[-1], follow_symlinks=False)
        if not trusted_directory(info) or identity(info) != identity(named):
            raise ValueError('untrusted private path ancestor')
        descriptors.append(descriptor)
        names.append(part)
    return descriptors, names, parts[-1]


def check_chain(descriptors: list[int], names: list[str]) -> None:
    for index, descriptor in enumerate(descriptors):
        info = os.fstat(descriptor)
        if not trusted_directory(info):
            raise ValueError('private path ancestor changed')
        if index:
            named = os.stat(names[index - 1], dir_fd=descriptors[index - 1],
                            follow_symlinks=False)
            if identity(info) != identity(named):
                raise ValueError('private path ancestor replaced')


def read_private_capture(path: Path, expected_sha256: str,
                         before_read=None) -> bytes:
    if len(expected_sha256) != 64 or any(c not in '0123456789abcdef'
                                             for c in expected_sha256):
        raise ValueError('private capture digest malformed')
    with ExitStack() as stack:
        descriptors, names, leaf = open_parent(path, stack)
        descriptor = os.open(leaf, FILE_FLAGS, dir_fd=descriptors[-1])
        stack.callback(os.close, descriptor)
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or stat.S_IMODE(before.st_mode) & 0o077 or before.st_nlink != 1
                or not 0 < before.st_size <= MAX_CAPTURE):
            raise ValueError('private capture file custody refused')
        if before_read is not None:
            before_read()
        data = os.read(descriptor, MAX_CAPTURE + 1)
        after = os.fstat(descriptor)
        named = os.stat(leaf, dir_fd=descriptors[-1], follow_symlinks=False)
        check_chain(descriptors, names)
        if (len(data) != before.st_size or identity(before) != identity(after)
                or identity(before) != identity(named)
                or before.st_size != after.st_size
                or before.st_mtime_ns != after.st_mtime_ns):
            raise ValueError('private capture changed during read')
        if hashlib.sha256(data).hexdigest() != expected_sha256:
            raise ValueError('private capture digest mismatch')
        return data


def write_new_private_file(path: Path, data: bytes) -> None:
    with ExitStack() as stack:
        descriptors, names, leaf = open_parent(path, stack)
        parent = os.fstat(descriptors[-1])
        if parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) != 0o700:
            raise ValueError('private output directory custody refused')
        descriptor = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                             os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                             dir_fd=descriptors[-1])
        stack.callback(os.close, descriptor)
        view = memoryview(data)
        while view:
            count = os.write(descriptor, view)
            if count <= 0:
                raise OSError('private output write failed')
            view = view[count:]
        os.fsync(descriptor)
        held = os.fstat(descriptor)
        named = os.stat(leaf, dir_fd=descriptors[-1], follow_symlinks=False)
        if (not stat.S_ISREG(held.st_mode) or identity(held) != identity(named)
                or held.st_size != len(data) or stat.S_IMODE(held.st_mode) != 0o600
                or held.st_nlink != 1):
            raise ValueError('private output changed after write')
        check_chain(descriptors, names)


def main() -> None:
    if len(sys.argv) != 4:
        raise SystemExit('usage: private_chrome_capture_custody.py SOURCE SHA256 DEST')
    try:
        captured = read_private_capture(Path(sys.argv[1]), sys.argv[2])
        write_new_private_file(Path(sys.argv[3]), captured)
    except (OSError, ValueError):
        raise SystemExit('private capture custody check failed') from None


if __name__ == '__main__':
    main()
