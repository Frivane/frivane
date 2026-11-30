#!/usr/bin/env python3
"""Refuse Linux release ELFs that link glibc privately or copy libm statically.

Checks plain ELF paths and ELFs inside DEBs (``--deb-member DEB PATH``, read
through ``dpkg-deb --fsys-tarfile``). See scripts/lib/linux_elf_imports.py for
the policy. Exit 0 only when every ELF is admitted.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib import linux_elf_imports as gate  # noqa: E402

MAX_BYTES = 512 * 1024 * 1024


def read_elf(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise gate.ElfRefused(f"{path}: not a regular file")
    if path.stat().st_size > MAX_BYTES:
        raise gate.ElfRefused(f"{path}: oversized ELF")
    return path.read_bytes()


def read_deb_member(deb: Path, member: str) -> bytes:
    if deb.is_symlink() or not deb.is_file():
        raise gate.ElfRefused(f"{deb}: not a regular DEB")
    wanted = {member.lstrip("/"), "./" + member.lstrip("/")}
    process = subprocess.Popen(
        ["dpkg-deb", "--fsys-tarfile", str(deb)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    payload = None
    try:
        with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
            for entry in archive:
                if entry.name not in wanted:
                    continue
                if not entry.isreg() or entry.size > MAX_BYTES:
                    raise gate.ElfRefused(f"{deb}:{member} is not a regular file")
                if payload is not None:
                    raise gate.ElfRefused(f"{deb}:{member} occurs twice")
                payload = archive.extractfile(entry).read()
    finally:
        process.stdout.close()
        stderr = process.stderr.read().decode("utf-8", "replace").strip()
        process.stderr.close()
        status = process.wait(timeout=120)
    if status != 0:
        raise gate.ElfRefused(f"{deb}: dpkg-deb --fsys-tarfile failed: {stderr}")
    if payload is None:
        raise gate.ElfRefused(f"{deb}: member {member} is missing")
    return payload


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", nargs="*", type=Path)
    parser.add_argument("--deb-member", nargs=2, action="append", default=[],
                        metavar=("DEB", "PATH"))
    parser.add_argument("--arch", choices=sorted(gate.MACHINES))
    parser.add_argument("--require-needed", action="append", default=[],
                        metavar="SONAME")
    parser.add_argument("--max-glibc")
    args = parser.parse_args(argv)
    targets = [(str(path), lambda path=path: read_elf(path)) for path in args.elf]
    targets += [
        (f"{deb}:{member}", lambda deb=deb, member=member: read_deb_member(Path(deb), member))
        for deb, member in args.deb_member
    ]
    if not targets:
        parser.error("no ELF or --deb-member given")
    refused = 0
    for label, load in targets:
        try:
            data = load()
            info = gate.inspect(data)
            print(gate.summary(label, data, info), flush=True)
            found = gate.problems(info, arch=args.arch, require_needed=args.require_needed,
                                  max_glibc=args.max_glibc)
        except (gate.ElfRefused, OSError, subprocess.TimeoutExpired, tarfile.TarError) as error:
            found = [str(error)]
        for problem in found:
            print(f"REFUSED {label}: {problem}", file=sys.stderr, flush=True)
        refused += bool(found)
    if refused:
        print(f"linux ELF import gate: {refused} of {len(targets)} refused", file=sys.stderr)
        return 1
    print(f"PASS linux ELF import gate: {len(targets)} ELF(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
