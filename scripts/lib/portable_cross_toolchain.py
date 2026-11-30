#!/usr/bin/env python3
"""Pinned x86_64 -> aarch64 cross toolchain of the portable arm64 DEB.

The glibc 2.35 sysroot supplies the C library and its headers. The compiler,
assembler, linker, start files, libgcc, the compiler's own headers and the Rust
standard library come from the build host, and each of them ends up in or
decides the published bytes. `portable-cross-arm64.lock.json` names them by
SHA-256 and the driver refuses a host whose bytes differ. A package update is a
new review: `--write` prints the packages that changed and rewrites the lock.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys


LOCK = Path(__file__).resolve().with_name("portable-cross-arm64.lock.json")
SCHEMA = "aegis-portable-cross-arm64/1"
TRIPLE = "aarch64-unknown-linux-gnu"
GCC = "/usr/lib/gcc-cross/aarch64-linux-gnu/13/"
LIBEXEC = "/usr/libexec/gcc-cross/aarch64-linux-gnu/13/"
LINKS = {f"/usr/bin/aarch64-linux-gnu-{tool}": f"aarch64-linux-gnu-{real}" for tool, real in
         (("gcc", "gcc-13"), ("g++", "g++-13"), ("ld", "ld.bfd"))}
# gcc runs its assembler and linker through these names.
LINKS.update({f"/usr/aarch64-linux-gnu/bin/{tool}": f"../../bin/aarch64-linux-gnu-{tool}"
              for tool in ("as", "ld", "ld.bfd", "ar", "nm", "ranlib", "objcopy")})
FILES = tuple(f"/usr/bin/aarch64-linux-gnu-{tool}" for tool in
              ("gcc-13", "g++-13", "as", "ld.bfd", "ar", "ranlib", "nm", "objcopy")) + tuple(
    f"/usr/lib/x86_64-linux-gnu/{name}-2.42-arm64.so" for name in ("libbfd", "libopcodes")) + tuple(
    LIBEXEC + name for name in ("cc1", "cc1plus", "collect2", "liblto_plugin.so")) + tuple(
    GCC + name for name in ("crtbegin.o", "crtbeginS.o", "crtbeginT.o", "crtend.o",
                            "crtendS.o", "libgcc.a", "libgcc_eh.a", "libgcc_s.so"))
TREES = (GCC + "include", "/usr/aarch64-linux-gnu/include/c++/13")
PACKAGES = ("binutils-aarch64-linux-gnu", "gcc-13-aarch64-linux-gnu", "g++-13-aarch64-linux-gnu",
            "cpp-13-aarch64-linux-gnu", "libgcc-13-dev-arm64-cross",
            "libstdc++-13-dev-arm64-cross")


def file_sha256(path):
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"{path}: not a regular file")
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def tree_sha256(path):
    """Names, link targets and file bytes; a cache of compiled headers is refused."""
    rows = []
    root = Path(path)
    if not stat.S_ISDIR(os.lstat(root).st_mode):
        raise ValueError(f"{path}: not a directory")
    for item in sorted(root.rglob("*")):
        name = item.relative_to(root).as_posix()
        if item.is_symlink():
            if root.resolve() not in item.resolve().parents:
                raise ValueError(f"{item}: link leaves the hashed tree")
            rows.append(f"link {name} {os.readlink(item)}\n")
        elif item.is_file():
            rows.append(f"file {name} {file_sha256(item)}\n")
        elif not item.is_dir():
            raise ValueError(f"{item}: unexpected object")
    if not rows:
        raise ValueError(f"{path}: empty")
    return hashlib.sha256("".join(rows).encode("utf-8")).hexdigest()


def rust_sysroot(toolchain):
    return Path(subprocess.run(["rustc", f"+{toolchain}", "--print", "sysroot"], check=True,
                               capture_output=True, text=True).stdout.strip())


def commands():
    """The programs the packaging scripts start by these names."""
    found = {name: shutil.which(name) for name in ("cargo", "rustc")}
    if None in found.values():
        raise ValueError("cargo or rustc is not on PATH")
    return {name: os.path.realpath(path) for name, path in found.items()}


def rust_digests(sysroot, started):
    return {"rustc": file_sha256(sysroot / "bin/rustc"), "cargo": file_sha256(sysroot / "bin/cargo"),
            "std": tree_sha256(sysroot / "lib/rustlib" / TRIPLE),
            "cargo command": file_sha256(started["cargo"]),
            "rustc command": file_sha256(started["rustc"])}


def observe(root, toolchain, sysroot, started):
    at = lambda name: f"{root}{name}"  # noqa: E731 (one short path join)
    for link, target in LINKS.items():
        if not os.path.islink(at(link)) or os.readlink(at(link)) != target:
            raise ValueError(f"{link}: does not name {target}")
    return {
        "schema": SCHEMA, "target": TRIPLE, "rust_toolchain": toolchain,
        "files": {name: file_sha256(at(name)) for name in FILES},
        "trees": {name: tree_sha256(at(name)) for name in TREES},
        "rust": rust_digests(sysroot, started),
    }


def differences(expected, observed):
    found = []
    for section in ("schema", "target", "rust_toolchain"):
        if expected.get(section) != observed[section]:
            found.append(section)
    for section in ("files", "trees", "rust"):
        pinned = expected.get(section)
        if not isinstance(pinned, dict) or set(pinned) != set(observed[section]):
            found.append(f"{section}: the locked set of names differs")
            continue
        found += [name for name, digest in sorted(observed[section].items())
                  if pinned[name] != digest]
    return found


def package_versions():
    rows = {}
    for name in PACKAGES:
        rows[name] = subprocess.run(["dpkg-query", "-W", "-f", "${Version}", name], check=True,
                                    capture_output=True, text=True).stdout.strip()
    return rows


def pinned_toolchain(root):
    for line in (root / "rust-toolchain.toml").read_text(encoding="utf-8").splitlines():
        if line.startswith("channel = "):
            return line.split('"')[1]
    raise ValueError("rust-toolchain.toml has no channel")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="renew the lock after a review")
    args = parser.parse_args()
    try:
        toolchain = pinned_toolchain(LOCK.parents[2])
        observed = observe("", toolchain, rust_sysroot(toolchain), commands())
        if args.write:
            document = {**observed, "packages": package_versions()}
            LOCK.write_text(json.dumps(document, indent=1, sort_keys=True) + "\n", encoding="utf-8")
            print(json.dumps(document["packages"], indent=1, sort_keys=True))
            return 0
        changed = differences(json.loads(LOCK.read_text(encoding="utf-8")), observed)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"arm64 cross toolchain: {error}", file=sys.stderr)
        return 1
    if changed:
        print("arm64 cross toolchain differs from the reviewed lock: " + ", ".join(changed),
              file=sys.stderr)
        return 1
    print("arm64 cross toolchain: PASS", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
