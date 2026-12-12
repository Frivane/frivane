#!/usr/bin/env python3
"""Build a private crate cache that holds exactly the pinned notice packages.

`generate-third-party-notices.py` reads the packages named in
packaging/notices/scope-inventory.json from a Cargo home. Two properties of an
ordinary Cargo home make that fail on Linux build hosts:

* `cargo fetch` on this checkout brings only what its two lockfiles name. The
  inventory also keeps the separately audited Android graph, whose versions are
  in neither lockfile, so a fresh Cargo home never holds them.
* Cargo unpacks with the umask of whoever ran it first. A login umask of 0002
  leaves group-writable packages, which the generator refuses by design.

This tool does not change either rule. It takes each `.crate` archive whose
SHA-256 is pinned in the inventory, from the existing Cargo home or (only with
--fetch) from static.crates.io, and unpacks it into a new directory that only
the current user can write. Use it as CARGO_HOME for the generator:

    python3 -I -B scripts/prepare-notice-crate-cache.py --fetch --output DIR
    CARGO_HOME=DIR python3 -I -B scripts/generate-third-party-notices.py --check

Cargo is never invoked, and the source Cargo home is only read.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
import tarfile
from urllib.parse import quote
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / "packaging/notices/scope-inventory.json"
SCHEMA = "aegis-notice-scope-inventory-v1"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
REGISTRY_DIRECTORY = "notice-crates"
DOWNLOAD = "https://static.crates.io/crates/{name}/{name}-{version}.crate"
MAX_ARCHIVE = 256 * 1024 * 1024
MAX_UNPACKED = 1024 * 1024 * 1024
MAX_MEMBERS = 65536
NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]{0,64}")
SHA256 = re.compile(r"[0-9a-f]{64}")


class Refused(ValueError):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def pinned_crates(document: dict) -> dict[tuple[str, str], str]:
    """Registry packages of the inventory with their locked archive digests."""
    if document.get("schema") != SCHEMA or not isinstance(document.get("packages"), list):
        raise Refused("unknown notice scope inventory")
    checksums, found = document.get("registry_checksums"), {}
    for row in document["packages"]:
        if row["source"] != REGISTRY:
            continue
        name, version = row["name"], row["version"]
        if NAME.fullmatch(name) is None or VERSION.fullmatch(version) is None:
            raise Refused("invalid notice package identity")
        digest = checksums.get(f"{name} {version}") if isinstance(checksums, dict) else None
        if not isinstance(digest, str) or SHA256.fullmatch(digest) is None:
            raise Refused(f"notice package has no pinned archive digest: {name} {version}")
        if (name, version) in found:
            raise Refused(f"duplicate notice package: {name} {version}")
        found[name, version] = digest
    if not found:
        raise Refused("notice inventory names no registry package")
    return found


def cached_archive(home: Path, name: str, version: str) -> bytes | None:
    """Bytes of the archive in an ordinary Cargo home, or None when absent."""
    matches = sorted((home / "registry/cache").glob(f"*/{name}-{version}.crate"))
    if not matches:
        return None
    fd = os.open(matches[0], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_ARCHIVE:
            raise Refused(f"cached archive type or size rejected: {name} {version}")
        return stream.read(MAX_ARCHIVE + 1)


def download(name: str, version: str) -> bytes:
    """One direct HTTPS download; the caller compares the pinned digest."""
    url = DOWNLOAD.format(name=name, version=quote(version, safe=""))
    request = urllib.request.Request(url, headers={"User-Agent": "notice-crate-cache/1"})
    with urllib.request.build_opener(NoRedirect).open(request, timeout=60) as reply:
        return reply.read(MAX_ARCHIVE + 1)


def unpack(raw: bytes, parent: Path, stem: str) -> None:
    """Unpack plain files only, with modes set here and not by the archive."""
    total = 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        for count, member in enumerate(archive, 1):
            parts = PurePosixPath(member.name).parts
            if (count > MAX_MEMBERS or member.name.startswith("/") or not parts
                    or parts[0] != stem or any(part in (".", "..") for part in parts)):
                raise Refused(f"unsafe archive member in {stem}")
            target = parent.joinpath(*parts)
            if member.isdir():
                target.mkdir(mode=0o755, parents=True, exist_ok=True)
                continue
            total += member.size
            if not member.isfile() or len(parts) < 2 or total > MAX_UNPACKED:
                raise Refused(f"unsupported archive member in {stem}")
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            # O_EXCL refuses a repeated name; nothing in the new tree is a link.
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
            with os.fdopen(fd, "wb") as stream, archive.extractfile(member) as source:
                shutil.copyfileobj(source, stream)


def prepare(document: dict, home: Path, output: Path, fetch=None) -> dict[str, int]:
    """Fill a new `output`; leave nothing behind when any package is refused."""
    crates = pinned_crates(document)
    previous = os.umask(0o022)
    try:
        output.mkdir(mode=0o700)  # refuses an existing path
        try:
            cache = output / "registry/cache" / REGISTRY_DIRECTORY
            source = output / "registry/src" / REGISTRY_DIRECTORY
            cache.mkdir(parents=True)
            source.mkdir(parents=True)
            counts, missing = {"cached": 0, "downloaded": 0}, []
            for (name, version), expected in sorted(crates.items()):
                raw, origin = cached_archive(home, name, version), "cached"
                if raw is None and fetch is not None:
                    raw, origin = fetch(name, version), "downloaded"
                if raw is None:
                    missing.append(f"{name} {version}")
                    continue
                if len(raw) > MAX_ARCHIVE or hashlib.sha256(raw).hexdigest() != expected:
                    raise Refused(f"{origin} archive differs from its pinned digest: {name} {version}")
                stem = f"{name}-{version}"
                (cache / f"{stem}.crate").write_bytes(raw)
                unpack(raw, source, stem)
                counts[origin] += 1
            if missing:
                raise Refused(f"{len(missing)} pinned archives are not cached, use --fetch: "
                              + ", ".join(missing))
            return counts
        except BaseException:
            shutil.rmtree(output)
            raise
    finally:
        os.umask(previous)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, required=True, help="new directory; must not exist")
    parser.add_argument("--fetch", action="store_true",
                        help="download archives missing from CARGO_HOME; digests stay pinned")
    args = parser.parse_args()
    home = Path(os.environ.get("CARGO_HOME", str(Path.home() / ".cargo"))).resolve()
    output = args.output.resolve()
    try:
        counts = prepare(json.loads(INVENTORY.read_text()), home, output,
                         download if args.fetch else None)
    except (OSError, ValueError, tarfile.TarError) as error:
        print(f"notice crate cache REFUSED: {error}", file=sys.stderr)
        return 1
    print(f"NOTICE_CRATE_CACHE cached={counts['cached']} downloaded={counts['downloaded']} at {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
