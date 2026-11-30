#!/usr/bin/env python3
"""Download a signed Ubuntu 22.04 glibc sysroot from archive.ubuntu.com.

Chain: Ubuntu archive keyring -> gpgv(InRelease) -> Packages.xz -> .deb.
Prints one FETCH/GPGV/DEB line per artifact for the coordination log.

``--from-cache DIR`` takes InRelease, Packages.xz and the .debs from an
earlier destination's ``indexes/`` and ``debs/`` instead of the network
(CACHE lines). Only the transport changes: the keyring pin, gpgv signer,
InRelease identity and 30-day freshness, the signed index hashes and the
locked .deb hashes are checked exactly as for a download.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import lzma
from pathlib import Path
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from lib import portable_glibc_sysroot as glibc  # noqa: E402


def fetch(url: str, dest: Path, timeout: int, source: Path | None = None) -> dict:
    """Download ``url`` to ``dest``, or copy the cached ``source`` for it."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if source is None:
        subprocess.run(
            [
                "curl", "-fsS", "--proto", "=https", "--tlsv1.2",
                "--retry", "2", "--max-time", str(timeout),
                "-o", str(dest), url,
            ],
            check=True,
            timeout=timeout + 30,
        )
    else:
        if source.is_symlink() or not source.is_file():
            raise ValueError(f"cached artifact is missing: {source}")
        if dest.exists() and dest.resolve() == source.resolve():
            raise ValueError(f"cache and destination are the same file: {source}")
        shutil.copyfile(source, dest)
    payload = dest.read_bytes()
    info = {
        "url": url,
        "bytes": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
    }
    if source is None:
        print(
            f"FETCH url={url} bytes={info['bytes']} sha256={info['sha256']}",
            flush=True,
        )
    else:
        info["cache"] = str(source)
        print(
            f"CACHE url={url} source={source} bytes={info['bytes']} sha256={info['sha256']}",
            flush=True,
        )
    return info


def cached(cache: Path | None, *parts: str) -> Path | None:
    return None if cache is None else cache.joinpath(*parts)


def deb_url(archive: str, filename: str) -> str:
    parts = filename.split("/")
    if (archive not in glibc.UBUNTU_ARCHIVES.values() or not filename
            or filename.startswith("/") or ".." in parts):
        raise ValueError(f"refusing package filename {filename!r}")
    return archive + "/" + filename


def load_suite(dest: Path, suite: str, arch: str, keyring: Path, archive: str,
               signer: str, cache: Path | None = None) -> tuple[list[dict], dict]:
    suite_dir = dest / "indexes" / suite
    url = f"{archive}/dists/{suite}/InRelease"
    info = fetch(url, suite_dir / "InRelease", 60,
                 cached(cache, "indexes", suite, "InRelease"))
    signed = suite_dir / "InRelease.signed"
    detail = glibc.gpgv_verify(suite_dir / "InRelease", keyring, signed)
    primaries = glibc.require_reviewed_signer(detail, signer)
    good = [line for line in detail if "Good signature" in line]
    if not good:
        raise RuntimeError(f"gpgv accepted {suite} without a Good signature line")
    info["gpgv"] = good
    info["signer"] = primaries[0]
    print(
        f"GPGV url={url} result=good signer={primaries[0]} detail={good[0]}",
        flush=True,
    )
    fields = next(glibc.parse_stanzas(signed.read_text()))
    glibc.assert_release_identity(fields, suite)
    glibc.assert_not_expired(fields, suite)
    index = f"main/binary-{arch}/Packages.xz"
    sha, size = glibc.index_entry(fields.get("SHA256", ""), index)
    index_url = f"{archive}/dists/{suite}/{index}"
    index_info = fetch(index_url, suite_dir / "Packages.xz", 180,
                       cached(cache, "indexes", suite, "Packages.xz"))
    glibc.require_bytes(
        (suite_dir / "Packages.xz").read_bytes(),
        sha256=sha,
        size=size,
        label=f"{suite} {index}",
    )
    print(
        f"INDEX suite={suite} url={index_url} bytes={size} sha256={sha} inrelease_sha256=match",
        flush=True,
    )
    body = lzma.decompress((suite_dir / "Packages.xz").read_bytes()).decode()
    records = []
    for row in glibc.parse_stanzas(body):
        if row.get("Package") in glibc.PACKAGES and row.get("Architecture") == arch:
            annotated = dict(row)
            annotated["_suite"] = suite
            records.append(annotated)
    info["index"] = index_info
    info["matches"] = sorted(f"{row['Package']}={row['Version']}" for row in records)
    return records, info


def prepare(dest: Path, arch: str, keyring: Path, cache: Path | None = None) -> dict:
    if not keyring.is_file():
        raise ValueError(f"archive keyring is missing: {keyring}")
    if cache is not None:
        if not cache.is_dir():
            raise ValueError(f"cache directory is missing: {cache}")
        if dest.exists() and cache.resolve() == dest.resolve():
            raise ValueError("--from-cache must be an earlier destination, not --dest")
    tools = ("gpgv", "dpkg-deb", "dpkg") if cache is not None else ("curl", "gpgv", "dpkg-deb", "dpkg")
    for tool in tools:
        if subprocess.run(["bash", "-c", f"command -v {tool}"], capture_output=True).returncode != 0:
            raise ValueError(f"{tool} is required")
    lock = glibc.load_lock()
    arch_lock = lock["packages"][arch]
    archive = arch_lock["archive"]
    dest.mkdir(parents=True, exist_ok=True)
    key_bytes = keyring.read_bytes()
    key_sha = glibc.require_keyring_bytes(key_bytes, lock)
    print(
        f"KEYRING path={keyring} bytes={len(key_bytes)} sha256={key_sha}",
        flush=True,
    )
    records: list[dict] = []
    suites = {}
    for suite in sorted({pin["suite"] for pin in arch_lock["packages"].values()}):
        found, info = load_suite(dest, suite, arch, keyring, archive, lock["signer"]["primary"],
                                 cache)
        records.extend(found)
        suites[suite] = info
    chosen = glibc.select_locked_versions(records, arch, arch_lock["packages"])
    deb_dir = dest / "debs"
    deb_info = {}
    for name in glibc.PACKAGES:
        row = chosen[name]
        url = deb_url(archive, row["Filename"])
        path = deb_dir / Path(row["Filename"]).name
        info = fetch(url, path, 300, cached(cache, "debs", path.name))
        glibc.require_bytes(
            path.read_bytes(),
            sha256=row["SHA256"],
            size=int(row["Size"]),
            label=name,
        )
        info.update({
            "version": row["Version"],
            "suite": row["_suite"],
            "packages_sha256": "match",
            "filename": row["Filename"],
        })
        deb_info[name] = info
        print(
            "DEB name={name} version={version} suite={suite} url={url} "
            "bytes={bytes} sha256={sha} packages_sha256=match".format(
                name=name,
                version=row["Version"],
                suite=row["_suite"],
                url=url,
                bytes=info["bytes"],
                sha=info["sha256"],
            ),
            flush=True,
        )
    sysroot = dest / "sysroot"
    if sysroot.exists():
        shutil.rmtree(sysroot)
    sysroot.mkdir()
    for name in glibc.PACKAGES:
        deb = deb_dir / Path(chosen[name]["Filename"]).name
        subprocess.run(["dpkg-deb", "-x", str(deb), str(sysroot)], check=True)
    relinked = glibc.relativize_sysroot_symlinks(sysroot)
    for row in relinked:
        print(f"RELINK path={row['path']} was={row['was']} now={row['now']}", flush=True)
    glibc.require_contained_links(sysroot)
    changed = glibc.rewrite_sysroot_scripts(sysroot)
    libc_so = sysroot / "usr/lib" / glibc.multiarch(arch) / "libc.so"
    libc_shared = sysroot / "lib" / glibc.multiarch(arch) / "libc.so.6"
    if not libc_so.is_file() or libc_so.is_symlink():
        raise ValueError(f"missing linker script {libc_so}")
    if not libc_shared.exists():
        raise ValueError(f"missing shared libc {libc_shared}")
    marker = sysroot / "aegis-portable-glibc.txt"
    versions = {name: chosen[name]["Version"] for name in glibc.PACKAGES}
    lines = [
        f"baseline={glibc.BASELINE}",
        f"arch={arch}",
        "origin=Ubuntu",
        "codename=jammy",
        f"multiarch={glibc.multiarch(arch)}",
        f"interpreter={glibc.dynamic_linker(arch)}",
        f"compiler={glibc.compiler_path(arch)}",
    ]
    for name in glibc.PACKAGES:
        lines.append(f"{name}={versions[name]}")
    marker.write_text("\n".join(lines) + "\n")
    manifest = {
        "baseline": glibc.BASELINE,
        "arch": arch,
        "archive": archive,
        "transport": "archive" if cache is None else f"cache:{cache}",
        "keyring": {"path": str(keyring), "bytes": len(key_bytes), "sha256": key_sha},
        "signer": {"primary": lock["signer"]["primary"]},
        "suites": suites,
        "debs": deb_info,
        "rewritten_linker_scripts": [str(path.relative_to(sysroot)) for path in changed],
        "relativized_symlinks": relinked,
        "sysroot": str(sysroot),
        "tree": glibc.sysroot_tree_manifest(sysroot),
    }
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    print(
        "SYSROOT path={path} baseline={baseline} arch={arch} libc6={libc} "
        "libc6-dev={dev} linux-libc-dev={linux}".format(
            path=sysroot,
            baseline=glibc.BASELINE,
            arch=arch,
            libc=versions["libc6"],
            dev=versions["libc6-dev"],
            linux=versions["linux-libc-dev"],
        ),
        flush=True,
    )
    return manifest


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=("amd64", "arm64"), default="amd64")
    parser.add_argument("--dest", type=Path, required=True)
    parser.add_argument("--keyring", type=Path, required=True)
    parser.add_argument("--from-cache", type=Path,
                        help="earlier destination whose indexes/ and debs/ replace the download")
    args = parser.parse_args(argv)
    try:
        prepare(args.dest, args.arch, args.keyring, args.from_cache)
    except (ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"portable glibc sysroot: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
