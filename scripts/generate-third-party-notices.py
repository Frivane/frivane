#!/usr/bin/env python3
"""Generate the Cargo notice superset from pinned, reviewed offline scopes.

The output is source material for package builds. It is never a release SBOM:
the Rust tree includes build dependencies, and native/system libraries need
their separate artifact inventory.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit
import runpy
import re
import stat
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
EXTENSION = ROOT / "tools/macos/aegis-network-extension/Cargo.toml"
LOCKS = (ROOT / "Cargo.lock", ROOT / "tools/macos/aegis-network-extension/Cargo.lock")
SUPPLEMENTS = ROOT / "scripts/third-party-notice-supplements.json"
SUPPLEMENT_SCHEMA = "aegis-third-party-notice-supplements-v1"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
CLIENT_FEATURES = "raw-socket,chrome-like-tls,chrome-like-quic"
MAC_FEATURES = "chrome-like-tls,chrome-like-quic"
WINDOWS_GNU_FEATURES = "chrome-like-tls,chrome-like-quic,webrtc-carrier"
LICENSE_NAMES = ("LICENSE", "LICENCE", "COPYING", "NOTICE")
# Root directories that hold license texts, e.g. REUSE `LICENSES/` or
# `LICENSE-THIRD-PARTY/`. Other directories whose names merely contain a
# license word are not license material.
LICENSE_DIRECTORY = re.compile(
    r"LICEN[CS]ES?|LICEN[CS]E[-_]THIRD[-_]PARTY|THIRD[-_]PARTY[-_]LICEN[CS]ES|COPYING|NOTICES?")
CRATE_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
CRATE_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]{0,64}")
SHA256 = re.compile(r"[0-9a-f]{64}")
GIT_SHA1 = re.compile(r"[0-9a-f]{40}")
SCOPE_INVENTORY = ROOT / "packaging/notices/scope-inventory.json"
_CACHE_CHECK = None
_spec = importlib.util.spec_from_file_location('reviewed_legal', ROOT / 'scripts/lib/reviewed_legal.py')
REVIEWED_LEGAL = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(REVIEWED_LEGAL)


def cargo(*args: str) -> str:
    return subprocess.check_output(["cargo", *args], cwd=ROOT, text=True, timeout=180)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def license_sources(directory: Path, explicit: str | None) -> list[tuple[str, bytes]]:
    try:
        result = _held_license_sources(directory, explicit)[0]
        if _CACHE_CHECK is not None:
            _CACHE_CHECK(directory, dict(result))
        return result
    except (OSError, ValueError):
        raise ValueError("unsafe upstream license source") from None


def package_sources(directory: Path, relatives: tuple[str, ...]) -> dict[str, bytes]:
    """Read named in-package files under the same held confinement."""
    try:
        result = _held_license_sources(directory, None, relatives, scan=False)[1]
        if _CACHE_CHECK is not None:
            _CACHE_CHECK(directory, result)
        return result
    except (OSError, ValueError):
        raise ValueError("unsafe upstream package source") from None


def _held_license_sources(directory: Path, explicit: str | None,
                          extra: tuple[str, ...] = (), scan: bool = True
                          ) -> tuple[list[tuple[str, bytes]], dict[str, bytes]]:
    """Read only bounded regular license files from one held package tree.

    Absolute Cargo license paths are allowed only within this package. Keep
    every directory edge and leaf bound to its opened FD through the final
    recheck; aliases and external hardlinks never become notice contents.
    Regular files directly inside a license-named root directory are license
    files too. `extra` names further in-package files (supplement inputs);
    they are returned separately and never count as license files.
    """
    def require(ok: bool) -> None:
        if not ok:
            raise ValueError("unsafe upstream license source")

    def identity(s):
        return s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid

    def generation(s):
        return (*identity(s), s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    with ExitStack() as stack:
        edges = []
        def child(parent, name):
            fd = os.open(name, flags, dir_fd=parent)
            stack.callback(os.close, fd)
            edges.append((parent, name, fd, identity(os.fstat(fd))))
            return fd

        require(directory.is_absolute() and '..' not in directory.parts)
        anchor = os.open('/', flags); stack.callback(os.close, anchor)
        for part in directory.parts[1:]:
            anchor = child(anchor, part)
        package_before = generation(os.fstat(anchor))
        require(not package_before[2] & 0o022)
        names = os.listdir(anchor); require(len(names) <= 65536)
        selected = []
        displays = {}
        for name in sorted(names) if scan else ():
            if not any(word in name.upper() for word in LICENSE_NAMES):
                continue
            info = os.stat(name, dir_fd=anchor, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                if not LICENSE_DIRECTORY.fullmatch(name.upper()):
                    continue
                folder = child(anchor, name)
                require(not os.fstat(folder).st_mode & 0o022)
                entries = os.listdir(folder); require(len(entries) <= 64)
                for entry in sorted(entries):
                    detail = os.stat(entry, dir_fd=folder, follow_symlinks=False)
                    if stat.S_ISDIR(detail.st_mode):
                        continue
                    require(stat.S_ISREG(detail.st_mode))
                    selected.append((name, entry)); displays[(name, entry)] = f"{name}/{entry}"
                continue
            require(stat.S_ISREG(info.st_mode))
            selected.append((name,))
        if explicit is not None:
            require(type(explicit) is str and bool(explicit))
            path = Path(explicit)
            if path.is_absolute():
                path = path.relative_to(directory)
            parts = path.parts
            require(0 < len(parts) <= 16 and all(part not in ('', '.', '..') for part in parts))
            if parts not in selected:
                selected.append(parts)
        licensed = len(selected)
        for relative in extra:
            require(type(relative) is str and bool(relative))
            parts = PurePosixPath(relative).parts
            require(0 < len(parts) <= 16 and not relative.startswith('/') and
                    all(part not in ('', '.', '..') for part in parts) and
                    parts not in selected)
            selected.append(parts); displays[parts] = relative
        results = []
        leaves = []
        for parts in selected:
            parent = anchor
            for part in parts[:-1]:
                parent = child(parent, part)
                require(not os.fstat(parent).st_mode & 0o022)
            fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                         dir_fd=parent)
            stack.callback(os.close, fd)
            before = os.fstat(fd)
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
                    not before.st_mode & 0o022 and 0 < before.st_size <= 200_000)
            data = bytearray()
            while len(data) <= 200_000:
                raw = os.read(fd, min(65536, 200_001 - len(data)))
                if not raw:
                    break
                data.extend(raw)
            require(len(data) == before.st_size and generation(os.fstat(fd)) == generation(before))
            data = bytes(data); data.decode('utf-8')
            leaves.append((parent, parts[-1], fd, generation(before)))
            results.append((displays.get(parts, parts[-1]), data))
        require(generation(os.fstat(anchor)) == package_before)
        for parent, name, fd, expected in leaves:
            require(generation(os.fstat(fd)) == expected and
                    generation(os.stat(name, dir_fd=parent, follow_symlinks=False)) == expected)
        for parent, name, fd, expected in edges:
            require(identity(os.fstat(fd)) == expected and
                    identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) == expected)
        return results[:licensed], dict(results[licensed:])


def lock_identities() -> set[tuple[str, str, str]]:
    found = set()
    for lock in LOCKS:
        for package in tomllib.loads(lock.read_text())["package"]:
            if package.get("source"):
                found.add((package["name"], package["version"], package["source"]))
    return found


# Standard texts supplied for a package that declares exactly this license and
# publishes no license file: the declared license and its unmodified text.
CANONICAL_TEXTS = {
    "canonical-apache-2.0": ("Apache-2.0", "LICENSE-APACHE"),
    "canonical-mpl-2.0": ("MPL-2.0", "packaging/licenses/mpl/MPL-2.0.txt"),
}


def load_supplements(path: Path | None = None) -> dict[tuple[str, str, str], dict]:
    """Reviewed attribution sources for packages published without a license file."""
    document = json.loads((path or SUPPLEMENTS).read_text())
    if document.get("schema") != SUPPLEMENT_SCHEMA or not isinstance(document.get("packages"), list):
        raise RuntimeError("unknown third-party notice supplement schema")
    index = {}
    for item in document["packages"]:
        key = (item.get("name"), item.get("version"), item.get("source"))
        note = item.get("note", "")
        if (not isinstance(key[0], str) or not CRATE_NAME.fullmatch(key[0]) or
                not isinstance(key[1], str) or not CRATE_VERSION.fullmatch(key[1]) or
                not isinstance(key[2], str) or key in index or
                item.get("kind") not in ("vcs-root-crate", "attribution-excerpts", "absent", *CANONICAL_TEXTS, "reviewed-upstream-license") or
                not isinstance(note, str) or len(note) > 400 or re.search(r"[|\r\n]", note)):
            raise RuntimeError(f"invalid third-party notice supplement: {key}")
        index[key] = item
    return index


def vcs_identity(directory: Path) -> tuple[str, str, bool]:
    """Git commit, path and dirty flag Cargo recorded when publishing the package."""
    raw = package_sources(directory, (".cargo_vcs_info.json",))[".cargo_vcs_info.json"]
    info = json.loads(raw)
    git = info.get("git") if isinstance(info, dict) else None
    sha = git.get("sha1") if isinstance(git, dict) else None
    path = info.get("path_in_vcs") if isinstance(info, dict) else None
    dirty = git.get("dirty", False) if isinstance(git, dict) else None
    if (not isinstance(sha, str) or not GIT_SHA1.fullmatch(sha) or not isinstance(path, str) or
            re.search(r"[|\r\n]", path) or dirty not in (True, False)):
        raise RuntimeError(f"invalid .cargo_vcs_info.json: {directory.name}")
    return sha, path, dirty


def excerpt_texts(key: tuple[str, str, str], directory: Path, item: dict
                  ) -> tuple[list[str], list[tuple[str, bytes, str]]]:
    """Exact byte ranges of the package itself, each pinned by SHA-256."""
    name, version, _ = key
    excerpts, texts = item.get("excerpts"), []
    if not isinstance(excerpts, list) or not excerpts:
        raise RuntimeError(f"invalid attribution supplement: {key}")
    for excerpt in excerpts:
        if (not isinstance(excerpt, dict) or set(excerpt) != {"path", "lines", "sha256"} or
                not isinstance(excerpt["path"], str) or re.search(r"[|,@\r\n]", excerpt["path"]) or
                not isinstance(excerpt["lines"], list) or len(excerpt["lines"]) != 2 or
                not all(type(value) is int for value in excerpt["lines"]) or
                not isinstance(excerpt["sha256"], str) or not SHA256.fullmatch(excerpt["sha256"])):
            raise RuntimeError(f"invalid attribution excerpt: {key}")
    sources = package_sources(directory, tuple(sorted({row["path"] for row in excerpts})))
    refs = []
    for excerpt in excerpts:
        first, last = excerpt["lines"]
        lines = sources[excerpt["path"]].splitlines(keepends=True)
        if not 1 <= first <= last <= len(lines):
            raise RuntimeError(f"attribution excerpt is outside its file: {key}")
        chunk = b"".join(lines[first - 1:last])
        if hashlib.sha256(chunk).hexdigest() != excerpt["sha256"]:
            raise RuntimeError(f"attribution excerpt bytes differ from the supplement: {key}")
        span = f"{excerpt['path']}:{first}-{last}"
        texts.append((excerpt["sha256"], chunk,
                      f"{name} {version} {span} attribution excerpt (package has no license file)"))
        refs.append(f"{span}@{excerpt['sha256'][:16]}")
    return refs, texts


def supplement_texts(key: tuple[str, str, str], directory: Path, item: dict,
                     identities: set[tuple[str, str, str]]
                     ) -> tuple[str, list[tuple[str, bytes, str]]]:
    """Verify one reviewed supplement against held package bytes.

    In-package excerpts and same-VCS workspace licenses are exact byte inputs.
    Reviewed upstream statements may carry explicitly labelled standard text
    and historical attribution; none invents a current copyright.
    """
    name, version, origin = key
    kind = item["kind"]
    texts = []
    if kind == "reviewed-upstream-license":
        files = item.get("files")
        commit, spdx, url = item.get("vcs_sha1"), item.get("spdx"), item.get("source_url")
        if (origin != REGISTRY or not isinstance(commit, str) or not GIT_SHA1.fullmatch(commit)
                or not isinstance(spdx, str) or not isinstance(url, str) or len(url) > 2048 or re.search(r'[|\r\n]', url)
                or not isinstance(files, dict) or not 1 <= len(files) <= 16):
            raise RuntimeError('invalid reviewed upstream license supplement')
        if set(item) - {'name', 'version', 'source', 'kind', 'note', 'files', 'vcs_sha1', 'spdx', 'source_url', 'excerpts'}:
            raise RuntimeError('unknown upstream license supplement fields')
        locator = urlsplit(url)
        if locator.scheme != 'https' or not locator.netloc or locator.username or locator.password or locator.query or locator.fragment:
            raise RuntimeError('upstream license locator must be public HTTPS without credentials/query')
        for relative, sha in files.items():
            if (not isinstance(relative, str) or not relative.startswith('packaging/licenses/')
                    or not isinstance(sha, str) or not SHA256.fullmatch(sha)):
                raise RuntimeError('unsafe upstream license text path or digest')
        package = tomllib.loads(package_sources(directory, ('Cargo.toml',))['Cargo.toml'].decode())['package']
        if package.get('license') != spdx or vcs_identity(directory)[::2] != (commit, False):
            raise RuntimeError('reviewed upstream license differs from package license/VCS')
        actual = _held_license_sources(ROOT, None, tuple(sorted(files)), scan=False)[1]
        for relative, data in actual.items():
            sha = hashlib.sha256(data).hexdigest()
            if files[relative] != sha:
                raise RuntimeError('reviewed upstream license text hash differs')
            texts.append((sha, data, f'{name} {version} reviewed supplement (package VCS {commit}); {relative}'))
        status = f'no license file in package; reviewed upstream VCS {commit} license at {url}'
        if 'excerpts' in item:
            refs, own = excerpt_texts(key, directory, item)
            status += f"; attribution excerpts {','.join(refs)}"
            texts += own
        return status, texts
    if kind in CANONICAL_TEXTS:
        # An explicit standard text, not a MIT/BSD copyright reconstruction.
        license_id, relative = CANONICAL_TEXTS[kind]
        package = tomllib.loads(package_sources(directory, ("Cargo.toml",))["Cargo.toml"].decode())["package"]
        data = (ROOT / relative).read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        # A dual-licensed package may select this text, repeating the exact declared expression.
        declared, selected_from = package.get("license"), item.get("selected_from")
        chosen = (declared == license_id if selected_from is None else
                  declared == selected_from and isinstance(declared, str) and
                  license_id in re.split(r"\s*/\s*|\s+OR\s+", declared))
        if (not chosen or item.get("sha256") != sha
                or set(item) - {"name", "version", "source", "kind", "note", "sha256", "selected_from"}):
            raise RuntimeError(f"canonical {license_id} supplement does not match its declared license")
        chose = "" if selected_from is None else f"{license_id} selected from {declared}; "
        return f"no license file in package; {chose}standard {license_id} text supplied alongside", [
            (sha, data, f"{license_id} standard text ({relative})")]
    if kind == "vcs-root-crate":
        root, sha1, files = item.get("root_crate"), item.get("vcs_sha1"), item.get("files")
        if (origin != REGISTRY or not isinstance(root, dict) or set(root) != {"name", "version"} or
                not isinstance(sha1, str) or not GIT_SHA1.fullmatch(sha1) or
                not isinstance(files, dict) or not files or "excerpts" in item):
            raise RuntimeError(f"invalid workspace-root supplement: {key}")
        root_key = (root["name"], root["version"], REGISTRY)
        if (not isinstance(root_key[0], str) or not CRATE_NAME.fullmatch(root_key[0]) or
                not isinstance(root_key[1], str) or not CRATE_VERSION.fullmatch(root_key[1]) or
                root_key not in identities):
            raise RuntimeError(f"workspace-root crate is not a locked registry package: {key}")
        if vcs_identity(directory)[::2] != (sha1, False):
            raise RuntimeError(f"package VCS commit differs from its supplement: {key}")
        root_directory = directory.parent / f"{root_key[0]}-{root_key[1]}"
        if vcs_identity(root_directory) != (sha1, "", False):
            raise RuntimeError(f"supplement root crate is not the clean workspace root: {key}")
        found = {}
        for file_name, data in license_sources(root_directory, None):
            sha = hashlib.sha256(data).hexdigest()
            found[file_name] = sha
            texts.append((sha, data, f"{root_key[0]} {root_key[1]} {file_name}"))
        if found != files:
            raise RuntimeError(f"workspace-root license bytes differ from the supplement: {key}")
        refs = ",".join(f"{file_name}@{sha[:16]}" for file_name, sha in sorted(found.items()))
        return (f"no license file in package; workspace-root crate {root_key[0]} {root_key[1]} "
                f"at VCS {sha1[:12]}: {refs}"), texts
    if kind == "attribution-excerpts":
        if "files" in item or "root_crate" in item:
            raise RuntimeError(f"invalid attribution supplement: {key}")
        refs, texts = excerpt_texts(key, directory, item)
        return f"no license file in package; attribution excerpts {','.join(refs)}", texts
    if any(field in item for field in ("excerpts", "files", "root_crate", "vcs_sha1")):
        raise RuntimeError(f"invalid absent-text supplement: {key}")
    return "no license file in package; no license or attribution text in package", texts


def normal_build_metadata_packages(metadata: dict, package: str) -> list[dict]:
    """Keep the resolved normal/build graph, including unified feature edges.

    Cargo metadata may conservatively unify features with development users.
    Retaining those reachable packages is safe for a notice superset; direct
    development-only edges are excluded. Missing graph nodes always refuse.
    """
    packages = {item['id']: item for item in metadata['packages']}
    nodes = {item['id']: item for item in metadata['resolve']['nodes']}
    if (len(packages) != len(metadata['packages']) or
            len(nodes) != len(metadata['resolve']['nodes'])):
        raise RuntimeError('duplicate Cargo metadata identity')
    roots = [identifier for identifier in metadata['workspace_members']
             if packages[identifier]['name'] == package]
    if len(roots) != 1:
        raise RuntimeError('Cargo metadata root is not unique')
    queue = roots.copy()
    seen = set()
    while queue:
        identifier = queue.pop()
        if identifier in seen:
            continue
        if identifier not in packages or identifier not in nodes:
            raise RuntimeError('Cargo metadata package or resolve node missing')
        seen.add(identifier)
        for dependency in nodes[identifier]['deps']:
            kinds = dependency['dep_kinds']
            if not kinds or any(item['kind'] not in (None, 'normal', 'build', 'dev')
                                for item in kinds):
                raise RuntimeError('Cargo metadata dependency kind is unknown')
            if any(item['kind'] != 'dev' for item in kinds):
                queue.append(dependency['pkg'])
    return [packages[identifier] for identifier in sorted(seen)]


def proven_host_build_dependency(metadata: dict, root: str, name: str, version: str) -> bool:
    """True when `name` `version` is reached from `root` only across a build edge.

    `cargo tree` on a Linux host names build-dependencies of that host even
    for a Darwin `--target`. `cargo metadata --filter-platform` omits them.
    A package with any path that never crosses a build edge is not that case.
    """
    packages = {item['id']: item for item in metadata['packages']}
    nodes = {item['id']: item for item in metadata['resolve']['nodes']}
    if (len(packages) != len(metadata['packages']) or
            len(nodes) != len(metadata['resolve']['nodes'])):
        raise RuntimeError('duplicate Cargo metadata identity')
    matches = [identifier for identifier, item in packages.items()
               if item['name'] == name and item['version'] == version]
    if len(matches) != 1:
        return False
    roots = [identifier for identifier in metadata['workspace_members']
             if packages[identifier]['name'] == root]
    if len(roots) != 1:
        raise RuntimeError('Cargo metadata root is not unique')
    target = matches[0]
    seen: set[tuple[str, bool]] = set()
    queue = [(roots[0], False)]
    reached_through_build = False
    reached_without_build = False
    while queue:
        identifier, through_build = queue.pop()
        if (identifier, through_build) in seen:
            continue
        seen.add((identifier, through_build))
        if identifier == target:
            if through_build:
                reached_through_build = True
            else:
                reached_without_build = True
            continue
        node = nodes.get(identifier)
        if node is None:
            raise RuntimeError('Cargo metadata package or resolve node missing')
        for dependency in node['deps']:
            kinds = dependency['dep_kinds']
            if not kinds or any(item['kind'] not in (None, 'normal', 'build', 'dev')
                                for item in kinds):
                raise RuntimeError('Cargo metadata dependency kind is unknown')
            build = any(item['kind'] == 'build' for item in kinds)
            other = any(item['kind'] != 'build' for item in kinds)
            if other:
                queue.append((dependency['pkg'], through_build))
            if build:
                queue.append((dependency['pkg'], True))
    return reached_through_build and not reached_without_build


def add_scope(
    entries: dict[tuple[str, str, str], dict],
    scope: str,
    manifest: Path,
    target: str,
    package: str,
    features: str,
    metadata_superset: bool = False,
    host_cache: dict | None = None,
) -> None:
    shared = ["--manifest-path", str(manifest), "--locked", "--offline"]
    feature_arg = ["--features", features] if features else []
    metadata = json.loads(cargo("metadata", "--format-version", "1", *shared,
                                "--filter-platform", target, *feature_arg))
    cache = host_cache if host_cache is not None else {}
    cache_key = (str(manifest), features)
    if cache_key not in cache:
        cache[cache_key] = json.loads(cargo(
            "metadata", "--format-version", "1", *shared, *feature_arg))
    host = cache[cache_key]
    by_name_version = {}
    for item in metadata["packages"]:
        key = (item["name"], item["version"])
        if key in by_name_version and by_name_version[key]["id"] != item["id"]:
            raise RuntimeError(f"ambiguous crate identity: {key}")
        by_name_version[key] = item
    tree = cargo("tree", *shared, "-p", package, "--target", target,
                 "-e", "normal,build", "--prefix", "none", "-f", "{p}",
                 *feature_arg)
    selected = []
    for line in tree.splitlines():
        match = re.match(r"^(\S+) v(\S+)", line)
        if not match:
            continue
        # `cargo tree` resolves build-dependencies for the host. On Linux that
        # names linux-raw-sys 0.4.15 (bindgen → which → rustix) even when
        # `--target` is Darwin. `cargo metadata --filter-platform` omits that
        # host edge. Skip the line only when the unfiltered host graph proves
        # the package is reached solely across a build edge. Any other miss
        # is an incomplete inventory.
        name, version = match.groups()
        item = by_name_version.get((name, version))
        if item is None:
            if not proven_host_build_dependency(host, package, name, version):
                raise RuntimeError(
                    f"cargo tree package is not a proven host build-dependency: {name} {version}")
            continue
        selected.append(item)
    if metadata_superset:
        selected.extend(normal_build_metadata_packages(metadata, package))
    for item in selected:
        path = Path(item["manifest_path"])
        # The extension's independent workspace lists Aegis path crates as
        # non-members. Only vendor paths under third_party are third-party.
        if item["id"] in metadata["workspace_members"]:
            continue
        if item["source"] is None:
            relative = path.relative_to(ROOT)
            if relative.parts[0] != "third_party":
                continue
            origin = "/".join(relative.parts[:2])
        else:
            origin = item["source"]
        key = (item["name"], item["version"], origin)
        if key not in entries:
            if not item.get("license") and not item.get("license_file"):
                raise RuntimeError(f"missing license metadata: {key}")
            entries[key] = {"package": item, "scopes": set()}
        entries[key]["scopes"].add(scope)


def collect_scope_entries(*, private_linux_sfu: bool = False) -> dict:
    entries: dict[tuple[str, str, str], dict] = {}
    host_cache: dict = {}
    for arch, target in (("arm64", "aarch64-unknown-linux-gnu"),
                         ("x64", "x86_64-unknown-linux-gnu")):
        add_scope(entries, f"linux-{arch}-client", ROOT / "Cargo.toml", target,
                  "aegis-client", CLIENT_FEATURES, host_cache=host_cache)
        add_scope(entries, f"linux-{arch}-server", ROOT / "Cargo.toml", target,
                  "aegis-server", "", host_cache=host_cache)
        if private_linux_sfu:
            # Diagnostic VP8 bundle only. The canonical release notice and
            # package feature sets remain unchanged until D6 acceptance.
            add_scope(entries, f"linux-{arch}-client", ROOT / "Cargo.toml", target,
                      "aegis-client", CLIENT_FEATURES + ",sfu-media-vp8",
                      metadata_superset=True, host_cache=host_cache)
            add_scope(entries, f"linux-{arch}-server", ROOT / "Cargo.toml", target,
                      "aegis-server", "sfu-media-vp8",
                      metadata_superset=True, host_cache=host_cache)
        add_scope(entries, f"linux-{arch}-provision", ROOT / "Cargo.toml", target,
                  "aegis-provision", "", host_cache=host_cache)
        add_scope(entries, f"linux-{arch}-desktop", ROOT / "Cargo.toml", target,
                  "aegis-desktop", "", host_cache=host_cache)
        for suffix, package, features in (("measure", "aegis-measure", ""),
                                          ("transport-lab", "aegis-transport-lab", ""),
                                          ("geneva-bridge", "aegis-geneva", "aegis-geneva/live-linux")):
            add_scope(entries, f"linux-{arch}-{suffix}", ROOT / "Cargo.toml", target,
                      package, features, host_cache=host_cache)
        # Client DEB ships this bin from aegis-boot-policy with no Cargo features.
        add_scope(entries, f"linux-{arch}-debian13", ROOT / "Cargo.toml", target,
                  "aegis-boot-policy", "", host_cache=host_cache)
        # Client RPM ships alma-carrier from aegis-rpm-policy, x86_64 only.
        if arch == "x64":
            add_scope(entries, "linux-x64-alma98", ROOT / "Cargo.toml", target,
                      "aegis-rpm-policy", "", host_cache=host_cache)
    for arch, target in (("arm64", "aarch64-apple-darwin"),
                         ("x64", "x86_64-apple-darwin")):
        add_scope(entries, f"macos-{arch}-client", ROOT / "Cargo.toml", target,
                  "aegis-client", MAC_FEATURES, host_cache=host_cache)
        add_scope(entries, f"macos-{arch}-provision", ROOT / "Cargo.toml", target,
                  "aegis-provision", "", host_cache=host_cache)
        add_scope(entries, f"macos-{arch}-extension", EXTENSION, target,
                  "aegis-network-extension", "apple", host_cache=host_cache)
        add_scope(entries, f"macos-{arch}-extension-vp8", EXTENSION, target,
                  "aegis-network-extension", "apple,sfu-media-vp8",
                  metadata_superset=True, host_cache=host_cache)
        add_scope(entries, f"macos-{arch}-extension-vp8-quic", EXTENSION, target,
                  "aegis-network-extension", "apple,sfu-media-vp8,enrolled-quic",
                  metadata_superset=True, host_cache=host_cache)

    for arch, target in (("x64", "x86_64-pc-windows-msvc"),
                         ("arm64", "aarch64-pc-windows-msvc")):
        add_scope(entries, f"windows-{arch}-client", ROOT / "Cargo.toml", target,
                  "aegis-client", MAC_FEATURES, host_cache=host_cache)
        add_scope(entries, f"windows-{arch}-winctl", ROOT / "Cargo.toml", target,
                  "aegis-winctl", "", host_cache=host_cache)
    # The shipped x64 kit: GNU target with the WebRTC carrier (tools/windows/gnu-kit).
    add_scope(entries, "windows-x64-gnu-client", ROOT / "Cargo.toml", "x86_64-pc-windows-gnu",
              "aegis-client", WINDOWS_GNU_FEATURES, host_cache=host_cache)
    add_scope(entries, "windows-x64-gnu-winctl", ROOT / "Cargo.toml", "x86_64-pc-windows-gnu",
              "aegis-winctl", "", host_cache=host_cache)
    # No fictional chrome feature on the RC's JNI stub. The pinned ledger
    # separately retains the real mobile branch's Android chrome graph.
    android = ROOT / "aegis-android-jni/Cargo.toml"
    if android.is_file() and "chrome" in tomllib.loads(android.read_text()).get("features", {}):
        add_scope(entries, "android-arm64-jni-chrome", ROOT / "Cargo.toml",
                  "aarch64-linux-android", "aegis-android-jni", "aegis-android-jni/chrome",
                  host_cache=host_cache)
    return entries


def _desktop_scope_lines(entries, private_linux_sfu, live_scopes) -> list[str]:
    return [
        "Targets: Linux arm64/x64 client+server+provision+measure+transport-lab+geneva-bridge+debian13; Linux x64 alma98;",
        ("macOS arm64/x64 client+provision+extension; Windows x64/arm64 MSVC client+winctl; Windows x64 GNU client(webrtc)+winctl"
         + ("; Android arm64 JNI chrome." if any('android-arm64-jni-chrome' in e['scopes'] for e in entries.values()) else ".")),
        (("Android chrome scope is the current mobile JNI normal/build graph; identities are pinned in packaging/notices/scope-inventory.json."
          if "chrome" in tomllib.loads((ROOT / "aegis-android-jni/Cargo.toml").read_text()).get("features", {}) else
          "Android chrome scope is the audited f6ac8df1 mobile branch, not the current RC JNI stub.")
         if not (private_linux_sfu or live_scopes) else
         "Live scope discovery covers only features actually present in this workspace; no external Android scope is inferred."),
        ("Scopes are pinned in packaging/notices/scope-inventory.json; changed manifests/locks refuse stale scopes."
         if not (private_linux_sfu or live_scopes) else "Diagnostic live Cargo scope discovery; not the canonical pinned inventory."),
    ]


def android_receipt_entries(metadata_path=None, tree_path=None) -> dict:
    loader = runpy.run_path(str(Path(__file__).with_name('android_notice_graph.py')))
    return loader['receipt_entries'](ROOT, digest, metadata_path=metadata_path, tree_path=tree_path)


def render(*, private_linux_sfu: bool = False, live_scopes: bool = False, android: bool = False,
           android_metadata=None, android_tree=None) -> str:
    global _CACHE_CHECK
    scope_document = None
    if android:
        # APK notice: only the pinned Android JNI chrome graph; no Cargo call.
        _CACHE_CHECK = None
        entries = android_receipt_entries(android_metadata, android_tree)
    elif private_linux_sfu or live_scopes:
        _CACHE_CHECK = None
        entries = collect_scope_entries(private_linux_sfu=private_linux_sfu)
    else:
        spec = importlib.util.spec_from_file_location('notice_scope_inventory', ROOT / 'scripts/lib/notice_scope_inventory.py')
        inventory = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(inventory)
        entries, _CACHE_CHECK, scope_document = inventory.load(ROOT, SCOPE_INVENTORY)

    supplements = load_supplements()
    identities = lock_identities()
    license_texts: dict[str, tuple[bytes, str]] = {}
    rows = []
    without = []
    for key, entry in sorted(entries.items()):
        package = entry["package"]
        directory = Path(package["manifest_path"]).parent
        refs = []
        for name, data in license_sources(directory, package.get("license_file")):
            sha = hashlib.sha256(data).hexdigest()
            license_texts.setdefault(sha, (data, f"{key[0]} {key[1]} {name}"))
            refs.append(f"{name}@{sha[:16]}")
        expression = package.get("license") or f"file:{package['license_file']}"
        item = supplements.get(key)
        if refs:
            if item is not None:
                raise RuntimeError(f"notice supplement names a package with license files: {key}")
            column = ",".join(refs)
        else:
            if item is None:
                raise RuntimeError(
                    f"package without an upstream license file lacks a reviewed supplement: {key}")
            column, texts = supplement_texts(key, directory, item, identities)
            for sha, data, description in texts:
                license_texts.setdefault(sha, (data, description))
            # A standard-text supplement claims no commit: a registry package may lack .cargo_vcs_info.json.
            vcs = (vcs_identity(directory) if key[2] == REGISTRY and not (item["kind"] in CANONICAL_TEXTS
                   and not os.path.lexists(directory / ".cargo_vcs_info.json")) else None)
            repository = package.get("repository") or "none"
            if re.search(r"[|\r\n]", repository):
                raise RuntimeError(f"unsafe repository metadata: {key}")
            without.append((key, expression, repository, vcs, item))
        rows.append((key, expression, ",".join(sorted(entry["scopes"])), column))

    kinds = [item["kind"] for *_, item in without]
    lock = digest(ROOT / "Cargo.lock")
    extension_lock = digest(ROOT / "tools/macos/aegis-network-extension/Cargo.lock")
    lines = [
        "AEGIS THIRD-PARTY NOTICES — offline Cargo dependency inventory",
        f"Cargo.lock SHA-256: {lock}",
        *([] if android else [f"macOS extension Cargo.lock SHA-256: {extension_lock}"]),
        *(["Target: aarch64-linux-android, aegis-android-jni feature chrome. Pinned normal/build graph receipt.",
           "Graph provenance and source bindings: android/rust-notice-graph.json; no Cargo invocation during this generation."]
          if android else _desktop_scope_lines(entries, private_linux_sfu, live_scopes)),
    ]
    lines += [
        "Includes normal and build dependencies under the release feature sets;",
        "this is an intentional superset of code linked into each binary.",
        "Optional VP8 scopes retain resolved metadata feature-unification edges too.",
        "The Aegis project MIT/Apache license texts ship separately beside this file.",
        "Vendor paths are listed below. Native/system binaries require separate review.",
        f"Third-party crates: {len(rows)}. Distinct upstream license, notice and attribution "
        f"texts: {len(license_texts)}.",
        f"Packages without an in-package license file: {len(without)} (workspace-root crate "
        f"texts: {kinds.count('vcs-root-crate')}; attribution excerpts only: "
        f"{kinds.count('attribution-excerpts')}; no license or attribution text: "
        f"{kinds.count('absent')}; standard license text: {sum(kind in CANONICAL_TEXTS for kind in kinds)}; "
        f"reviewed upstream VCS texts: {kinds.count('reviewed-upstream-license')}).",
        "",
        "name | version | source | SPDX license expression | scopes | upstream license files",
    ]
    for (name, version, source), expression, scopes, refs in rows:
        lines.append(f"{name} | {version} | {source} | {expression} | {scopes} | {refs}")
    lines += [
        "",
        "PACKAGES PUBLISHED WITHOUT AN IN-PACKAGE LICENSE FILE",
        "Searched in each package: root names containing LICENSE, LICENCE, COPYING or NOTICE,",
        "license-named root directories and the Cargo.toml license-file. None was found.",
        "Texts named for these packages are byte ranges of the package itself or the license",
        "files of the workspace-root crate crates.io published from the same clean VCS commit",
        "(.cargo_vcs_info.json), each pinned by SHA-256 in",
        "scripts/third-party-notice-supplements.json. Reviewed upstream statements and explicitly",
        "labelled standard MIT permission/disclaimer supplements are also supplied; no copyright is invented.",
        "",
        "name | version | source | SPDX license expression (Cargo.toml) | repository | "
        "VCS commit:path | supplement",
    ]
    for (name, version, source), expression, repository, vcs, item in without:
        if vcs is None:
            commit = ("no .cargo_vcs_info.json in the registry package" if source == REGISTRY
                      else "no .cargo_vcs_info.json (vendor path)")
        else:
            commit = f"{vcs[0]}:{vcs[1] or '.'}" + (" (dirty)" if vcs[2] else "")
        detail = item["kind"]
        if item["kind"] == "vcs-root-crate":
            detail += f" {item['root_crate']['name']} {item['root_crate']['version']}"
        if item.get("note"):
            detail += f"; reviewer note: {item['note']}"
        lines.append(f"{name} | {version} | {source} | {expression} | {repository} | "
                     f"{commit} | {detail}")
    for item, data in REVIEWED_LEGAL.load(ROOT, _held_license_sources):
        license_texts.setdefault(item['sha256'], (data,
            f"{item['description']}; upstream {item['vcs_sha1']}; {item['source_url']}"))
    std = (ROOT / 'packaging/licenses/rust-standard-library.txt').read_bytes()
    license_texts.setdefault(hashlib.sha256(std).hexdigest(), (std, 'Rust standard library (MIT OR Apache-2.0)'))
    relative = 'aws-lc/third_party/jitterentropy/jitterentropy-library/jitterentropy.h'
    for key, entry in sorted(entries.items()):
        if key[0] != 'aws-lc-sys':
            continue
        directory = Path(entry['package']['manifest_path']).parent
        data = package_sources(directory, (relative,))[relative]
        header = data.split(b'*/', 1)[0] + b'*/\n'
        if not header.startswith(b'/*') or b'Redistribution and use' not in header or len(header) > 20000:
            raise ValueError('jitterentropy notice header changed')
        license_texts.setdefault(hashlib.sha256(header).hexdigest(),
                                (header, f'{key[0]} {key[1]} jitterentropy exact header; BSD option selected, GPL alternative not selected'))
    # Account for the std block in the already formatted count line.
    lines = [re.sub(r'Distinct upstream license, notice and attribution texts: [0-9]+\.',
                    f'Distinct upstream license, notice and attribution texts: {len(license_texts)}.', line)
             for line in lines]
    lines += ["", "UPSTREAM LICENSE AND NOTICE TEXTS", ""]
    for sha, (data, description) in sorted(license_texts.items()):
        lines.extend((f"===== {sha} {description} =====", data.decode("utf-8").rstrip(), ""))
    if scope_document is not None and any(digest(ROOT / path) != expected
                                          for path, expected in scope_document['source_bindings'].items()):
        raise ValueError('notice scope inputs changed during rendering')
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="fail if the committed notice differs")
    parser.add_argument("--write", action="store_true", help="regenerate notice and derived macOS legal pins; Rust embeds runtime data")
    parser.add_argument("--live-scopes", action="store_true", help="explicit Cargo scope discovery (not used for normal text regeneration)")
    parser.add_argument("--output", type=Path, default=ROOT / "THIRD-PARTY-NOTICES")
    parser.add_argument("--private-linux-sfu", action="store_true",
                        help="diagnostic VP8 notice superset; never the canonical release notice")
    parser.add_argument("--android", action="store_true",
                        help="Android JNI chrome from pinned auditor graph; never invokes Cargo")
    parser.add_argument("--android-metadata", type=Path, help="auditor cargo metadata JSON (no Cargo invocation)")
    parser.add_argument("--android-tree", type=Path, help="matching auditor normal/build cargo tree text")
    args = parser.parse_args()
    if args.check and args.write:
        parser.error('--check and --write are mutually exclusive')
    if args.android and (args.private_linux_sfu or args.live_scopes):
        parser.error('choose one notice scope')
    if args.android_metadata or args.android_tree:
        if not args.android or not (args.android_metadata and args.android_tree):
            parser.error('--android-metadata/--android-tree require --android and both receipt paths')
    if args.android and args.output.resolve() == (ROOT / 'THIRD-PARTY-NOTICES').resolve():
        parser.error('the Android notice requires a separate --output')
    if (args.private_linux_sfu or args.live_scopes) and args.output.resolve() == (ROOT / 'THIRD-PARTY-NOTICES').resolve():
        parser.error('live/private diagnostic scopes require a separate --output')
    expected = render(private_linux_sfu=args.private_linux_sfu, live_scopes=args.live_scopes,
                      android=args.android, android_metadata=args.android_metadata,
                      android_tree=args.android_tree)
    if (args.output.resolve() == (ROOT / 'THIRD-PARTY-NOTICES').resolve()
            and not (args.private_linux_sfu or args.android)):
        spec = importlib.util.spec_from_file_location('own_legal_payload', ROOT / 'scripts/lib/own_legal_payload.py')
        derived = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(derived)
        outputs = derived.outputs(ROOT, expected)
        outputs.update(REVIEWED_LEGAL.outputs(ROOT, _held_license_sources))
    else:
        outputs = {args.output: expected.encode()}
    if args.check:
        if any(path.read_bytes() != data for path, data in outputs.items()):
            print("THIRD-PARTY-NOTICES or derived legal payload/pins are stale", file=sys.stderr)
            return 1
    else:
        for path, data in outputs.items():
            path.write_bytes(data)
    print(f"THIRD-PARTY-NOTICES: {hashlib.sha256(expected.encode()).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
