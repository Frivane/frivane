"""Complete Cargo.lock-bound offline registry supplement; no builds or network."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import tomllib

REGISTRY = 'index.crates.io-1949cf8c6b5b557f'


def need(ok, label):
    if not ok:
        raise RuntimeError(label)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def roster(lock):
    rows = sorted((p['name'], p['version'], p['checksum']) for p in
                  tomllib.loads(lock.read_text())['package'] if p.get('source', '').startswith('registry+'))
    need(rows and len(rows) == len(set((n, v) for n, v, _ in rows)) and
         all(re.fullmatch(r'[A-Za-z0-9_-]+', n) and re.fullmatch(r'[A-Za-z0-9.+_-]+', v)
             and re.fullmatch(r'[0-9a-f]{64}', c) for n, v, c in rows), 'locked_registry_roster')
    return rows


def index_name(name):
    return name if len(name) == 1 else '2/' + name if len(name) == 2 else \
        '3/' + name[0] + '/' + name if len(name) == 3 else name[:2] + '/' + name[2:4] + '/' + name


def validate_index(raw, name, version, checksum):
    need(len(raw) <= 16 << 20 and any(
        row.get('name') == name and row.get('vers') == version and row.get('cksum') == checksum
        for row in (json.loads(part) for part in raw.split(b'\0') if part.startswith(b'{'))),
        'locked_registry_index_mismatch')


def members(lock):
    result = {}
    for name, version, checksum in roster(lock):
        crate = f'cache/{REGISTRY}/{name}-{version}.crate'
        index = f'index/{REGISTRY}/.cache/{index_name(name)}'
        result[crate] = (checksum, None)
        result.setdefault(index, (None, []))[1].append((name, version, checksum))
    return result


def build(lock, root, archive):
    files = []
    with tarfile.open(archive, 'x:') as tar:
        for name, (checksum, packages) in sorted(members(lock).items()):
            path = root / name
            facts = path.lstat()
            need(stat.S_ISREG(facts.st_mode) and not path.is_symlink() and
                 facts.st_size <= 16 << 20, 'locked_registry_source_identity')
            raw = path.read_bytes();digest = hashlib.sha256(raw).hexdigest()
            if checksum:
                need(digest == checksum, 'locked_registry_crate_mismatch')
            else:
                for package in packages:
                    validate_index(raw, *package)
            entry = tarfile.TarInfo(name);entry.size = len(raw);entry.mode = 0o600
            tar.addfile(entry, io.BytesIO(raw))
            files.append([name, digest])
    need(archive.stat().st_size <= 192 << 20, 'registry_archive_size')
    return {'schema': 'aegis_b09_locked_registry_v1', 'cargo_lock_sha256': sha(lock),
            'archive_sha256': sha(archive), 'packages': len(roster(lock)), 'files': files}


def install(lock, archive, manifest, manifest_sha, root):
    need(sha(manifest) == manifest_sha, 'registry_manifest_changed')
    row = json.loads(manifest.read_bytes());expected = members(lock)
    need(row['schema'] == 'aegis_b09_locked_registry_v1' and row['cargo_lock_sha256'] == sha(lock)
         and row['archive_sha256'] == sha(archive) and archive.stat().st_size <= 192 << 20
         and row['packages'] == len(roster(lock)), 'registry_lock_identity')
    pins = dict(row['files'])
    need(len(pins) == len(row['files']) and pins.keys() == expected.keys(), 'registry_member_set')
    seen = set()
    with tarfile.open(archive, 'r:') as tar:
        for entry in tar:
            need(entry.isfile() and entry.name in expected and entry.name not in seen and
                 0 < entry.size <= 16 << 20 and entry.mode == 0o600, 'registry_archive_member')
            seen.add(entry.name)
            raw = tar.extractfile(entry).read((16 << 20) + 1)
            digest = hashlib.sha256(raw).hexdigest();checksum, packages = expected[entry.name]
            need(len(raw) == entry.size and digest == pins[entry.name], 'registry_member_hash')
            if checksum:
                need(digest == checksum, 'registry_crate_checksum')
            else:
                for package in packages:
                    validate_index(raw, *package)
            target = root / entry.name
            parent = target.parent
            parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            for ancestor in (parent, *parent.parents):
                need(not ancestor.is_symlink(), 'registry_parent_symlink')
            if target.exists() or target.is_symlink():
                need(target.is_file() and not target.is_symlink() and target.stat().st_nlink == 1,
                     'registry_existing_leaf_identity')
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as out:
                out.write(raw)
    need(seen == expected.keys(), 'registry_archive_incomplete')
