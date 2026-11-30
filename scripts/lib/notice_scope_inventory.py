"""Pinned Cargo scope input, readable without running Cargo or fetching crates.

Scope provenance is separate from license-text regeneration. All input manifests
and locks are pinned; changing them requires a reviewed scope refresh, not silently
reusing an old target graph. Registry text is checked against a locked .crate.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import tomllib

REGISTRY = 'registry+https://github.com/rust-lang/crates.io-index'
DEBIAN13_SCOPES = ('linux-arm64-debian13', 'linux-x64-debian13')
ALMA98_SCOPES = ('linux-x64-alma98',)

_spec = importlib.util.spec_from_file_location('notice_member_bindings', Path(__file__).with_name('notice_member_bindings.py'))
MEMBER_BINDINGS = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(MEMBER_BINDINGS)


def sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def source_bytes(path, limit=8 * 1024 * 1024):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
            raise ValueError('notice source metadata bound/type rejected')
        data = bytearray()
        while len(data) <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        after = os.fstat(fd)
        if (len(data) != before.st_size or (before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise ValueError('notice source metadata changed')
        return bytes(data)
    finally:
        os.close(fd)


def archive_equal(archive, directory, files, expected):
    # Hash and inspect one held archive, not two pathname opens. Parse only the
    # same captured manifest bytes which were matched to this locked archive.
    fd = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 256 * 1024 * 1024:
            raise ValueError('notice archive bound/type rejected')
        digest, size = hashlib.sha256(), 0
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            if size > before.st_size:
                raise ValueError('notice archive changed')
            digest.update(chunk)
        if size != before.st_size or digest.hexdigest() != expected:
            raise ValueError('locked notice archive checksum mismatch')
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode='r:gz') as source:
            for relative, data in files.items():
                member = source.getmember(directory.name + '/' + relative)
                if not member.isfile() or member.size != len(data):
                    raise ValueError('notice source differs from locked archive')
                with source.extractfile(member) as item:
                    if item.read(len(data) + 1) != data:
                        raise ValueError('notice text differs from locked archive')
        after = os.fstat(stream.fileno())
        if (before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError('notice archive changed during verification')


def require_scope_closure(document, entries, scopes, label):
    """A reviewed graph is a second copy of those scope memberships.

    A missing scope, an extra crate, or a reordered closure refuses. Other
    scopes are not part of this closure.
    """
    closures = document.get('scope_closures')
    if not isinstance(closures, dict):
        raise ValueError(f'{label} scope closure missing')
    for scope in scopes:
        pinned = closures.get(scope)
        if not isinstance(pinned, list) or not pinned:
            raise ValueError(f'{label} scope closure missing')
        expected = []
        for row in pinned:
            if (not isinstance(row, dict) or set(row) != {'name', 'version', 'source'} or
                    any(not isinstance(row[key], str) or not row[key]
                        for key in ('name', 'version', 'source'))):
                raise ValueError(f'{label} scope closure malformed')
            expected.append((row['name'], row['version'], row['source']))
        if expected != sorted(expected) or len(expected) != len(set(expected)):
            raise ValueError(f'{label} scope closure is not an ordered set')
        actual = sorted((name, version, origin)
                        for (name, version, origin), entry in entries.items()
                        if scope in entry['scopes'])
        if actual != expected:
            raise ValueError(f'{label} scope closure does not match the package inventory')


def require_debian13_closure(document, entries):
    require_scope_closure(document, entries, DEBIAN13_SCOPES, 'debian13')


def require_alma98_closure(document, entries):
    require_scope_closure(document, entries, ALMA98_SCOPES, 'alma98')


def load(root, path):
    document = json.loads(path.read_text())
    if document.get('schema') != 'aegis-notice-scope-inventory-v1':
        raise ValueError('unknown notice scope inventory')
    required = {'Cargo.toml', 'Cargo.lock', 'tools/macos/aegis-network-extension/Cargo.toml',
                'tools/macos/aegis-network-extension/Cargo.lock'}
    if not isinstance(document.get('source_bindings'), dict) or not required <= set(document['source_bindings']):
        raise ValueError('notice scope source bindings incomplete')
    MEMBER_BINDINGS.check(root, document['source_bindings'], source_bytes)
    bound = {}
    for relative, expected in document['source_bindings'].items():
        if (not isinstance(relative, str) or relative.startswith('/') or '\\' in relative or
                any(p in ('', '.', '..') for p in relative.split('/')) or
                not isinstance(expected, str) or re.fullmatch(r'[0-9a-f]{64}', expected) is None):
            raise ValueError('notice scope input path/digest rejected')
        raw = source_bytes(root / relative)
        if hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError('notice scope inputs changed; refresh the reviewed inventory')
        bound[relative] = raw
    if not isinstance(document.get('packages'), list) or not 1 <= len(document['packages']) <= 5000:
        raise ValueError('notice scope package inventory empty or oversized')
    cache = Path(os.environ.get('CARGO_HOME', str(Path.home() / '.cargo'))).resolve()
    entries, archives = {}, {}
    for row in document['packages']:
        name, version, origin = row['name'], row['version'], row['source']
        if (re.fullmatch(r'[A-Za-z0-9_-]{1,64}', name) is None or
                re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]{0,64}', version) is None):
            raise ValueError('invalid scope package identity')
        key = name, version, origin
        if (key in entries or not isinstance(row['scopes'], list) or not 1 <= len(row['scopes']) <= 64
                or any(not isinstance(s, str) or re.fullmatch(r'[a-z0-9][a-z0-9-]{1,80}', s) is None for s in row['scopes'])
                or len(set(row['scopes'])) != len(row['scopes'])):
            raise ValueError('duplicate or empty notice scope package')
        if origin == REGISTRY:
            matches = sorted((cache / 'registry/src').glob('*/' + name + '-' + version))
            if len(matches) != 1:
                raise ValueError('locked notice crate is not uniquely cached: ' + name + ' ' + version)
            directory = matches[0]
            archive = cache / 'registry/cache' / directory.parent.name / (directory.name + '.crate')
            expected = document['registry_checksums'][name + ' ' + version]
            archives[str(directory)] = (archive, expected)
        else:
            if not re.fullmatch(r'third_party/[A-Za-z0-9_-]+', origin):
                raise ValueError('unsafe scope vendor path')
            directory = root / origin
        manifest = directory / 'Cargo.toml'
        manifest_raw = (source_bytes(manifest) if origin == REGISTRY else
                        bound.get(origin + '/Cargo.toml'))
        if manifest_raw is None:
            raise ValueError('vendor manifest is not source-bound')
        if origin == REGISTRY:
            archive_equal(archive, directory, {'Cargo.toml': manifest_raw}, expected)
        package = tomllib.loads(manifest_raw.decode())['package']
        if package['name'] != name or package['version'] != version:
            raise ValueError('scope manifest identity mismatch: ' + name)
        entries[key] = {'package': {
            'name': name, 'version': version, 'source': None if origin != REGISTRY else origin,
            'manifest_path': str(manifest), 'license': package.get('license'),
            'license_file': package.get('license-file'), 'repository': package.get('repository'),
        }, 'scopes': set(row['scopes'])}
    required_scopes = {'android-arm64-jni-chrome'}
    for arch in ('arm64', 'x64'):
        required_scopes.update(f'linux-{arch}-{role}' for role in (
            'client', 'server', 'provision', 'measure', 'transport-lab', 'geneva-bridge', 'debian13'))
        required_scopes.update(f'macos-{arch}-{role}' for role in ('client', 'provision', 'extension', 'extension-vp8', 'extension-vp8-quic'))
        required_scopes.update(f'windows-{arch}-{role}' for role in ('client', 'winctl'))
    required_scopes.add('linux-x64-alma98')
    if not required_scopes <= set().union(*(entry['scopes'] for entry in entries.values())):
        raise ValueError('notice scope profile coverage incomplete')
    require_debian13_closure(document, entries)
    require_alma98_closure(document, entries)
    # Supplements can name a workspace-root crate which is not itself selected.
    for key, expected in document['registry_checksums'].items():
        name, version = key.split(' ', 1)
        for directory in (cache / 'registry/src').glob('*/' + name + '-' + version):
            if str(directory) not in archives:
                archive = cache / 'registry/cache' / directory.parent.name / (directory.name + '.crate')
                archives[str(directory)] = (archive, expected)

    def verify(directory, files):
        item = archives.get(str(directory))
        if item is None:
            return
        archive, expected = item
        archive_equal(archive, directory, files, expected)
    return entries, verify, document
