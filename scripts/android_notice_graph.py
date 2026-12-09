"""Android notice graph loading; no Cargo subprocesses or network access."""
import hashlib
import json
import os
from pathlib import Path
import stat
import tomllib

REGISTRY = 'registry+https://github.com/rust-lang/crates.io-index'


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise RuntimeError('duplicate Android metadata key')
        result[key] = value
    return result


def receipt_bytes(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        row = os.fstat(fd)
        if not stat.S_ISREG(row.st_mode) or not 0 < row.st_size <= maximum:
            raise RuntimeError('Android receipt type/size refusal')
        with os.fdopen(os.dup(fd), 'rb') as stream: raw = stream.read(maximum + 1)
        if len(raw) > maximum: raise RuntimeError('Android receipt size refusal')
        return raw
    finally:
        os.close(fd)


def receipt_packages(metadata_path, tree_path, expected):
    """Validate and consume the auditor's raw JSON/tree, not a lock superset."""
    import hashlib
    import re
    raw_metadata = receipt_bytes(metadata_path, 32 * 1024**2)
    raw_tree = receipt_bytes(tree_path, 8 * 1024**2)
    if (len(raw_metadata) > 32 * 1024**2 or len(raw_tree) > 8 * 1024**2 or
            hashlib.sha256(raw_metadata).hexdigest() != expected['metadata_sha256'] or
            hashlib.sha256(raw_tree).hexdigest() != expected['tree_sha256']):
        raise RuntimeError('Android metadata/tree receipt digest mismatch')
    metadata = json.loads(raw_metadata, object_pairs_hook=unique_object)
    by_identity = {}
    for package in metadata['packages']:
        key = package['name'], package['version']
        if key in by_identity: raise RuntimeError('ambiguous Android receipt package')
        by_identity[key] = package
    selected = set()
    for line in raw_tree.decode('utf-8').splitlines():
        match = re.match(r'^(\S+) v(\S+)', line)
        if match is None: raise RuntimeError('invalid Android tree receipt line')
        selected.add(match.groups())
    if not selected: raise RuntimeError('empty Android tree receipt')
    rows = []
    for key in sorted(selected):
        if key not in by_identity: raise RuntimeError('Android tree package missing from metadata')
        package = by_identity[key]
        if package['id'] in metadata['workspace_members']: continue
        source = package['source']
        if source is None:
            path = package['manifest_path']
            if '/third_party/' not in path: raise RuntimeError('unrecognized Android vendor package')
            source = 'third_party/' + path.split('/third_party/', 1)[1].split('/')[0]
        license_file = package.get('license_file')
        if license_file and license_file.startswith(('/', '<')):
            parent = package['manifest_path'].rsplit('/', 1)[0] + '/'
            if not license_file.startswith(parent): raise RuntimeError('external Android license file')
            license_file = license_file[len(parent):]
        rows.append({'name': package['name'], 'version': package['version'], 'source': source,
                     'license': package.get('license'), 'license_file': license_file,
                     'repository': package.get('repository')})
    if rows != expected['packages']: raise RuntimeError('Android receipt differs from reviewed graph')
    return rows


def _crate_signature(manifest):
    """Identity of one extracted crate: manifest plus license-named files."""
    directory = manifest.parent
    files = [manifest]
    for path in directory.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        if any(word in path.name.upper() for word in ("LICENSE", "COPYING", "NOTICE", "AUTHORS")):
            files.append(path)
    chunks = []
    for path in sorted(files, key=lambda item: item.as_posix()):
        relative = path.relative_to(directory).as_posix().encode()
        chunks.append(relative + b"\0" + path.read_bytes())
    return hashlib.sha256(b"\0".join(chunks)).digest()


def _registry_manifest(cargo_home, name, version):
    """Return the Cargo.toml of one registry crate.

    A persistent host can unpack the same crates.io crate under two index
    directories. Identical copies are one crate. Differing copies, or none,
    still refuse.
    """
    matches = [path for path in (cargo_home / "registry/src").glob(
        "*/%s-%s/Cargo.toml" % (name, version)) if path.is_file() and not path.is_symlink()]
    if len({_crate_signature(path) for path in matches}) != 1:
        raise RuntimeError("missing/ambiguous offline Android crate")
    return sorted(matches)[0]


def receipt_entries(root, digest, *, metadata_path=None, tree_path=None):
    """Reuse the auditor's pinned metadata/tree receipt, without invoking Cargo."""
    graph = root / 'android/rust-notice-graph.json'
    if digest(graph) != 'f5110de7629e921c9f7cc1069591d4d1757810b5b80ef65690d945a5c609b8af':
        raise RuntimeError('Android reviewed graph changed')
    data = json.loads(graph.read_text())
    for relative, sha in data['source_pins'].items():
        if digest(root / relative) != sha: raise RuntimeError('Android graph source pin changed')
    if data['target'] != 'aarch64-linux-android' or data['features'] != ['chrome']:
        raise RuntimeError('Android graph scope mismatch')
    if (metadata_path is None) != (tree_path is None):
        raise RuntimeError('both Android metadata JSON and normal/build tree are required')
    packages = (data['packages'] if metadata_path is None else
                receipt_packages(metadata_path, tree_path, data))
    cargo_home = Path(os.environ.get('CARGO_HOME', str(Path.home() / '.cargo')))
    entries = {}
    for item in packages:
        if item['source'] == REGISTRY:
            manifest = _registry_manifest(cargo_home, item['name'], item['version'])
        else:
            manifest = root / item['source'] / 'Cargo.toml'
        pkg = tomllib.loads(manifest.read_text())['package']
        if (pkg['name'], pkg['version'], pkg.get('license'), pkg.get('license-file')) != (
                item['name'], item['version'], item['license'], item['license_file']):
            raise RuntimeError('Android package/license identity mismatch')
        package = dict(item, manifest_path=str(manifest))
        entries[(item['name'], item['version'], item['source'])] = {
            'package': package, 'scopes': {'aarch64-linux-android-jni-chrome'}}
    return entries
