#!/usr/bin/env python3
"""CycloneDX 1.5 SBOM bound to the shipped client, server, and NE library.

cargo-cyclonedx 0.5.9 supplies the dependency model. This wrapper replaces
the tool's random serial and timestamp, then records the SHA-256 of the
exact binary the operator passed. The same source commit and the same files
produce the same SBOM bytes. A different binary changes its own SBOM.
x86_64-unknown-linux-gnu also binds alma-carrier and aegis_client.cil for
AlmaLinux 9.8. Any other target refuses those two paths.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tomllib
import uuid

NE = Path('tools/macos/aegis-network-extension')
NE_TARGET = 'aarch64-apple-darwin'
# The default of packaging/build-sign-notarize.sh.
NE_FEATURES = 'apple,udp-quic-datagram'
WANTED = ('aegis-client', 'aegis-server', 'aegis-network-extension')
ALMA_TARGET = 'x86_64-unknown-linux-gnu'
ALMA_PACKAGE = 'aegis-rpm-policy'
ALMA_CARRIER_NAME = 'alma-carrier'
ALMA_POLICY_NAME = 'aegis_client.cil'
ALMA_CARRIER_PATH = 'usr/lib/aegis/alma-carrier'
ALMA_POLICY_PATH = 'usr/lib/aegis/aegis_client.cil'
TOOL = 'cargo-cyclonedx-cyclonedx 0.5.9'
MAX_BINARY = 256 << 20
MAX_BOM = 16 << 20


def refuse(reason: str) -> None:
    print(reason, file=sys.stderr)
    raise SystemExit(2)


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def regular_bytes(path: Path, limit: int, *, linked: bool = False) -> bytes:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        refuse('refusing a symlink or non-regular file: ' + str(path))
    # Cargo hardlinks a finished binary into target/deps. The open below still
    # reads that inode; source inputs stay single-linked.
    if (not linked and info.st_nlink != 1) or info.st_size <= 0 or info.st_size > limit:
        refuse('refusing an empty, linked, or oversized file: ' + str(path))
    flags = os.O_RDONLY
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        with os.fdopen(fd, 'rb') as handle:
            raw = handle.read(limit + 1)
    except OSError as error:
        refuse('refusing an unreadable file: ' + str(error))
    if len(raw) != info.st_size:
        refuse('file changed while it was read: ' + str(path))
    return raw


def git(root: Path, *args: str) -> bytes:
    result = subprocess.run(['git', '-C', str(root), *args], capture_output=True)
    if result.returncode != 0:
        refuse('git source query failed')
    return result.stdout


def package_name(manifest: Path) -> str:
    data = tomllib.loads(manifest.read_text())
    name = data.get('package', {}).get('name')
    if not isinstance(name, str) or not name:
        refuse('package name missing: ' + str(manifest))
    return name


def members(root: Path) -> list[Path]:
    data = tomllib.loads((root / 'Cargo.toml').read_text())
    listed = data.get('workspace', {}).get('members')
    if not isinstance(listed, list) or not listed:
        refuse('workspace members missing')
    return [root / name for name in listed]


def pinned_inputs(root: Path) -> dict[str, str]:
    paths = [root / 'Cargo.toml', root / 'Cargo.lock']
    paths += [path / 'Cargo.toml' for path in members(root)]
    paths += [root / NE / 'Cargo.toml', root / NE / 'Cargo.lock']
    pins = {}
    for path in paths:
        relative = path.relative_to(root).as_posix()
        raw = regular_bytes(path, 4 << 20)
        committed = git(root, 'show', 'HEAD:' + relative)
        if committed != raw:
            refuse('source input differs from HEAD: ' + relative)
        pins[relative] = sha(raw)
    if package_name(root / NE / 'Cargo.toml') != 'aegis-network-extension':
        refuse('NE package name changed')
    return pins


def tool_version() -> None:
    result = subprocess.run(['cargo', 'cyclonedx', '--version'], capture_output=True, text=True)
    if result.returncode != 0 or result.stdout.strip() != TOOL:
        refuse('Install the reviewed cargo-cyclonedx 0.5.9; refusing an unpinned tool.')


def canonical(data: dict, artifact: str, binary_sha: str, commit: str, epoch: str) -> bytes:
    if data.get('bomFormat') != 'CycloneDX' or data.get('specVersion') != '1.5':
        refuse('unexpected SBOM format for ' + artifact)
    if not isinstance(data.get('components'), list) or not isinstance(data.get('metadata'), dict):
        refuse('SBOM metadata or components missing for ' + artifact)
    name = 'aegis-binary-sbom:1:' + commit + ':' + artifact + ':' + binary_sha
    data['serialNumber'] = 'urn:uuid:' + str(uuid.uuid5(uuid.NAMESPACE_URL, name))
    metadata = data['metadata']
    metadata['timestamp'] = datetime.datetime.fromtimestamp(
        int(epoch), datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    component = metadata.get('component')
    if not isinstance(component, dict):
        component = {'name': artifact, 'type': 'library' if artifact.endswith('extension') else 'application'}
        metadata['component'] = component
    hashes = [item for item in component.get('hashes', [])
              if not (isinstance(item, dict) and item.get('alg') == 'SHA-256')]
    hashes.append({'alg': 'SHA-256', 'content': binary_sha})
    component['hashes'] = hashes
    properties = [item for item in component.get('properties', [])
                  if not (isinstance(item, dict) and item.get('name') == 'aegis:binary-sha256')]
    properties.append({'name': 'aegis:binary-sha256', 'value': binary_sha})
    if artifact == ALMA_PACKAGE:
        properties.append({'name': 'aegis:payload-path', 'value': ALMA_CARRIER_PATH})
        properties.append({'name': 'aegis:notice-scope', 'value': 'linux-x64-alma98'})
    component['properties'] = properties
    raw = json.dumps(data, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode() + b'\n'
    if len(raw) > MAX_BOM:
        refuse('SBOM exceeds the size bound')
    return raw


def run_tool(root: Path, manifest: Path, target: str, prefix: str, features: str | None,
             epoch: str) -> None:
    argv = ['cargo', 'cyclonedx', '--manifest-path', str(manifest),
            '--format', 'json', '--spec-version', '1.5', '--all',
            '--target', target, '--override-filename', prefix]
    if features is not None:
        argv += ['--features', features]
    env = dict(os.environ)
    env['SOURCE_DATE_EPOCH'] = epoch
    env['CARGO_NET_OFFLINE'] = 'true'
    result = subprocess.run(argv, cwd=root, env=env)
    if result.returncode != 0:
        refuse('cargo-cyclonedx failed for ' + str(manifest))


def sweep(root: Path, prefix: str) -> None:
    candidates = [path / (prefix + '.json') for path in members(root)]
    candidates.append(root / NE / (prefix + '.json'))
    for path in candidates:
        if path.is_symlink():
            refuse('refusing a symlink SBOM output')
        if path.exists():
            path.unlink()


def collect(root: Path, prefix: str, destinations: dict[str, Path], wanted) -> None:
    found = {}
    for member in members(root):
        transient = member / (prefix + '.json')
        if not transient.exists():
            continue
        if transient.is_symlink():
            refuse('refusing a symlink SBOM output')
        name = package_name(member / 'Cargo.toml')
        found[name] = transient
    ne_manifest = root / NE / 'Cargo.toml'
    ne_transient = root / NE / (prefix + '.json')
    if ne_transient.exists() and not ne_transient.is_symlink():
        found[package_name(ne_manifest)] = ne_transient
    for name, path in found.items():
        dest = destinations.get(name)
        if dest is None:
            path.unlink()
        else:
            path.rename(dest)
    missing = [name for name in wanted if name not in found]
    if missing:
        refuse('SBOM output missing for ' + ', '.join(missing))


def wanted_for(target: str) -> tuple[str, ...]:
    if target == ALMA_TARGET:
        return WANTED + (ALMA_PACKAGE,)
    return WANTED


def alma_files(target: str, argv: list[str]) -> dict[str, bytes] | None:
    """Named AlmaLinux 9.8 x86_64 paths. Other targets must not receive them."""
    if target != ALMA_TARGET:
        if len(argv) != 6:
            refuse('alma-carrier is named only for x86_64 AlmaLinux 9.8')
        return None
    if len(argv) != 8:
        refuse('Usage: generate-binary-sbom.py OUTPUT_DIR x86_64-unknown-linux-gnu '
               'CLIENT_BIN SERVER_BIN NE_LIBRARY alma-carrier aegis_client.cil')
    carrier, policy = Path(argv[6]), Path(argv[7])
    if carrier.name != ALMA_CARRIER_NAME or policy.name != ALMA_POLICY_NAME:
        refuse('renamed alma path')
    if not carrier.is_file() or not policy.is_file():
        refuse('missing alma path')
    carrier_bytes = regular_bytes(carrier, MAX_BINARY, linked=True)
    policy_bytes = regular_bytes(policy, 1 << 20, linked=True)
    if not carrier_bytes.startswith(b'\x7fELF'):
        refuse('alma-carrier is not an ELF')
    if policy_bytes.startswith(b'\x7fELF') or not policy_bytes:
        refuse('foreign ELF: ' + ALMA_POLICY_PATH)
    return {ALMA_CARRIER_PATH: carrier_bytes, ALMA_POLICY_PATH: policy_bytes}


def require_alma_scope(root: Path) -> None:
    relative = 'THIRD-PARTY-NOTICES'
    raw = regular_bytes(root / relative, 4 << 20)
    if git(root, 'show', 'HEAD:' + relative) != raw:
        refuse('notice scope input differs from HEAD: ' + relative)
    if b'linux-x64-alma98' not in raw:
        refuse('linux-x64-alma98 notice scope missing for alma-carrier')


def source_identity(root: Path) -> tuple[str, str]:
    commit = git(root, 'rev-parse', '--verify', 'HEAD').decode().strip()
    if not re.fullmatch(r'[0-9a-f]{40}', commit):
        refuse('source commit identity unavailable')
    epoch = os.environ.get('SOURCE_DATE_EPOCH')
    if epoch is None:
        epoch = git(root, 'show', '-s', '--format=%ct', commit).decode().strip()
    if not re.fullmatch(r'[0-9]+', epoch):
        refuse('SOURCE_DATE_EPOCH must be an integer')
    return commit, epoch


def write_passes(root: Path, output: Path, target: str, wanted, digests: dict[str, str],
                 commit: str, epoch: str, pins: dict[str, str]) -> None:
    passes = []
    for number in (1, 2):
        prefix = '.aegis-binary-sbom-' + uuid.uuid4().hex
        dest = output / ('pass-' + str(number))
        dest.mkdir(mode=0o700)
        destinations = {name: dest / (name + '.cdx.json') for name in wanted}
        try:
            run_tool(root, root / 'Cargo.toml', target, prefix, None, epoch)
            run_tool(root, root / NE / 'Cargo.toml', NE_TARGET, prefix, NE_FEATURES, epoch)
            collect(root, prefix, destinations, wanted)
        finally:
            sweep(root, prefix)
        written = {}
        for name in wanted:
            data = json.loads(regular_bytes(destinations[name], MAX_BOM))
            raw = canonical(data, name, digests[name], commit, epoch)
            destinations[name].write_bytes(raw)
            written[name] = sha(raw)
        passes.append(written)
        if pins != pinned_inputs(root):
            refuse('source changed during generation')
    if passes[0] != passes[1]:
        refuse('SBOM repeatability failed; both attempts preserved')


def publish(output: Path, wanted, digests: dict[str, str], receipt: dict) -> None:
    delivered = {}
    for name in wanted:
        raw = (output / 'pass-2' / (name + '.cdx.json')).read_bytes()
        dest = output / (name + '.cdx.json')
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as handle:
            handle.write(raw)
        delivered[name] = {'binary_sha256': digests[name], 'cdx_sha256': sha(raw)}
    receipt['artifacts'] = delivered
    fd = os.open(output / 'receipt.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as handle:
        json.dump(receipt, handle, sort_keys=True, indent=2)
        handle.write('\n')


def main() -> None:
    if len(sys.argv) < 3:
        refuse('Usage: generate-binary-sbom.py OUTPUT_DIR TARGET CLIENT_BIN SERVER_BIN NE_LIBRARY')
    output = Path(sys.argv[1]).absolute()
    target = sys.argv[2]
    if not re.fullmatch(r'[a-z0-9_]+(?:-[a-z0-9_]+){2,4}', target):
        refuse('supply an explicit target triple')
    alma = alma_files(target, sys.argv)
    if output.exists() or output.is_symlink() or not output.parent.is_dir() or output.parent.is_symlink():
        refuse('output directory must be a new directory in an existing real parent')
    source = os.environ.get('AEGIS_SBOM_SOURCE_ROOT')
    root = Path(source) if source else Path(__file__).resolve().parents[2]
    if alma is not None:
        require_alma_scope(root)
    tool_version()
    commit, epoch = source_identity(root)
    pins = pinned_inputs(root)
    binaries = {
        'aegis-client': Path(sys.argv[3]),
        'aegis-server': Path(sys.argv[4]),
        'aegis-network-extension': Path(sys.argv[5]),
    }
    if alma is not None:
        binaries[ALMA_PACKAGE] = Path(sys.argv[6])
    wanted = wanted_for(target)
    digests = {name: sha(regular_bytes(path, MAX_BINARY, linked=True)) for name, path in binaries.items()}
    output.mkdir(mode=0o700)
    try:
        write_passes(root, output, target, wanted, digests, commit, epoch, pins)
        features = {'aegis-client': 'workspace defaults', 'aegis-server': 'workspace defaults',
                    'aegis-network-extension': NE_FEATURES}
        receipt = {
            'schema': 'aegis_binary_sbom_v1', 'tool': TOOL, 'spec': 'CycloneDX 1.5',
            'target': target, 'ne_target': NE_TARGET,
            'source_commit': commit, 'source_date_epoch': epoch,
            'features': features, 'inputs': pins, 'status': 'PASS',
        }
        if alma is not None:
            features[ALMA_PACKAGE] = 'none'
            receipt['alma98_x64'] = {
                'notice_scope': 'linux-x64-alma98',
                'paths': {path: sha(raw) for path, raw in alma.items()},
            }
        publish(output, wanted, digests, receipt)
    except SystemExit:
        raise
    except Exception as error:
        refuse(type(error).__name__ + ': ' + str(error))
    print('PASS: two matching CycloneDX files bound to the shipped binary hashes')


if __name__ == '__main__':
    main()
