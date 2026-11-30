#!/usr/bin/env python3
"""CycloneDX 1.5, SPDX 2.3 and binding for one shipped binary.

cargo-cyclonedx 0.5.9 supplies the crate graph. This wrapper replaces the
tool's serial and timestamp, records the SHA-256 of the file it was given,
and refuses a tree that is not exactly commit H. Two runs of the same file
and the same commit match byte for byte.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import artifact_sbom_facts as facts


TOOL = 'cargo-cyclonedx-cyclonedx 0.5.9'
MAX_BINARY = 256 << 20
MAX_BOM = 16 << 20
TARGET = re.compile(r'[a-z0-9_]+(?:-[a-z0-9_]+){2,4}')


def _format(raw, accepted):
    if 'elf' in accepted and _elf(raw):
        return 'elf'
    if 'macho' in accepted and _macho(raw):
        return 'macho'
    facts.require(False, 'binary is not an accepted executable format')


def _elf(raw):
    if len(raw) < 20 or raw[:4] != b'\x7fELF' or raw[4] not in (1, 2) or raw[5] not in (1, 2):
        return False
    import struct
    endian = '<' if raw[5] == 1 else '>'
    return struct.unpack_from(endian + 'H', raw, 16)[0] in (2, 3)


def _macho(raw):
    if len(raw) >= 8 and raw[:4] in (b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca'):
        return True
    if len(raw) < 32 or raw[:4] not in (b'\xcf\xfa\xed\xfe', b'\xfe\xed\xfa\xcf'):
        return False
    import struct
    endian = '<' if raw[:4] == b'\xcf\xfa\xed\xfe' else '>'
    return struct.unpack_from(endian + 'I', raw, 12)[0] == 2


def _tool_version():
    try:
        result = subprocess.run(['cargo', 'cyclonedx', '--version'], capture_output=True,
                                text=True, timeout=30)
    except subprocess.TimeoutExpired as error:
        raise facts.Refusal('cargo-cyclonedx timed out') from error
    facts.require(result.returncode == 0 and result.stdout.strip() == TOOL,
                  'Install the reviewed cargo-cyclonedx 0.5.9; refusing an unpinned tool.')


def _package_version(root, commit, relative, expected):
    data = tomllib.loads(facts.committed(root, commit, relative, 1 << 20).decode())
    package = data.get('package') or {}
    facts.require(package.get('name') == expected and isinstance(package.get('version'), str),
                  'package manifest does not name ' + expected)
    return package['version']


def _canonical(raw, spec, bound):
    facts.require(len(raw) <= MAX_BOM, 'SBOM exceeds the size bound')
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as error:
        raise facts.Refusal('SBOM output is not JSON') from error
    facts.require(data.get('bomFormat') == 'CycloneDX' and data.get('specVersion') == '1.5',
                  'unexpected SBOM format')
    facts.require(isinstance(data.get('components'), list) and data['components'],
                  'SBOM components missing')
    metadata = data.get('metadata')
    facts.require(isinstance(metadata, dict), 'SBOM metadata missing')
    component = metadata.get('component')
    facts.require(isinstance(component, dict) and component.get('name') == spec['package'],
                  'SBOM component is not ' + spec['package'])
    data['serialNumber'] = facts.document_serial(bound)
    metadata['timestamp'] = facts._stamp(bound['epoch'])
    hashes = [item for item in component.get('hashes', [])
              if not (isinstance(item, dict) and item.get('alg') == 'SHA-256')]
    hashes.append({'alg': 'SHA-256', 'content': bound['artifact_sha256']})
    component['hashes'] = hashes
    properties = [item for item in component.get('properties', [])
                  if not (isinstance(item, dict) and str(item.get('name', '')).startswith('aegis:'))]
    properties.extend(facts._properties(bound))
    component['properties'] = properties
    metadata['component'] = component
    rendered = json.dumps(data, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode() + b'\n'
    facts.require(len(rendered) <= MAX_BOM, 'SBOM exceeds the size bound')
    return rendered, data


def _run_tool(root, manifest, target, prefix, features, epoch):
    argv = ['cargo', 'cyclonedx', '--manifest-path', str(manifest), '--format', 'json',
            '--spec-version', '1.5', '--target', target, '--override-filename', prefix]
    if features:
        argv.extend(('--features', features))
    env = dict(os.environ)
    env['SOURCE_DATE_EPOCH'] = epoch
    env['CARGO_NET_OFFLINE'] = 'true'
    try:
        result = subprocess.run(argv, cwd=root, env=env, timeout=180)
    except subprocess.TimeoutExpired as error:
        raise facts.Refusal('cargo-cyclonedx timed out') from error
    facts.require(result.returncode == 0, 'cargo-cyclonedx failed')


def _sweep(root, prefix):
    """The tool writes beside every workspace member, not only the asked one."""
    manifests = facts.git_bytes(root, 'ls-files', '-z', '--', 'Cargo.toml', '*/Cargo.toml')
    for relative in filter(None, manifests.decode('utf-8', 'surrogateescape').split('\0')):
        output = (root / relative).parent / (prefix + '.json')
        if output.is_symlink():
            raise facts.Refusal('refusing a symlink SBOM output')
        if output.exists():
            output.unlink()


def _one_pass(root, spec, target, bound):
    prefix = '.aegis-gap-sbom-' + uuid.uuid4().hex
    manifest = root / spec['manifest']
    output = manifest.parent / (prefix + '.json')
    try:
        _run_tool(root, manifest, target, prefix, spec['features'], bound['epoch'])
        facts.require(output.is_file() and not output.is_symlink(), 'SBOM output missing')
        rendered, data = _canonical(facts.read_regular(output, MAX_BOM, linked=True), spec, bound)
    finally:
        _sweep(root, prefix)
    return rendered, data


def generate(spec, binary, target, source_root, commit, output):
    facts.require(binary.is_absolute() and source_root.is_absolute(),
                  'binary and source root must be absolute')
    facts.require(TARGET.fullmatch(target), 'supply an explicit target triple')
    if spec['targets'] is not None:
        facts.require(target in spec['targets'], 'target is not a Mac GUI host triple')
    facts.require(binary.name == spec['binary_name'], 'binary name does not match the generator')
    raw = facts.read_regular(binary, MAX_BINARY, linked=True)
    kind = _format(raw, spec['formats'])
    source = facts.clean_commit(source_root, commit, spec['locks'])
    version = _package_version(source_root, commit, spec['manifest'], spec['package'])
    bound = {
        'kind': spec['kind'], 'tool': spec['tool'], 'name': spec['binary_name'],
        'version': version, 'commit': source['commit'], 'epoch': source['epoch'],
        'locks': source['locks'], 'artifact_sha256': facts.sha256(raw),
        'artifact_size': len(raw), 'artifact_name': binary.name,
        'files': [{'path': spec['binary_name'], 'sha256': facts.sha256(raw), 'size': len(raw)}],
        'properties': [{'name': 'aegis:target', 'value': target},
                       {'name': 'aegis:executable-format', 'value': kind},
                       {'name': 'aegis:package', 'value': spec['package']}],
        'limitations': spec['limitations'],
    }
    _tool_version()
    first, data = _one_pass(source_root, spec, target, bound)
    second, _again = _one_pass(source_root, spec, target, bound)
    facts.require(first == second, 'SBOM repeatability failed; both attempts were not published')
    again = facts.clean_commit(source_root, commit, spec['locks'])
    facts.require(again['locks'] == source['locks'], 'source changed during generation')
    bound['components'] = [_component(item) for item in data['components']]
    spdx_first = facts.spdx(bound)
    facts.require(spdx_first == facts.spdx(bound), 'SPDX repeatability failed')
    files = {spec['binary_name'] + '.cdx.json': first,
             spec['binary_name'] + '.spdx.json': spdx_first,
             'binding.json': facts.binding(bound, first, spdx_first)}
    facts.publish(output, files)


def _component(item):
    facts.require(isinstance(item, dict) and isinstance(item.get('name'), str),
                  'SBOM component name missing')
    row = {'name': item['name']}
    if isinstance(item.get('version'), str):
        row['version'] = item['version']
    if isinstance(item.get('hashes'), list):
        row['hashes'] = item['hashes']
    return row
