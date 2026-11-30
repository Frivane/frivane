#!/usr/bin/env python3
"""Shared facts for one ready file bound to a clean source commit.

Developer tool only. It does not ship in a package. Callers supply the
artifact bytes and the Cargo.lock bytes of commit H. The CycloneDX 1.5,
SPDX 2.3 and binding documents are pure functions of those facts, so two
renders are byte-identical.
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
import uuid


class Refusal(Exception):
    """The artifact or the source commit is not acceptable."""


def require(ok, reason):
    if not ok:
        raise Refusal(reason)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_regular(path, limit, *, linked=False):
    """Read one regular file. A symlink or a size change refuses."""
    require(isinstance(path, Path), 'path required')
    try:
        info = path.lstat()
    except OSError as error:
        raise Refusal('refusing an unreadable file: ' + path.name) from error
    require(not stat.S_ISLNK(info.st_mode) and stat.S_ISREG(info.st_mode),
            'refusing a symlink or non-regular file: ' + path.name)
    require(linked or info.st_nlink == 1, 'refusing a linked file: ' + path.name)
    require(0 < info.st_size <= limit, 'refusing an empty or oversized file: ' + path.name)
    flags = os.O_RDONLY
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise Refusal('refusing an unreadable file: ' + path.name) from error
    try:
        chunks, total = [], 0
        while total <= limit:
            chunk = os.read(fd, min(1 << 20, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b''.join(chunks)
    finally:
        os.close(fd)
    require(len(raw) == info.st_size, 'file changed while it was read: ' + path.name)
    return raw


def git_bytes(root, *args):
    result = subprocess.run(['git', '-C', str(root), *args], capture_output=True)
    require(result.returncode == 0, 'git source query failed')
    return result.stdout


def committed(root, commit, relative, limit):
    """One file of H: the checkout must hold the bytes of the object."""
    raw = read_regular(root / relative, limit)
    require(git_bytes(root, 'show', commit + ':' + relative) == raw, relative + ' differs from commit')
    return raw


def no_hidden_files(listing):
    """`git ls-files -v`: assume-unchanged is a lower-case tag, skip-worktree is S.

    Either hides a changed file from git status."""
    for line in listing.splitlines():
        require(line[:2] == 'H ', 'source checkout hides a file from git status: ' + line[2:82])


def clean_commit(root, commit, locks):
    """HEAD is H, the tree is clean, and each lock matches that commit."""
    require(re.fullmatch(r'[0-9a-f]{40}', commit or ''), 'commit must be 40 hex')
    require(root.is_dir() and not root.is_symlink(), 'source root must be a real directory')
    head = git_bytes(root, 'rev-parse', '--verify', 'HEAD').decode().strip()
    require(head == commit, 'source checkout is not the stated commit')
    pins = {}
    for relative in locks:
        require(re.fullmatch(r'[A-Za-z0-9_./-]+', relative) and '..' not in relative.split('/'),
                'unsafe lock path')
        raw = read_regular(root / relative, 8 << 20)
        committed = git_bytes(root, 'show', commit + ':' + relative)
        require(committed == raw, 'Cargo.lock differs from commit: ' + relative)
        pins[relative] = sha256(raw)
    no_hidden_files(git_bytes(root, 'ls-files', '-v').decode('utf-8', 'surrogateescape'))
    status = git_bytes(root, 'status', '--porcelain', '--untracked-files=all')
    require(not status.strip(), 'source checkout is not clean')
    epoch = git_bytes(root, 'show', '-s', '--format=%ct', commit).decode().strip()
    require(re.fullmatch(r'[0-9]+', epoch), 'commit time unavailable')
    return {'commit': commit, 'epoch': epoch, 'locks': pins}


def new_output(path):
    require(path.is_absolute() and not path.exists() and not path.is_symlink(),
            'output directory must be a new absolute directory')
    parent = path.parent
    require(parent.is_dir() and not parent.is_symlink(),
            'output parent must be an existing real directory')


def _stamp(epoch):
    return datetime.datetime.fromtimestamp(
        int(epoch), datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def document_serial(facts):
    return _serial(facts)


def _serial(facts):
    locks = ','.join(path + '=' + digest for path, digest in sorted(facts['locks'].items()))
    token = '|'.join((facts['kind'], facts['commit'], facts['artifact_sha256'], locks))
    return 'urn:uuid:' + str(uuid.uuid5(uuid.NAMESPACE_URL, token))


def _spdx_id(text, used):
    cleaned = re.sub(r'[^0-9A-Za-z.-]+', '-', text).strip('-') or 'item'
    base = 'SPDXRef-' + cleaned[:80]
    candidate, number = base, 2
    while candidate in used:
        candidate = base + '-' + str(number)
        number += 1
    used.add(candidate)
    return candidate


def _properties(facts):
    rows = [{'name': 'aegis:artifact-kind', 'value': facts['kind']},
            {'name': 'aegis:source-commit', 'value': facts['commit']},
            {'name': 'aegis:binary-sha256', 'value': facts['artifact_sha256']}]
    for path, digest in sorted(facts['locks'].items()):
        rows.append({'name': 'aegis:cargo-lock-sha256:' + path, 'value': digest})
    rows.extend(facts.get('properties') or [])
    for line in facts.get('limitations') or ():
        rows.append({'name': 'aegis:limitation', 'value': line})
    return rows


def cyclonedx(facts):
    """One CycloneDX 1.5 document. Components keep the caller's order."""
    files = []
    for row in facts['files']:
        entry = {'type': 'file', 'name': row['path'],
                 'hashes': [{'alg': 'SHA-256', 'content': row['sha256']}]}
        if row.get('size') is not None:
            entry['description'] = 'size=' + str(row['size'])
        files.append(entry)
    components = list(facts.get('components') or [])
    document = {
        'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'serialNumber': _serial(facts),
        'metadata': {
            'timestamp': _stamp(facts['epoch']),
            'tools': [{'name': facts['tool'], 'version': '1'}],
            'component': {
                'type': 'application', 'name': facts['name'], 'version': facts['version'],
                'hashes': [{'alg': 'SHA-256', 'content': facts['artifact_sha256']}],
                'properties': _properties(facts),
            },
        },
        'components': files + components,
    }
    return _dumps(document)


def spdx(facts):
    """One SPDX 2.3 document describing the same file and components."""
    used = {'SPDXRef-DOCUMENT'}
    root = _spdx_id(facts['kind'] + '-' + facts['name'], used)
    files, packages, relationships = [], [], [{
        'spdxElementId': 'SPDXRef-DOCUMENT', 'relationshipType': 'DESCRIBES',
        'relatedSpdxElement': root}]
    packages.append({
        'SPDXID': root, 'name': facts['name'], 'versionInfo': facts['version'],
        'downloadLocation': 'NOASSERTION', 'filesAnalyzed': False,
        'checksums': [{'algorithm': 'SHA256', 'checksumValue': facts['artifact_sha256']}],
    })
    for row in facts['files']:
        file_id = _spdx_id('File-' + row['path'], used)
        files.append({'SPDXID': file_id, 'fileName': row['path'],
                      'checksums': [{'algorithm': 'SHA256', 'checksumValue': row['sha256']}]})
        relationships.append({'spdxElementId': root, 'relationshipType': 'CONTAINS',
                              'relatedSpdxElement': file_id})
    for row in facts.get('components') or []:
        label = row.get('name', 'component') + '-' + str(row.get('version') or 'unversioned')
        package_id = _spdx_id(label, used)
        package = {'SPDXID': package_id, 'name': row.get('name', label),
                   'downloadLocation': 'NOASSERTION', 'filesAnalyzed': False}
        if row.get('version'):
            package['versionInfo'] = row['version']
        hashes = [item for item in row.get('hashes') or []
                  if isinstance(item, dict) and item.get('alg') == 'SHA-256' and item.get('content')]
        if hashes:
            package['checksums'] = [{'algorithm': 'SHA256', 'checksumValue': hashes[0]['content']}]
        packages.append(package)
        relationships.append({'spdxElementId': root, 'relationshipType': 'DEPENDS_ON',
                              'relatedSpdxElement': package_id})
    document = {
        'spdxVersion': 'SPDX-2.3', 'dataLicense': 'CC0-1.0', 'SPDXID': 'SPDXRef-DOCUMENT',
        'name': facts['kind'] + ':' + facts['name'],
        'documentNamespace': 'https://aegis.invalid/spdx/' + facts['kind'] + '/'
        + facts['artifact_sha256'] + '/' + facts['commit'],
        'creationInfo': {'created': _stamp(facts['epoch']), 'creators': ['Tool: ' + facts['tool'] + '-1']},
        'packages': packages, 'files': files, 'relationships': relationships,
    }
    known = {row['SPDXID'] for row in packages} | {row['SPDXID'] for row in files} | {'SPDXRef-DOCUMENT'}
    require(all(row['spdxElementId'] in known and row['relatedSpdxElement'] in known
                for row in relationships), 'SPDX relationship points outside the document')
    return _dumps(document)


def binding(facts, cdx_raw, spdx_raw):
    document = {
        'schema': 'aegis-artifact-sbom-binding-v1', 'kind': facts['kind'], 'status': 'PASS',
        'artifact': {'name': facts['artifact_name'], 'sha256': facts['artifact_sha256'],
                     'size': facts['artifact_size']},
        'source_commit': facts['commit'], 'source_date_epoch': facts['epoch'],
        'cargo_lock': [{'path': path, 'sha256': digest}
                       for path, digest in sorted(facts['locks'].items())],
        'cdx_sha256': sha256(cdx_raw), 'spdx_sha256': sha256(spdx_raw),
    }
    raw = json.dumps(document, sort_keys=True, indent=2).encode() + b'\n'
    return raw


def _dumps(document):
    raw = json.dumps(document, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode() + b'\n'
    require(len(raw) <= 16 << 20, 'SBOM exceeds the size bound')
    return raw


def render_twice(facts):
    """Two pure renders must match before anything is written."""
    first = (cyclonedx(facts), spdx(facts))
    second = (cyclonedx(facts), spdx(facts))
    require(first == second, 'SBOM repeatability failed')
    cdx_raw, spdx_raw = first
    return cdx_raw, spdx_raw, binding(facts, cdx_raw, spdx_raw)


def publish(output, files):
    new_output(output)
    output.mkdir(mode=0o700)
    for name, raw in files.items():
        require(re.fullmatch(r'[A-Za-z0-9._-]+', name), 'unsafe output name')
        fd = os.open(output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as handle:
            handle.write(raw)
