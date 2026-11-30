#!/usr/bin/env python3
"""Fail-closed B-01..B-15 evidence inventory, never a human release GO.

Stdlib only. No network, scripts in receipts, signing, waiver issuance or writes.
See docs/operations/release-evidence-manifest.md for the trust boundary.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat

GATE_CLASSES = {
    'B-01': 'operational', 'B-02': 'security', 'B-03': 'security',
    'B-04': 'security', 'B-05': 'security', 'B-06': 'security',
    'B-07': 'security', 'B-08': 'security', 'B-09': 'security',
    'B-10': 'security', 'B-11': 'operational', 'B-12': 'business',
    'B-13': 'operational', 'B-14': 'security', 'B-15': 'security',
}
REPO = Path(__file__).resolve().parents[2]
FIELDS = {'gate_id', 'gate_class', 'status', 'candidate_sha', 'artifact_digests',
          'evidence', 'reviewer', 'review_time', 'exceptions', 'note'}
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_EVIDENCE_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
SHA = re.compile(r'[0-9a-f]{40}\Z')
DIGEST = re.compile(r'[0-9a-f]{64}\Z')
UTC_TIME = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z')


def utc_now():
    return datetime.now(timezone.utc)


def text(value, maximum=4096):
    return (type(value) is str and 0 < len(value) <= maximum and value == value.strip()
            and not any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in value))


def matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def timestamp(value):
    if not matches(UTC_TIME, value):
        raise ValueError('invalid-time')
    return datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)


def relative_path(value):
    return (text(value) and '\\' not in value
            and all(p not in ('', '.', '..', '.git', '.hg', '.svn') for p in value.split('/')))


def _identity(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def read_file(path, maximum):
    """Bounded held-descriptor snapshot, no symlink/FIFO/parent traversal."""
    name = os.fspath(path)
    if not text(name) or '..' in Path(name).parts:
        raise ValueError('unsafe-path')
    parts = Path(os.path.abspath(name)).parts
    held, fd = [], None
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
        held.append(os.open(parts[0], flags | os.O_DIRECTORY))
        for part in parts[1:-1]:
            held.append(os.open(part, flags | os.O_DIRECTORY, dir_fd=held[-1]))
        fd = os.open(parts[-1], flags | os.O_NONBLOCK, dir_fd=held[-1])
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= maximum:
            raise ValueError('invalid-file')
        chunks, size = [], 0
        while True:
            chunk = os.read(fd, min(65536, maximum + 1 - size))
            if not chunk:
                break
            size += len(chunk)
            if size > maximum:
                raise ValueError('file-too-large')
            chunks.append(chunk)
        named = os.stat(parts[-1], dir_fd=held[-1], follow_symlinks=False)
        if size != before.st_size or _identity(before) != _identity(os.fstat(fd)) or _identity(before) != _identity(named):
            raise ValueError('file-changed')
        for index in range(1, len(held)):
            named = os.stat(parts[index], dir_fd=held[index - 1], follow_symlinks=False)
            opened = os.fstat(held[index])
            if (named.st_dev, named.st_ino) != (opened.st_dev, opened.st_ino):
                raise ValueError('parent-changed')
        return b''.join(chunks)
    finally:
        if fd is not None:
            os.close(fd)
        for directory in reversed(held):
            os.close(directory)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate-json-key')
        result[key] = value
    return result


def invalid_number(value):
    raise ValueError('invalid-json-number')


def validate(value, candidate, root, now):
    findings, checked, total = [], 0, 0

    def finding(code, gate_id=None):
        item = {'class': code}
        if gate_id in GATE_CLASSES:
            item['gate_id'] = gate_id
        if len(findings) < 128:
            findings.append(item)

    def finish():
        return {'status': 'FAIL' if findings else 'PASS', 'checked_gates': checked,
                'owner_go': False, 'findings': findings}

    if (type(value) is not dict or set(value) != {'schema', 'roadmap_snapshot_sha', 'gates'}
            or value['schema'] != 'aegis-release-evidence/1'
            or not matches(SHA, value['roadmap_snapshot_sha']) or type(value['gates']) is not list):
        finding('invalid-manifest')
        return finish()
    rows = value['gates']
    ids = [r.get('gate_id') for r in rows if type(r) is dict]
    if len(rows) != len(GATE_CLASSES) or any(type(i) is not str for i in ids) or sorted(ids) != sorted(GATE_CLASSES):
        finding('gate-roster-mismatch')
        return finish()
    artifact_hashes = {}
    for row in rows:
        gate_id = row['gate_id']
        checked += 1
        if (set(row) != FIELDS or row.get('status') not in ('open', 'pass', 'blocked-owner', 'waived')
                or not text(row.get('note'))):
            finding('invalid-gate', gate_id)
            continue
        if row['gate_class'] != GATE_CLASSES[gate_id]:
            finding('gate-class-mismatch', gate_id)
        if row['status'] not in ('pass', 'waived'):
            finding('gate-not-accepted', gate_id)
        if not matches(SHA, row['candidate_sha']) or row['candidate_sha'] != candidate:
            finding('candidate-mismatch', gate_id)
        if not text(row['reviewer'], 512) or row['review_time'] is None:
            finding('missing-review', gate_id)
        else:
            try:
                if timestamp(row['review_time']) > now:
                    raise ValueError('future-review')
            except ValueError:
                finding('invalid-review-time', gate_id)
        exceptions = row['exceptions']
        if type(exceptions) is not list or len(exceptions) > 128:
            finding('invalid-exception', gate_id)
        else:
            if row['status'] == 'waived' and not exceptions:
                finding('waiver-required', gate_id)
            for exception in exceptions:
                try:
                    if (type(exception) is not dict or set(exception) != {'owner', 'expiry', 'reason'}
                            or not text(exception['owner'], 512) or not text(exception['reason'])
                            or timestamp(exception['expiry']) <= now):
                        raise ValueError('invalid-exception')
                except (ValueError, TypeError):
                    finding('invalid-exception', gate_id)
        artifacts = row['artifact_digests']
        if type(artifacts) is not list or not 1 <= len(artifacts) <= 128:
            finding('missing-artifacts', gate_id)
        else:
            seen = set()
            for artifact in artifacts:
                if (type(artifact) is not dict or set(artifact) != {'name', 'sha256'}
                        or not text(artifact['name'], 256) or not matches(DIGEST, artifact['sha256'])):
                    finding('invalid-artifact', gate_id)
                    continue
                name, digest = artifact['name'], artifact['sha256']
                if name in seen or artifact_hashes.get(name, digest) != digest:
                    finding('artifact-digest-conflict', gate_id)
                seen.add(name)
                artifact_hashes[name] = digest
        evidence = row['evidence']
        if type(evidence) is not list or not 1 <= len(evidence) <= 128:
            finding('missing-evidence', gate_id)
            continue
        seen = set()
        for item in evidence:
            if (type(item) is not dict or not {'path', 'sha256'} <= set(item)
                    or set(item) - {'path', 'sha256', 'uri'} or not relative_path(item['path'])
                    or not matches(DIGEST, item['sha256']) or item['path'] in seen
                    or ('uri' in item and (not text(item['uri']) or not item['uri'].startswith('https://')))):
                finding('invalid-evidence', gate_id)
                continue
            seen.add(item['path'])
            try:
                raw = read_file(Path(root) / item['path'], min(MAX_EVIDENCE_BYTES, MAX_TOTAL_BYTES - total))
                total += len(raw)
                if hashlib.sha256(raw).hexdigest() != item['sha256']:
                    finding('evidence-digest-mismatch', gate_id)
            except (OSError, ValueError, AttributeError):
                finding('unreadable-evidence', gate_id)
    return finish()


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError('invalid-cli')


def main(argv=None):
    try:
        parser = Parser(description=__doc__)
        parser.add_argument('--manifest', default=str(REPO / 'docs/operations/release-evidence-manifest.json'))
        parser.add_argument('--root', default=str(REPO), help='local evidence mirror root; no symlinks')
        parser.add_argument('--candidate', required=True, help='full lowercase 40-hex source SHA')
        args = parser.parse_args(argv)
        if not matches(SHA, args.candidate):
            raise ValueError('invalid-cli')
        try:
            value = json.loads(read_file(args.manifest, MAX_MANIFEST_BYTES),
                               object_pairs_hook=unique_object, parse_constant=invalid_number)
        except (OSError, ValueError, UnicodeError, RecursionError, AttributeError):
            raise ValueError('invalid-manifest') from None
        result = validate(value, args.candidate, args.root, utc_now())
        code = 0 if result['status'] == 'PASS' else 1
    except (ValueError, TypeError, OSError, RecursionError, AttributeError) as error:
        code = 2
        category = str(error) if str(error) in {'invalid-cli', 'invalid-manifest'} else 'invalid-input'
        result = {'status': 'FAIL', 'checked_gates': 0, 'owner_go': False, 'findings': [{'class': category}]}
    print(json.dumps(result, sort_keys=True))
    return code


if __name__ == '__main__':
    raise SystemExit(main())
