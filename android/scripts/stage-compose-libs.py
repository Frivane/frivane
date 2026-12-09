#!/usr/bin/env python3
"""Stage only the committed offline Android artifacts; never resolve/download."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

LOCK = Path(__file__).resolve().parents[1] / 'compose-dependencies.json'
CACHE = Path.home() / '.gradle/caches/modules-2/files-2.1'
OUT = Path.home() / 'aegis-agents/android-r1-compose-libs'


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise ValueError('duplicate manifest key')
        result[key] = value
    return result


def load_lock(path=LOCK):
    data = json.loads(Path(path).read_text(), object_pairs_hook=unique)
    if data.get('schema') != 'aegis-android-offline-dependencies/1': raise ValueError('dependency schema')
    rows = data['artifacts']; names = set(); coords = set()
    if not isinstance(rows, list) or not rows: raise ValueError('empty dependency lock')
    for row in rows:
        if (set(row) != {'coordinate', 'file', 'bytes', 'sha256', 'license'} or
                not re.fullmatch(r'[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+', row['coordinate']) or
                not re.fullmatch(r'[A-Za-z0-9_.+-]+\.(?:aar|jar)', row['file']) or
                not re.fullmatch(r'[0-9a-f]{64}', row['sha256']) or
                type(row['bytes']) is not int or not 0 < row['bytes'] <= 64 * 1024**2 or
                row['license'] != 'Apache-2.0' or row['file'] in names or row['coordinate'] in coords):
            raise ValueError('invalid dependency entry')
        names.add(row['file']); coords.add(row['coordinate'])
    return rows


def checked_bytes(path, row):
    path = Path(path)
    if path.is_symlink() or not path.is_file(): raise ValueError('dependency is not a regular file')
    if path.stat().st_size != row['bytes']: raise ValueError('dependency size mismatch: ' + row['file'])
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != row['sha256']: raise ValueError('dependency SHA mismatch: ' + row['file'])
    return raw


def verify(directory, rows, *, shell=False):
    directory = Path(directory)
    if directory.is_symlink(): raise ValueError('dependency directory alias')
    expected = {r['file'] for r in rows}
    actual = {p.name for p in directory.iterdir() if p.suffix in ('.aar', '.jar')}
    if shell: actual.discard('aegis-shell.jar')  # Own compiled source, not a third-party artifact.
    if actual != expected: raise ValueError('dependency roster mismatch')
    for row in rows: checked_bytes(directory / row['file'], row)


def stage(cache, output, rows):
    cache, output = Path(cache), Path(output)
    if output.is_symlink(): raise ValueError('staged directory alias')
    selected = []
    # Validate every input before changing the destination. No fallback versions.
    for row in rows:
        group, module, version = row['coordinate'].split(':')
        candidates = list((cache / group / module / version).glob('*/' + row['file']))
        if not candidates: raise ValueError('missing locked offline artifact: ' + row['coordinate'])
        for path in candidates: checked_bytes(path, row)
        selected.append((candidates[0], row))
    output.mkdir(parents=True, exist_ok=True)
    for path in output.iterdir():
        if path.is_symlink(): raise ValueError('staged dependency alias')
        if path.suffix in ('.aar', '.jar') and path.name not in {r['file'] for r in rows}:
            raise ValueError('unexpected staged dependency')
    for path, row in selected:
        # Write the exact bytes just verified, then verify the resulting roster.
        (output / row['file']).write_bytes(checked_bytes(path, row))
    verify(output, rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cache', type=Path, default=CACHE)
    parser.add_argument('--out', type=Path, default=OUT)
    parser.add_argument('--lock', type=Path, default=LOCK)
    parser.add_argument('--verify', type=Path)
    parser.add_argument('--allow-shell', action='store_true')
    args = parser.parse_args()
    try:
        rows = load_lock(args.lock)
        if args.verify: verify(args.verify, rows, shell=args.allow_shell)
        else: stage(args.cache, args.out, rows)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print('Android dependency staging refused: ' + str(error), file=sys.stderr); return 2
    print('Verified %d pinned Android artifacts' % len(rows)); return 0


if __name__ == '__main__': raise SystemExit(main())
