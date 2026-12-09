#!/usr/bin/env python3
"""Refresh source-bound Cargo scopes, retaining the reviewed notice superset.

Run cargo fetch --locked for both workspaces first. This tool discovers graphs
through the notice generator; license texts are still emitted and verified by
generate-third-party-notices.py --write/--check, never by this importer.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def merge(document, live, bindings, locks, commit):
    """Keep every audited membership, including the independent Android graph."""
    result = dict(document)
    packages = {}
    for row in document['packages']:
        key = row['name'], row['version'], row['source']
        if key in packages:
            raise ValueError('duplicate previous notice identity')
        packages[key] = set(row['scopes'])
    for key, entry in live.items():
        packages.setdefault(key, set()).update(entry['scopes'])
    checksums = dict(document['registry_checksums'])
    for lock in locks:
        for row in tomllib.loads(lock.decode())['package']:
            if row.get('source') != 'registry+https://github.com/rust-lang/crates.io-index':
                continue
            key = row['name'] + ' ' + row['version']
            if key in checksums and checksums[key] != row['checksum']:
                raise ValueError('conflicting locked notice archive checksum')
            checksums[key] = row['checksum']
    rows = [dict(name=key[0], version=key[1], source=key[2], scopes=sorted(scopes))
            for key, scopes in sorted(packages.items())]
    closures = {}
    checked = set(document.get('scope_closures', {}))
    checked.update(scope for entry in live.values() for scope in entry['scopes']
                   if scope.endswith('-desktop'))
    for scope in sorted(checked):
        closures[scope] = [{key: row[key] for key in ('name', 'version', 'source')}
                           for row in rows if scope in row['scopes']]
    result.update(source_commit=commit, source_bindings=dict(sorted(bindings.items())),
                  description='Live Cargo normal/build scopes plus the retained audited superset. Not a shipping SBOM.',
                  registry_checksums=dict(sorted(checksums.items())), packages=rows,
                  scope_closures=closures)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT / 'packaging/notices/scope-inventory.json')
    args = parser.parse_args()
    notices = load('notice_generator', ROOT / 'scripts/generate-third-party-notices.py')
    scopes = load('notice_scopes', ROOT / 'scripts/lib/notice_scope_inventory.py')
    document = json.loads(notices.SCOPE_INVENTORY.read_text())
    if document['schema'] != 'aegis-notice-scope-inventory-v1':
        raise ValueError('unknown notice scope inventory')
    required = scopes.MEMBER_BINDINGS.required_inputs(ROOT, scopes.source_bytes)
    bindings = {name: hashlib.sha256(scopes.source_bytes(ROOT / name)).hexdigest()
                for name in sorted(required)}
    live = notices.collect_scope_entries()
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    result = merge(document, live, bindings,
                   [scopes.source_bytes(path) for path in notices.LOCKS], commit)
    if any(hashlib.sha256(scopes.source_bytes(ROOT / name)).hexdigest() != expected
           for name, expected in bindings.items()):
        raise ValueError('notice inputs changed during Cargo discovery')
    # Validate the candidate through the normal archive/checksum custody path
    # before replacing the source ledger. Failed candidates remain separate.
    candidate = args.output.with_name(args.output.name + '.candidate')
    candidate.write_text(json.dumps(result, indent=2) + '\n')
    scopes.load(ROOT, candidate)
    candidate.replace(args.output)
    print(f'PASS: refreshed Cargo scopes; packages={len(result["packages"])}; source={commit}')


if __name__ == '__main__':
    main()
