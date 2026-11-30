#!/usr/bin/env python3
"""Import the supplied read-only audit's graph evidence; no Cargo or network.

The old 16-scope inventory is preserved as an intentional metadata superset;
audited normal+build closures add Windows, Android chrome and Linux tools.
No raw metadata or local host path is copied into the normalized ledger.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = 'registry+https://github.com/rust-lang/crates.io-index'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, default=ROOT / 'packaging/notices/scope-inventory.json')
    args = parser.parse_args()
    checks = {}
    for line in (args.audit_dir / 'SHA256SUMS').read_text().splitlines():
        match = re.match(r'([0-9a-f]{64})\s+\*?(.+)', line)
        if match:
            checks[match[2].removeprefix('./')] = match[1]
    used = {}
    def evidence(relative):
        raw = (args.audit_dir / relative).read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if checks.get(relative) != digest:
            raise ValueError('audit evidence checksum missing/mismatched: ' + relative)
        used[relative] = digest
        return raw
    baseline = evidence('raw/tpn/rc-625a7e12.txt').decode()
    for label, relative in [('Cargo.lock SHA-256', 'Cargo.lock'),
                            ('macOS extension Cargo.lock SHA-256', 'tools/macos/aegis-network-extension/Cargo.lock')]:
        if label + ': ' + hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() not in baseline:
            raise ValueError('audit baseline lock differs from current tree')
    packages = {}
    def add(name, version, source, scopes):
        if source != REGISTRY and not re.fullmatch(r'third_party/[A-Za-z0-9_-]+', source):
            raise ValueError('unexpected audit package origin')
        packages.setdefault((name, version, source), set()).update(scopes)
    table = baseline.split('name | version | source | SPDX license expression | scopes | upstream license files\n', 1)[1].split('\n\n', 1)[0]
    for line in table.splitlines():
        name, version, source, _, scopes, _ = line.split(' | ')
        add(name, version, source, scopes.split(','))
    root_metadata = json.loads(evidence('raw/deny-sweep/rc-625a7e12/metadata-root-allfeat.json'))
    android_metadata = json.loads(evidence('android-graph/metadata-aarch64-linux-android-chrome.json'))
    def tree(relative, scope, metadata):
        selected = {}
        for package in metadata['packages']:
            selected.setdefault((package['name'], package['version']), []).append(package)
        for line in evidence(relative).decode().splitlines():
            match = re.match(r'^(\S+) v([^\s|]+)', line)
            if not match:
                continue
            candidates = selected.get(match.groups(), [])
            if len(candidates) != 1:
                raise ValueError('ambiguous audit tree package: ' + match[1])
            package = candidates[0]
            origin = package['source']
            if origin is None:
                path = package['manifest_path']
                if '/third_party/' not in path:
                    continue
                origin = 'third_party/' + path.split('/third_party/', 1)[1].split('/', 1)[0]
            add(package['name'], package['version'], origin, [scope])
    for arch, target in [('x64', 'x86_64-pc-windows-msvc'), ('arm64', 'aarch64-pc-windows-msvc')]:
        for package in ['client', 'winctl']:
            tree(f'raw/tree-sweep/rc-625a7e12/windows-{package}@{target}@normal+build.txt',
                 f'windows-{arch}-{package}', root_metadata)
    for arch, target in [('x64', 'x86_64-unknown-linux-gnu'), ('arm64', 'aarch64-unknown-linux-gnu')]:
        for package in ['measure', 'transport-lab', 'geneva-bridge']:
            tree(f'raw/tree-sweep/rc-625a7e12/linux-{package}@{target}@normal+build.txt',
                 f'linux-{arch}-{package}', root_metadata)
    tree('android-graph/tree-aarch64-linux-android-chrome-normal-build.txt',
         'android-arm64-jni-chrome', android_metadata)
    # Every Cargo manifest and both lock files are source-bound. Never pin the
    # output notice/installer here: text-only regeneration must not be circular.
    names = subprocess.check_output(['git', 'ls-files', '-z', '--', '*Cargo.toml', '*Cargo.lock'], cwd=ROOT).decode().split('\0')
    bindings = {}
    for name in filter(None, names):
        current = (ROOT / name).read_bytes()
        audited = subprocess.check_output(['git', 'show', '625a7e12:' + name], cwd=ROOT)
        if current != audited:
            raise ValueError('source manifest differs from audited baseline: ' + name)
        bindings[name] = hashlib.sha256(current).hexdigest()
    android_lock = subprocess.check_output(['git', 'show', 'f6ac8df1:Cargo.lock'], cwd=ROOT)
    registry = {}
    for raw in [(ROOT / 'Cargo.lock').read_bytes(), (ROOT / 'tools/macos/aegis-network-extension/Cargo.lock').read_bytes(), android_lock]:
        for package in tomllib.loads(raw.decode())['package']:
            if package.get('source') != REGISTRY:
                continue
            key = package['name'] + ' ' + package['version']
            if key in registry and registry[key] != package['checksum']:
                raise ValueError('conflicting locked crate checksum')
            registry[key] = package['checksum']
    result = {'schema': 'aegis-notice-scope-inventory-v1',
              'description': 'Audited Cargo normal/build scope union; old optional metadata supersets retained. Not a shipping SBOM.',
              'source_commit': '625a7e12c76ce6c2c137216e05a8c0708d302288',
              'source_bindings': dict(sorted(bindings.items())),
              'external_android': {'source_commit': 'f6ac8df1', 'feature': 'chrome',
                                   'target': 'aarch64-linux-android',
                                   'cargo_lock_sha256': hashlib.sha256(android_lock).hexdigest()},
              'audit_inputs': dict(sorted(used.items())),
              'registry_checksums': dict(sorted(registry.items())),
              'packages': [dict(name=k[0], version=k[1], source=k[2], scopes=sorted(scopes))
                           for k, scopes in sorted(packages.items())]}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print('PASS: imported audited notice scopes; packages=' + str(len(packages)))


if __name__ == '__main__':
    main()
