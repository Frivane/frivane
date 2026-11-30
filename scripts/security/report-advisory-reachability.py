#!/usr/bin/env python3
"""Which shipping feature profiles reach the crates behind admitted advisories.

For every packaging/CI feature profile this runs
`cargo tree --locked --offline -e normal,build -p <root> --target <triple>
[--no-default-features] [--features ...] -i <crate>@<version>` for each locked
version of the named crates (default: defmt, proc-macro-error2, rsa, russh).
It records facts only: whether the version is in the profile's resolved
normal/build graph and the first dependency path to the root. Accepting an
advisory remains an owner decision; a lock-only package is not reachable code,
and a reachable one is not proven exploitable.

Nothing is built or fetched. Every command, its exit code, timeout and output
are kept under a new output directory; failures do not skip later queries.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import tomllib

ROOT = Path(__file__).resolve().parents[2]
WORKSPACE = 'Cargo.toml'
EXTENSION = 'tools/macos/aegis-network-extension/Cargo.toml'
CLIENT = 'raw-socket,chrome-like-tls,chrome-like-quic'
CRATES = ('defmt', 'proc-macro-error2', 'rsa', 'russh')
ALL = '*all*'


def profiles():
    """(name, manifest, package, target, no_default_features, features, origin)."""
    rows = []
    for arch, target in (('x64', 'x86_64-unknown-linux-gnu'), ('arm64', 'aarch64-unknown-linux-gnu')):
        rows += [
            (f'linux-{arch}-client', WORKSPACE, 'aegis-client', target, False, CLIENT,
             'scripts/build-package-root.sh (DEB/RPM), scripts/build-release-bundle.sh'),
            (f'linux-{arch}-server', WORKSPACE, 'aegis-server', target, True, '',
             'scripts/build-package-root.sh --no-default-features'),
            (f'linux-{arch}-provision', WORKSPACE, 'aegis-provision', target, False, '',
             'THIRD-PARTY-NOTICES linux provision scope'),
            (f'linux-{arch}-client-sfu-private', WORKSPACE, 'aegis-client', target, True,
             CLIENT + ',sfu-media-vp8', 'scripts/qa/build-linux-sfu-private-bundle.py'),
            (f'linux-{arch}-server-sfu-private', WORKSPACE, 'aegis-server', target, True,
             'sfu-media-vp8', 'scripts/qa/build-linux-sfu-private-bundle.py'),
            (f'linux-{arch}-geneva-bridge', WORKSPACE, 'aegis-geneva', target, False, 'live-linux',
             'scripts/build-release-bundle.sh'),
            (f'linux-{arch}-measure', WORKSPACE, 'aegis-measure', target, False, '',
             'scripts/build-release-bundle.sh'),
            (f'linux-{arch}-transport-lab', WORKSPACE, 'aegis-transport-lab', target, False, '',
             'scripts/build-release-bundle.sh'),
        ]
    for arch, target in (('arm64', 'aarch64-apple-darwin'), ('x64', 'x86_64-apple-darwin')):
        rows += [
            (f'macos-{arch}-client', WORKSPACE, 'aegis-client', target, False,
             'chrome-like-tls,chrome-like-quic', 'THIRD-PARTY-NOTICES macOS client scope'),
            (f'macos-{arch}-provision', WORKSPACE, 'aegis-provision', target, False, '',
             'Own Server window libaegis_provision.dylib'),
        ]
        for suffix, features in (('', 'apple'), ('-vp8', 'apple,sfu-media-vp8'),
                                 ('-vp8-quic', 'apple,sfu-media-vp8,enrolled-quic')):
            rows.append((f'macos-{arch}-extension{suffix}', EXTENSION, 'aegis-network-extension',
                         target, False, features, 'THIRD-PARTY-NOTICES macOS extension scope'))
    for arch, target in (('x64', 'x86_64-pc-windows-msvc'), ('arm64', 'aarch64-pc-windows-msvc')):
        origin = '.github/workflows/ci.yml "Build Windows test binaries"'
        rows += [
            (f'windows-{arch}-client', WORKSPACE, 'aegis-client', target, True,
             'chrome-like-tls,chrome-like-quic', origin),
            (f'windows-{arch}-winctl', WORKSPACE, 'aegis-winctl', target, True, '', origin),
        ]
    rows.append(('android-arm64-jni', WORKSPACE, 'aegis-android-jni', 'aarch64-linux-android', False,
                 '', 'aegis-android-jni (mobile branch, no shipped Android VPN)'))
    # Supersets: every member, every feature, every target, every edge kind
    # (as scripts/test-cargo-audit-policy-contract.sh asks of the graph).
    rows += [('superset-workspace', WORKSPACE, ALL, 'all', False, ALL,
              'all workspace members, --all-features, --target all, -e all'),
             ('superset-extension', EXTENSION, 'aegis-network-extension', 'all', False, ALL,
              'macOS extension, --all-features, --target all, -e all')]
    return rows


def locked_versions(root, manifest, name):
    lock = (root / manifest).parent / 'Cargo.lock'
    return sorted(package['version'] for package in tomllib.loads(lock.read_text())['package']
                  if package['name'] == name)


def first_path(tree):
    """Inverted tree: the first chain from the queried crate down to a root."""
    chain = []
    for line in tree.splitlines():
        match = re.match(r'^((?:[│ ] {3}|[├└]── )*)(\S.*)$', line)
        if not match or not line.strip():
            continue
        depth = len(match.group(1)) // 4
        if depth != len(chain):
            if depth < len(chain):
                break
            continue
        chain.append(re.sub(r' \(/[^)]*\)', '', match.group(2)).replace(' (*)', ''))
    return ' <- '.join(chain)


def query(root, out, profile, crate, version, deadline, runner=subprocess.run):
    name, manifest, package, target, no_default, features, _ = profile
    argv = ['cargo', 'tree', '--locked', '--offline', '--manifest-path', str(root / manifest)]
    argv += ['--workspace'] if package == ALL else ['-p', package]
    argv += ['--target', target, '-e', 'all' if features == ALL else 'normal,build']
    if no_default:
        argv.append('--no-default-features')
    if features == ALL:
        argv.append('--all-features')
    elif features:
        argv += ['--features', features]
    argv += ['-i', f'{crate}@{version}']
    stem = out / 'queries' / f'{name}--{crate}@{version}'
    remaining = deadline - time.monotonic()
    row = {'profile': name, 'crate': crate, 'version': version, 'argv': argv, 'timeout': 180}
    if remaining <= 0:
        row.update(rc=None, state='not-run-deadline')
        return row
    try:
        done = runner(argv, cwd=root, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                      timeout=min(180, remaining), env={**os.environ, 'CARGO_NET_OFFLINE': 'true'})
        rc, stdout, stderr = done.returncode, done.stdout, done.stderr
    except subprocess.TimeoutExpired as error:
        rc, stdout, stderr = 124, error.stdout or '', error.stderr or ''
        stdout = stdout.decode(errors='replace') if isinstance(stdout, bytes) else stdout
        stderr = (stderr.decode(errors='replace') if isinstance(stderr, bytes) else stderr) + '\ntimeout'
    for suffix, text in (('.stdout', stdout), ('.stderr', stderr)):
        with open(str(stem) + suffix, 'x') as handle:
            handle.write(text)
    row['rc'] = rc
    row['stdout_sha256'] = hashlib.sha256(stdout.encode()).hexdigest()
    if rc == 0 and stdout.startswith(f'{crate} v{version}'):
        row.update(state='reachable', path=first_path(stdout))
    elif rc == 101 and 'did not match any packages' in stderr:
        row['state'] = 'absent-from-profile-graph'
    elif rc == 0 and not stdout.strip() and 'nothing to print' in stderr:
        # The package spec matches Cargo's dependency resolve (the lock keeps
        # optional dependencies) but the feature graph has no edge to it.
        row['state'] = 'matched-without-feature-graph-edge'
    else:
        row['state'] = 'error'
    return row


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--output', type=Path, required=True, help='new directory')
    parser.add_argument('--source-root', type=Path, default=ROOT)
    parser.add_argument('--crate', action='append', dest='crates')
    args = parser.parse_args(argv)
    root = args.source_root.resolve()
    out = args.output
    out.mkdir(mode=0o700)
    (out / 'queries').mkdir()
    crates = tuple(args.crates or CRATES)
    locks = {manifest: (root / manifest).parent / 'Cargo.lock' for manifest in (WORKSPACE, EXTENSION)}
    before = {str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
              for path in locks.values()}
    tools = {}
    for tool in (['cargo', '--version'], ['rustc', '--version']):
        done = subprocess.run(tool, cwd=root, capture_output=True, text=True, timeout=60)
        tools[tool[0]] = done.stdout.strip() or f'rc={done.returncode}'
    deadline = time.monotonic() + 3000
    results = []
    for profile in profiles():
        for crate in crates:
            versions = locked_versions(root, profile[1], crate)
            if not versions:
                results.append({'profile': profile[0], 'crate': crate, 'version': None,
                                'state': 'not-in-lock', 'rc': None})
            for version in versions:
                results.append(query(root, out, profile, crate, version, deadline))
    after = {str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
             for path in locks.values()}
    report = {'schema': 'aegis-advisory-reachability-v1', 'source_root': str(root),
              'locks_before': before, 'locks_after': after, 'tools': tools,
              'edges': 'normal,build', 'crates': list(crates),
              'profiles': [dict(zip(('name', 'manifest', 'package', 'target', 'no_default_features',
                                     'features', 'origin'), row)) for row in profiles()],
              'results': results}
    with open(out / 'reachability.json', 'x') as handle:
        json.dump(report, handle, indent=2, sort_keys=True); handle.write('\n')
    lines = ['| profile | target | features | ' + ' | '.join(crates) + ' |',
             '|---|---|---|' + '---|' * len(crates)]
    for profile in profiles():
        cells = []
        for crate in crates:
            rows = [row for row in results if row['profile'] == profile[0] and row['crate'] == crate]
            text = []
            for row in rows:
                if row['state'] == 'reachable':
                    text.append(f"YES {row['version']}: {row['path']}")
                elif row['state'] == 'absent-from-profile-graph':
                    text.append(f"no ({row['version']} lock-only)")
                elif row['state'] == 'matched-without-feature-graph-edge':
                    text.append(f"no ({row['version']} in resolve, no graph edge)")
                elif row['state'] == 'not-in-lock':
                    text.append('no (not in lock)')
                else:
                    text.append(f"ERROR {row['version']} rc={row['rc']}")
            cells.append('; '.join(text))
        features = ('--no-default-features ' if profile[4] else '') + (
            '--all-features -e all' if profile[5] == ALL else profile[5] or 'default')
        lines.append(f'| {profile[0]} | {profile[3]} | {features} | ' + ' | '.join(cells) + ' |')
    with open(out / 'reachability.md', 'x') as handle:
        handle.write('\n'.join(lines) + '\n')
    errors = [row for row in results if row['state'] not in
              ('reachable', 'absent-from-profile-graph', 'matched-without-feature-graph-edge',
               'not-in-lock')]
    print(f"{out / 'reachability.md'}: {len(results)} queries, {len(errors)} errors, "
          f"locks unchanged: {before == after}")
    return 1 if errors or before != after else 0


if __name__ == '__main__':
    sys.exit(main())
