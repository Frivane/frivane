#!/usr/bin/env python3
"""Build-only composition audit. Not installed as a runtime helper.

Reads real inventory paths/feature arrays, artifact members/bytes and actual
release Cargo argument vectors. Not an SBOM, signature or build attestation.
"""
import argparse
import ast
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import stat
import tarfile
import tomllib
import zipfile

NAMES = {'aegis-client-wire', 'qa-client-wire', 'aegis-client-wire.exe', 'qa-client-wire.exe'}
TAG = b'\0AEGIS_QA_CLIENT_WIRE_ONLY_V1\0'
MAX = 512 * 1024 * 1024
BUILDERS = ('scripts/build-package-root.sh', 'scripts/build-release-bundle.sh',
            'scripts/build-deb-package.sh', 'scripts/build-split-deb-packages.sh',
            'scripts/build-portable-split-deb.sh', 'scripts/build-macos-client-tarball.sh',
            'tools/macos/aegis-network-extension/packaging/build-sign-notarize.sh')


def check_name(name):
    if PurePosixPath(str(name).replace('\\', '/')).name in NAMES:
        raise ValueError('QA wire target in shipping inventory')


def check_features(features):
    if type(features) is not list or any(type(value) is not str for value in features):
        raise ValueError('invalid shipping feature list')
    for value in features:
        for feature in value.replace(',', ' ').split():
            if feature.split('/')[-1].strip('?') == 'qa-client-wire':
                raise ValueError('QA wire feature in shipping build')


def check_blob(name, raw):
    check_name(name)
    if TAG in raw:
        raise ValueError('QA wire executable bytes in shipping payload (possibly renamed)')


def check_stream(name, stream):
    check_name(name)
    tail, count = b'', 0
    while block := stream.read(65536):
        count += len(block)
        if count > MAX:
            raise ValueError('composition member exceeds512MiB')
        check_blob(name, tail + block)
        tail = block[-(len(TAG) - 1):]


def check_manifest(value):
    if isinstance(value, dict):
        for key, child in value.items():
            check_name(key)
            if key == 'features':
                check_features(child)
            else:
                check_manifest(child)
    elif isinstance(value, list):
        for child in value:
            check_manifest(child)
    elif isinstance(value, str):
        check_name(value)


def check_tree(root):
    count = 0
    for directory, dirs, files in os.walk(root, followlinks=False):
        for name in dirs + files:
            count += 1
            if count > 100000:
                raise ValueError('composition roster bound')
            path = Path(directory) / name
            check_name(name)
            if path.is_symlink():
                check_name(os.readlink(path))
                if path.is_file():
                    with path.open('rb') as stream:
                        check_stream(name, stream)
                continue
            if stat.S_ISREG(path.lstat().st_mode):
                with path.open('rb') as stream:
                    check_stream(name, stream)
                if name.endswith('.manifest.json') or name == 'assembly.json':
                    if path.stat().st_size > 8 * 1024**2:
                        raise ValueError('composition manifest bound')
                    check_manifest(json.loads(path.read_bytes()))


def check_tar(stream):
    total = 0
    with tarfile.open(fileobj=stream, mode='r|*') as archive:
        for index, member in enumerate(archive):
            if index >= 100000 or member.size > MAX or member.size < 0:
                raise ValueError('composition archive member bound')
            total += member.size
            if total > 2 * 1024**3:
                raise ValueError('composition archive total bound')
            check_name(member.name)
            if member.issym() or member.islnk():
                check_name(member.linkname)
            elif member.isfile():
                with archive.extractfile(member) as item:
                    check_stream(member.name, item)
            elif not member.isdir():
                raise ValueError('composition special member')


def check_deb(path):
    if path.stat().st_size > MAX:
        raise ValueError('DEB composition bound')
    raw = path.read_bytes()
    if not raw.startswith(b'!<arch>\n'):
        raise ValueError('DEB ar magic')
    offset, found = 8, False
    while offset < len(raw):
        header = raw[offset:offset + 60]
        if len(header) != 60 or header[58:] != b'`\n':
            raise ValueError('DEB ar header')
        size = int(header[48:58])
        offset += 60
        if size < 0 or offset + size > len(raw):
            raise ValueError('DEB ar length')
        name = header[:16].decode().strip().rstrip('/')
        if name.startswith('data.tar'):
            if found or name not in ('data.tar', 'data.tar.gz', 'data.tar.xz', 'data.tar.bz2'):
                raise ValueError('DEB unsupported/duplicate data archive; inspect extracted root instead')
            check_tar(io.BytesIO(raw[offset:offset + size]))
            found = True
        offset += size + size % 2
    if not found:
        raise ValueError('DEB data inventory missing')


def check_artifact(path):
    check_name(path.name)
    if not path.is_dir() and not path.is_file():
        raise ValueError('composition input must be a regular artifact or directory')
    if path.is_dir():
        check_tree(path)
    elif path.name.endswith('.deb'):
        check_deb(path)
    elif path.name.endswith(('.tar', '.tar.gz', '.tgz', '.tar.xz')):
        with path.open('rb') as stream:
            check_tar(stream)
    elif path.name.endswith('.zip'):
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
            if len(entries) > 100000 or sum(row.file_size for row in entries) > 2 * 1024**3:
                raise ValueError('ZIP composition bound')
            for row in entries:
                check_name(row.filename)
                with archive.open(row) as stream:
                    check_stream(row.filename, stream)
    elif path.name.endswith('.json'):
        if path.stat().st_size > 8 * 1024**2:
            raise ValueError('composition manifest bound')
        check_manifest(json.loads(path.read_bytes()))
    else:
        with path.open('rb') as stream:
            check_stream(path.name, stream)  # AEGISOWN1 embeds uncompressed server bytes.


def case_features(text):
    lines, active, depth, result = text.splitlines(), False, 0, []
    for line in lines:
        value = line.strip()
        if not active and value == 'case "$BUILD_FEATURES" in':
            active, depth = True, 1
            continue
        if not active:
            continue
        if value.startswith('case '):
            depth += 1
        if value == 'esac':
            depth -= 1
            if not depth:
                active = False
                continue
        if depth == 1 and value.startswith('*)') and not re.match(r'\*\)\s+die\b', value):
            raise ValueError('shipping feature selector has permissive wildcard')
        arm = re.fullmatch(r'([A-Za-z0-9_,|:-]+)\)(?:\s+.*)?', value)
        if depth == 1 and arm:
            result.extend(arm[1].split('|'))
    if not result:
        raise ValueError('dynamic feature selector has no audited cases')
    for value in result:
        check_features([value])
    return result


def check_build_commands(text):
    lines, observed = text.splitlines(), []
    for i, line in enumerate(lines):
        if line.lstrip().startswith('#'):
            continue
        match = re.search(r'(?:\bcargo|"?\$\{CARGO_BIN\}"?)\s+(build|run)\b', line)
        if not match:
            continue
        command = line[match.start():]
        for following in lines[i + 1:]:
            if command.rstrip().endswith('\\') or following.lstrip().startswith(('--', '-p ')):
                command = command.rstrip(' \\') + ' ' + following.strip()
            else:
                break
        if match[1] == 'run':
            command = command.split(' -- ', 1)[0]
        words = shlex.split(command.replace('"${CARGO_BIN}"', 'cargo'), comments=True)
        words = [word.rstrip(')') for word in words]
        if '--all-features' in words:
            raise ValueError('all-features not a shipping profile')
        features = []
        for at, word in enumerate(words):
            if word in ('--features', '-F'):
                features.append(words[at + 1])
            elif word.startswith('--features='):
                features.append(word.split('=', 1)[1])
            elif word.startswith('-F') and len(word) > 2:
                features.append(word[2:])
            if word == '--bin':
                check_name(words[at + 1])
            elif word.startswith('--bin='):
                check_name(word.split('=', 1)[1])
        for feature in features:
            if '$' in feature:
                if feature not in ('$BUILD_FEATURES', '${BUILD_FEATURES}'):
                    raise ValueError('unknown dynamic shipping feature set')
                case_features(text)
            else:
                check_features([feature])
        observed.append(words)
    return observed


def check_sources(root):
    measure = tomllib.loads((root / 'tools/measure/Cargo.toml').read_text())
    target = [row for row in measure['bin'] if row['name'] == 'aegis-client-wire']
    if len(target) != 1 or target[0].get('required-features') != ['qa-client-wire']:
        raise ValueError('QA wire target lost required-feature gate')
    pending = list(measure.get('features', {}).get('default', []))
    seen = set()
    while pending:
        value = pending.pop()
        check_features([value])
        if value not in seen:
            seen.add(value)
            pending.extend(measure['features'].get(value, []))
    profiles = {}
    for name in BUILDERS:
        profiles[name] = check_build_commands((root / name).read_text())
    rust = (root / 'tools/measure/src/release_artifacts.rs').read_text()
    match = re.search(r'const HELPER_SCRIPTS:.*?=\s*&\[(.*?)\];', rust, re.S)
    if match is None:
        raise ValueError('release helper inventory missing')
    helpers = ast.literal_eval('[' + match[1] + ']')
    for path in helpers:
        check_name(path)
    shell = (root / 'scripts/build-package-root.sh').read_text()
    for name in ('HELPER_SCRIPTS', 'WIDE_HELPER_SCRIPTS'):
        match = re.search(r'^' + name + r'=\((.*?)^\)', shell, re.S | re.M)
        if match is None:
            raise ValueError('package-root helper inventory missing')
        for path in shlex.split(match[1], comments=True):
            check_name(path)
    if not profiles['scripts/build-package-root.sh'] or not profiles['scripts/build-release-bundle.sh']:
        raise ValueError('shipping compiler command inventory empty')
    return profiles


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source-root', type=Path)
    p.add_argument('--artifact', type=Path, action='append', default=[])
    p.add_argument('--messages', type=Path, action='append', default=[])
    args = p.parse_args()
    try:
        if not (args.source_root or args.artifact or args.messages):
            raise ValueError('composition inputs required')
        if args.source_root:
            check_sources(args.source_root)
        for path in args.artifact:
            check_artifact(path)
        for path in args.messages:
            if not path.is_file() or path.stat().st_size > 32 * 1024**2:
                raise ValueError('compiler message bound')
            for line in path.read_text().splitlines():
                check_manifest(json.loads(line))
    except (ValueError, OSError, KeyError, IndexError, TypeError, RecursionError, tarfile.TarError, zipfile.BadZipFile):
        print(json.dumps({'status': 'REFUSED', 'qualified': False}))
        return 1
    print(json.dumps({'status': 'composition_checked', 'qualified': False, 'compiler_executed': False}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
