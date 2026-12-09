#!/usr/bin/env python3
"""CycloneDX 1.5 SBOM bound to one exact APK. Offline; runs no tool.

Every member of the APK is listed with its SHA-256. The dependency model is the
reviewed, committed one: rust-notice-graph.json for the JNI library and the two
pinned Maven rosters for the Java code. The APK must carry the notices generated
from those same inputs, so an APK built from another tree is refused instead of
being described by this one. The same commit and APK give the same bytes.

This is an inventory. It does not check the APK signature (apksigner does) and
it is not a legal or release acceptance.
"""
import argparse
import datetime
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from urllib.parse import quote
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]
JNI = 'lib/arm64-v8a/libaegis_android_jni.so'
# The only other native code a locked artifact may bring, and which one.
NATIVE = {'lib/arm64-v8a/libandroidx.graphics.path.so': 'androidx.graphics:graphics-path'}
PACKAGES = ('assets/own/x86_64.aegispack', 'assets/own/aarch64.aegispack')
REQUIRED = ('AndroidManifest.xml', 'classes.dex', JNI, 'assets/THIRD-PARTY-NOTICES.txt',
            'assets/legal/RUST-THIRD-PARTY-NOTICES.txt', 'assets/legal/LICENSE-APACHE.txt',
            'assets/legal/LICENSE-MIT.txt', 'assets/legal/NOTICE.txt')
INPUTS = ('android/rust-notice-graph.json', 'android/compose-dependencies.json',
          'android/gradle-runtime-dependencies.json', 'LICENSE-APACHE', 'LICENSE-MIT', 'NOTICE',
          'android/app/src/main/assets/legal/RUST-THIRD-PARTY-NOTICES.txt',
          'android/scripts/generate-apk-sbom.py', 'android/scripts/stage-compose-libs.py')
MAX_APK = 512 << 20
MAX_MEMBERS = 50_000
MAX_TOTAL = 1 << 30


class Refused(ValueError):
    pass


def need(value, reason):
    if not value:
        raise Refused(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git(root, *args):
    result = subprocess.run(['git', '-C', str(root), *args], capture_output=True, timeout=30)
    need(result.returncode == 0, 'git source query failed')
    return result.stdout


def regular(path, limit):
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb') as handle:
        before = os.fstat(handle.fileno())
        need(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit,
             'refusing a non-regular, empty or oversized file')
        raw = handle.read(limit + 1)
        need(len(raw) == before.st_size, 'file changed while it was read')
    return raw


def locked_rows(root):
    spec = importlib.util.spec_from_file_location(
        'android_locked_dependencies', root / 'android/scripts/stage-compose-libs.py')
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    rows = (module.load_lock(root / 'android/compose-dependencies.json')
            + module.load_lock(root / 'android/gradle-runtime-dependencies.json'))
    need(len({row['coordinate'] for row in rows}) == len(rows), 'duplicate Maven coordinate')
    return sorted(rows, key=lambda row: row['coordinate'])


def source(root, commit):
    """The committed inputs of this exact commit, or a refusal."""
    need(re.fullmatch(r'[0-9a-f]{40}', commit) is not None, 'full source commit required')
    need(git(root, 'rev-parse', '--verify', 'HEAD').decode().strip() == commit,
         'source commit is not HEAD')
    graph = json.loads((root / INPUTS[0]).read_bytes())
    need(graph.get('schema') == 'aegis-android-rust-notice-graph/1'
         and graph.get('target') == 'aarch64-linux-android'
         and type(graph.get('packages')) is list and graph['packages'], 'Rust graph schema')
    pins = {}
    for relative in sorted({*INPUTS, *graph['source_pins']}):
        raw = (root / relative).read_bytes()
        need(git(root, 'show', commit + ':' + relative) == raw,
             'source input differs from the commit: ' + relative)
        pins[relative] = sha(raw)
    for relative, expected in graph['source_pins'].items():
        need(pins[relative] == expected, 'Rust graph is stale: ' + relative)
    return graph, pins


def members(apk):
    """{name: bytes} of the bytes already read; zipfile checks every CRC."""
    result, total = {}, 0
    with zipfile.ZipFile(io.BytesIO(apk)) as archive:
        infos = archive.infolist()
        need(0 < len(infos) <= MAX_MEMBERS, 'APK member count')
        for info in infos:
            name = info.filename
            need(name not in result and not name.startswith('/') and '\\' not in name
                 and '..' not in name.split('/') and not name.endswith('/'),
                 'duplicate or unsafe APK member')
            total += info.file_size
            need(total <= MAX_TOTAL, 'APK members are oversized')
            result[name] = archive.read(info)
    return result


def check_apk(root, files, rows):
    for name in REQUIRED:
        need(name in files, 'APK member missing: ' + name)
    native = {name for name in files if name.startswith('lib/')}
    need(native <= {JNI, *NATIVE}, 'unreviewed native library: '
         + ', '.join(sorted(native - {JNI, *NATIVE})))
    need(not any(name.endswith('.so') and name not in native for name in files),
         'native library outside lib/')
    coordinates = {row['coordinate'].rsplit(':', 1)[0] for row in rows}
    need(all(NATIVE[name] in coordinates for name in native - {JNI}),
         'native library without its locked artifact')
    for member, relative in (
            ('legal/RUST-THIRD-PARTY-NOTICES.txt',
             'android/app/src/main/assets/legal/RUST-THIRD-PARTY-NOTICES.txt'),
            ('legal/LICENSE-APACHE.txt', 'LICENSE-APACHE'),
            ('legal/LICENSE-MIT.txt', 'LICENSE-MIT'), ('legal/NOTICE.txt', 'NOTICE')):
        need(files['assets/' + member] == (root / relative).read_bytes(),
             'APK legal text is not this source: ' + member)
    notices = files['assets/THIRD-PARTY-NOTICES.txt'].decode('utf-8')
    named = re.findall(r'^([^ |\n]+:[^ |\n]+:[^ |\n]+) \| (\S+) \| SHA256 ([0-9a-f]{64}) \| Apache-2\.0$',
                       notices, re.M)
    need(sorted(named) == sorted((r['coordinate'], r['file'], r['sha256']) for r in rows),
         'APK notices name other Maven artifacts than the locked rosters')
    # stage-apk-notices.py reads that text with universal newlines.
    rust = io.StringIO(files['assets/legal/RUST-THIRD-PARTY-NOTICES.txt'].decode('utf-8'), newline=None)
    need(rust.read() in notices,
         'APK notices do not contain the Rust notices')


def licenses(expression):
    return [{'expression': expression}] if expression else []


def cargo(package):
    ref = 'pkg:cargo/%s@%s' % (quote(package['name']), quote(package['version']))
    source_name = package['source'] or ''
    registry = source_name.startswith('registry+')
    need(registry or re.fullmatch(r'third_party/[a-z0-9-]+', source_name),
         'unreviewed Rust package source: ' + source_name)
    entry = {'type': 'library', 'bom-ref': ref, 'name': package['name'],
             'version': package['version'], 'purl': ref, 'licenses': licenses(package['license']),
             'properties': [{'name': 'aegis:source', 'value': source_name}]}
    if package.get('repository'):
        entry['externalReferences'] = [{'type': 'vcs', 'url': package['repository']}]
    return entry


def maven(row):
    group, name, version = row['coordinate'].split(':')
    ref = 'pkg:maven/%s/%s@%s?type=%s' % (group, name, version, row['file'].rsplit('.', 1)[1])
    return {'type': 'library', 'bom-ref': ref, 'group': group, 'name': name, 'version': version,
            'purl': ref, 'hashes': [{'alg': 'SHA-256', 'content': row['sha256']}],
            'licenses': licenses(row['license'])}


def document(root, apk_bytes, files, commit):
    graph, pins = source(root, commit)
    rows = locked_rows(root)
    check_apk(root, files, rows)
    digest = sha(apk_bytes)
    apk_ref = 'urn:aegis:apk:' + digest
    rust = [cargo(package) for package in graph['packages']]
    java = [maven(row) for row in rows]
    parts = [{'type': 'file', 'bom-ref': 'urn:aegis:apk-member:' + quote(name, safe=''),
              'name': name, 'hashes': [{'alg': 'SHA-256', 'content': sha(raw)}],
              'properties': [{'name': 'aegis:bytes', 'value': str(len(raw))}]}
             for name, raw in sorted(files.items())]
    part_ref = {part['name']: part['bom-ref'] for part in parts}
    refs = [entry['bom-ref'] for entry in rust + java + parts]
    need(len(set(refs)) == len(refs), 'duplicate component')
    own = all(name in files for name in PACKAGES)
    dependencies = [
        {'ref': apk_ref, 'dependsOn': sorted([*part_ref.values(), *(e['bom-ref'] for e in java)])},
        {'ref': part_ref[JNI], 'dependsOn': sorted(entry['bom-ref'] for entry in rust)}]
    epoch = int(git(root, 'show', '-s', '--format=%ct', commit))
    stamp = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc)
    properties = {'aegis:source-commit': commit,
                  'aegis:source-commit-in-native-library': str(commit.encode() in files[JNI]).lower(),
                  'aegis:rust-target': graph['target'],
                  'aegis:rust-features': ','.join(graph['features']),
                  'aegis:own-server-packages': str(own).lower(),
                  'aegis:apk-signature-checked': 'false'}
    properties.update({'aegis:input:' + name: value for name, value in pins.items()})
    return {'bomFormat': 'CycloneDX', 'specVersion': '1.5',
            'serialNumber': 'urn:uuid:' + str(uuid.uuid5(uuid.NAMESPACE_URL, commit + digest)),
            'version': 1,
            'metadata': {'timestamp': stamp.strftime('%Y-%m-%dT%H:%M:%SZ'),
                         'component': {'type': 'application', 'bom-ref': apk_ref, 'name': 'AEGIS Android',
                                       'hashes': [{'alg': 'SHA-256', 'content': digest}],
                                       'licenses': licenses('MIT OR Apache-2.0')},
                         'properties': [{'name': name, 'value': properties[name]}
                                        for name in sorted(properties)]},
            'components': rust + java + parts, 'dependencies': dependencies}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apk', type=Path, required=True)
    parser.add_argument('--source-commit', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        apk_bytes = regular(args.apk, MAX_APK)
        bom = document(ROOT, apk_bytes, members(apk_bytes), args.source_commit)
        text = json.dumps(bom, sort_keys=True, indent=1, ensure_ascii=False) + '\n'
        with args.output.open('x', encoding='utf-8') as out:
            out.write(text)
    except (Refused, OSError, KeyError, UnicodeError, zipfile.BadZipFile) as error:
        print('generate-apk-sbom: refused: %s' % error, file=sys.stderr)
        return 2
    print('%s  %s' % (sha(text.encode()), args.output.name))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
