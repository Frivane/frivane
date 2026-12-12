#!/usr/bin/env python3
"""Offline APK attribution: locked Compose, every Gradle runtime artifact, Rust and Material."""
import argparse
import hashlib
import importlib.util
import io
from pathlib import Path
import re
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('android_locked_dependencies', Path(__file__).with_name('stage-compose-libs.py'))
DEPS = importlib.util.module_from_spec(spec); spec.loader.exec_module(DEPS)
spec = importlib.util.spec_from_file_location('android_runtime_roster', Path(__file__).with_name('android_runtime_roster.py'))
RUNTIME = importlib.util.module_from_spec(spec); spec.loader.exec_module(RUNTIME)
RUST = ROOT / 'android/app/src/main/assets/legal/RUST-THIRD-PARTY-NOTICES.txt'


def upstream_texts(raw, prefix='', depth=0):
    """Read (never extract paths) LICENSE/NOTICE from AAR and nested classes/libs JARs."""
    if depth > 2: raise ValueError('nested archive depth')
    result = []
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = archive.infolist()
        if len(infos) > 50000 or len({i.filename for i in infos}) != len(infos):
            raise ValueError('duplicate/oversized archive roster')
        for info in infos:
            if info.is_dir(): continue
            name = info.filename
            if name.startswith('/') or '..' in Path(name).parts or '\\' in name:
                raise ValueError('unsafe archive entry')
            selected = re.search(r'(?:LICENSE|LICENCE|NOTICE|COPYING)', Path(name).name, re.I)
            nested = name.endswith('.jar') and (name == 'classes.jar' or name.startswith('libs/'))
            if not selected and not nested: continue
            if info.file_size > 32 * 1024**2: raise ValueError('oversized archive attribution input')
            data = archive.read(info)
            if nested: result.extend(upstream_texts(data, prefix + name + '!/', depth + 1))
            elif selected:
                if not data or len(data) > 2 * 1024**2: raise ValueError('empty/oversized upstream notice')
                data.decode('utf-8-sig')  # Refuse rather than silently dropping bytes.
                result.append((prefix + name, data))
            if sum(len(data) for _, data in result) > 16 * 1024**2:
                raise ValueError('attribution budget')
    return result


def stage(libs, runtime, out, rows=None, runtime_rows=None):
    """runtime: {coordinate: path} for every artifact Gradle resolved for the variant."""
    rows = DEPS.load_lock() if rows is None else rows
    DEPS.verify(libs, rows, shell=True)
    # Exact pinned roster: the Gradle-pinned stdlib 2.3.20 (never the compiler's
    # fallback jar) and every transitive runtime artifact, or refuse.
    resolved = RUNTIME.checked(runtime, RUNTIME.load() if runtime_rows is None else runtime_rows)
    if hashlib.sha256(RUST.read_bytes()).hexdigest() != '21bed6313308af7968c7f93901ec71e7a230e2e3bf2739f1f3405856f2e72170':
        raise ValueError('Rust notice bytes changed; regenerate and review')
    rust = RUST.read_text()
    if 'aarch64-linux-android-jni-chrome' not in rust: raise ValueError('Android Rust notice missing')
    # Bind the generated Rust text to the current committed Cargo inputs.
    graph = ROOT / 'android/rust-notice-graph.json'
    if hashlib.sha256(graph.read_bytes()).hexdigest() != 'd992381359a70e44f3c7d8776cb9cc30714e6905c311ffb3f0a44aa0ef6aee1f':
        raise ValueError('Rust notice graph changed; review required')
    import json
    data = json.loads(graph.read_text())
    for relative, expected in data['source_pins'].items():
        if hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() != expected:
            raise ValueError('Rust notice graph stale')
    chunks = ['Frivane Android — THIRD-PARTY-NOTICES',
              'Project: MIT OR Apache-2.0. Third-party licenses are separate; see full texts below.', rust,
              'AndroidX / Compose / Kotlin / kotlinx / JetBrains annotations / Guava listenablefuture / '
              'jspecify — Apache-2.0.',
              'Material Icons (Google, google/material-design-icons): res/drawable/ic_settings.xml, Apache-2.0.',
              'https://github.com/google/material-design-icons/blob/master/LICENSE']
    files = {}
    for name in ('LICENSE-APACHE', 'LICENSE-MIT', 'NOTICE'):
        raw = (ROOT / name).read_bytes(); chunks.extend((name, raw.decode('utf-8')))
        files['legal/' + name + '.txt'] = raw
    artifacts = [(r['coordinate'], r['file'], DEPS.checked_bytes(Path(libs) / r['file'], r)) for r in rows]
    artifacts.extend(resolved)
    for coordinate, filename, raw in artifacts:
        digest = hashlib.sha256(raw).hexdigest()
        chunks.append('\n%s | %s | SHA256 %s | Apache-2.0' % (coordinate, filename, digest))
        texts = upstream_texts(raw)
        if not texts: chunks.append('No embedded LICENSE/NOTICE text found in this artifact; Apache-2.0 text included above.')
        for member, text in texts:
            sha = hashlib.sha256(text).hexdigest()
            chunks.extend(('===== %s / %s / SHA256 %s =====' % (coordinate, member, sha), text.decode('utf-8-sig')))
            files['legal/upstream/' + sha + '.txt'] = text  # Exact bytes, no invented upstream NOTICE.
    files['THIRD-PARTY-NOTICES.txt'] = ('\n\n'.join(chunks) + '\n').encode('utf-8')
    if sum(map(len, files.values())) > 32 * 1024**2: raise ValueError('APK legal assets budget')
    out = Path(out)
    if out.is_symlink(): raise ValueError('generated legal directory alias')
    out.mkdir(parents=True, exist_ok=True)
    # This is an exclusively generated directory; reject stale/unexpected files.
    for path in out.rglob('*'):
        if path.is_symlink(): raise ValueError('generated legal asset alias')
        if path.is_file() and path.relative_to(out).as_posix() not in files:
            raise ValueError('stale legal output: choose a fresh output directory')
    for relative, raw in files.items():
        path = out / relative; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw)
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--libs', type=Path, required=True)
    parser.add_argument('--runtime', action='append', default=[], metavar='COORDINATE=PATH',
                        help='one per artifact Gradle resolved for the variant; all are required')
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    try: files = stage(args.libs, RUNTIME.parse(args.runtime), args.out)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as error:
        print('APK notices refused: ' + str(error), file=sys.stderr); return 2
    print('APK notices staged; %d legal files' % len(files)); return 0


if __name__ == '__main__': raise SystemExit(main())
