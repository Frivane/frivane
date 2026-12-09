#!/usr/bin/env python3
"""APK SBOM: bound to the exact APK, the committed rosters and the notices inside."""
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
import warnings
import zipfile

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('generate_apk_sbom',
                                              Path(__file__).with_name('generate-apk-sbom.py'))
SBOM = importlib.util.module_from_spec(spec); spec.loader.exec_module(SBOM)
COMMIT = 'a' * 40


def apk_members():
    rust = (ROOT / 'android/app/src/main/assets/legal/RUST-THIRD-PARTY-NOTICES.txt').read_bytes()
    lines = ['%s | %s | SHA256 %s | Apache-2.0' % (r['coordinate'], r['file'], r['sha256'])
             for r in SBOM.locked_rows(ROOT)]
    files = {'AndroidManifest.xml': b'manifest', 'classes.dex': b'dex', SBOM.JNI: b'elf',
             'lib/arm64-v8a/libandroidx.graphics.path.so': b'elf2',
             'assets/legal/RUST-THIRD-PARTY-NOTICES.txt': rust,
             # As stage-apk-notices.py writes it: universal newlines.
             'assets/THIRD-PARTY-NOTICES.txt': rust.replace(b'\r\n', b'\n') + ('\n\n'.join(lines) + '\n').encode()}
    for name in ('LICENSE-APACHE', 'LICENSE-MIT', 'NOTICE'):
        files['assets/legal/%s.txt' % name] = (ROOT / name).read_bytes()
    return files


def pack(files, extra=()):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w') as out:
        for name, raw in [*files.items(), *extra]:
            info = zipfile.ZipInfo(name); info.external_attr = 0o644 << 16
            with warnings.catch_warnings():
                warnings.simplefilter('ignore'); out.writestr(info, raw)
    return stream.getvalue()


class ApkSbom(unittest.TestCase):
    def setUp(self):
        # Contract of document(): committed inputs. Here the working files are
        # the commit, so an uncommitted edit of this branch can be tested too.
        self.real = SBOM.git
        def fake(root, *args):
            if args[0] == 'rev-parse': return COMMIT.encode() + b'\n'
            if args[:2] == ('show', '-s'): return b'1700000000\n'
            return (root / args[1].split(':', 1)[1]).read_bytes()
        SBOM.git = fake
        self.addCleanup(setattr, SBOM, 'git', self.real)

    def build(self, files, extra=(), commit=COMMIT):
        raw = pack(files, extra)
        return SBOM.document(ROOT, raw, SBOM.members(raw), commit)

    def refused(self, text, files, extra=(), commit=COMMIT):
        with self.assertRaisesRegex(SBOM.Refused, text): self.build(files, extra, commit)

    def test_components_are_bound_and_deterministic(self):
        files = apk_members()
        first, second = self.build(files), self.build(files)
        self.assertEqual(json.dumps(first), json.dumps(second))
        self.assertEqual(first['metadata']['component']['hashes'][0]['content'], SBOM.sha(pack(files)))
        by_name = {c['name']: c for c in first['components'] if c['type'] == 'file'}
        self.assertEqual(set(by_name), set(files))
        for name, raw in files.items():
            self.assertEqual(by_name[name]['hashes'][0]['content'], SBOM.sha(raw))
        graph = json.loads((ROOT / 'android/rust-notice-graph.json').read_bytes())
        purls = [c['purl'] for c in first['components'] if 'purl' in c]
        self.assertEqual(sum(p.startswith('pkg:cargo/') for p in purls), len(graph['packages']))
        self.assertEqual(sum(p.startswith('pkg:maven/') for p in purls), len(SBOM.locked_rows(ROOT)))
        refs = {c['bom-ref'] for c in first['components']} | {first['metadata']['component']['bom-ref']}
        for edge in first['dependencies']:
            self.assertIn(edge['ref'], refs); self.assertLessEqual(set(edge['dependsOn']), refs)

    def test_native_commit_is_reported_not_assumed(self):
        files = apk_members(); key = 'aegis:source-commit-in-native-library'
        prop = lambda bom: {p['name']: p['value'] for p in bom['metadata']['properties']}[key]
        self.assertEqual(prop(self.build(files)), 'false')
        files[SBOM.JNI] = b'x' + COMMIT.encode()
        self.assertEqual(prop(self.build(files)), 'true')

    def test_unreviewed_native_or_unsafe_members_are_refused(self):
        files = apk_members()
        self.refused('unreviewed native', {**files, 'lib/arm64-v8a/libother.so': b'x'})
        self.refused('unreviewed native', {**files, 'lib/x86_64/libaegis_android_jni.so': b'x'})
        self.refused('outside lib', {**files, 'assets/hidden.so': b'x'})
        for name in ('../x', '/x', 'a/../b', 'dir/'):
            self.refused('unsafe APK member', {**files, name: b''})
        self.refused('duplicate', files, [('classes.dex', b'other')])

    def test_missing_or_foreign_notices_are_refused(self):
        files = apk_members()
        for name in SBOM.REQUIRED:
            self.refused('missing: ', {k: v for k, v in files.items() if k != name})
        for name in ('RUST-THIRD-PARTY-NOTICES', 'LICENSE-APACHE', 'LICENSE-MIT', 'NOTICE'):
            member = 'assets/legal/%s.txt' % name
            self.refused('not this source', {**files, member: files[member] + b'x'})
        member = 'assets/THIRD-PARTY-NOTICES.txt'
        row = SBOM.locked_rows(ROOT)[0]
        self.refused('other Maven', {**files, member: files[member].replace(row['sha256'].encode(), b'0' * 64)})
        self.refused('other Maven', {**files, member: files[member] + b'\ng:extra:1 | e.jar | SHA256 ' + b'1' * 64 + b' | Apache-2.0\n'})
        tail = files[member][1:]
        self.refused('do not contain the Rust', {**files, member: tail})

    def test_source_identity_is_enforced(self):
        files = apk_members()
        self.refused('full source commit', files, commit='HEAD')
        self.refused('not HEAD', files, commit='b' * 40)
        good = SBOM.git
        SBOM.git = lambda root, *a: b'other' if a[0] == 'show' and a[1] != '-s' else good(root, *a)
        self.refused('differs from the commit', files)

    def test_cli_refuses_links_corruption_and_existing_output(self):
        with tempfile.TemporaryDirectory() as name:
            work = Path(name).resolve(); apk, out = work / 'a.apk', work / 'bom.json'
            apk.write_bytes(pack(apk_members()))
            run = lambda path: SBOM.main(['--apk', str(path), '--source-commit', COMMIT, '--output', str(out)])
            (work / 'link.apk').symlink_to(apk)
            self.assertEqual(run(work / 'link.apk'), 2)
            bad = bytearray(apk.read_bytes()); bad[bad.index(b'manifest')] ^= 1
            (work / 'bad.apk').write_bytes(bad)
            self.assertEqual(run(work / 'bad.apk'), 2)
            self.assertFalse(out.exists())
            self.assertEqual(run(apk), 0)
            before = out.read_bytes()
            self.assertEqual(run(apk), 2)
            self.assertEqual(out.read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
