#!/usr/bin/env python3
"""Offline attribution/dependency contracts; no Cargo/Gradle/network."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module


DEPS = load('stage-compose-libs')
NOTICES = load('stage-apk-notices')


def archive(entries):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w') as output:
        for name, raw in entries: output.writestr(name, raw)
    return stream.getvalue()


class AndroidLicenses(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.libs = self.root / 'libs'; self.libs.mkdir()
        self.notice = b'Synthetic upstream NOTICE from the fixture archive.\n'
        raw = archive([('classes.jar', archive([('META-INF/NOTICE', self.notice)]))])
        self.row = {'coordinate': 'androidx.fixture:fixture:1.0', 'file': 'fixture-1.0.aar',
                    'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(), 'license': 'Apache-2.0'}
        (self.libs / self.row['file']).write_bytes(raw)
        self.stdlib = self.root / 'kotlin-stdlib-2.3.20.jar'
        self.stdlib.write_bytes(archive([('META-INF/NOTICE.txt', b'Fixture Kotlin notice\n')]))
        stdlib = self.stdlib.read_bytes()
        self.runtime = {'org.jetbrains.kotlin:kotlin-stdlib:2.3.20': self.stdlib}
        self.runtime_rows = [{'coordinate': 'org.jetbrains.kotlin:kotlin-stdlib:2.3.20',
                              'file': self.stdlib.name, 'bytes': len(stdlib),
                              'sha256': hashlib.sha256(stdlib).hexdigest(), 'license': 'Apache-2.0'}]

    def test_committed_roster_has_61_exact_unique_version_sha_records(self):
        rows = DEPS.load_lock()
        self.assertEqual(len(rows), 61)
        self.assertEqual(len({r['coordinate'] for r in rows}), 61)
        self.assertTrue(all(r['license'] == 'Apache-2.0' and len(r['sha256']) == 64 for r in rows))

    def test_roster_bytes_hash_extra_missing_and_alias_are_checked(self):
        DEPS.verify(self.libs, [self.row])
        path = self.libs / self.row['file']; raw = path.read_bytes()
        path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
        with self.assertRaisesRegex(ValueError, 'SHA'): DEPS.verify(self.libs, [self.row])
        path.write_bytes(raw); extra = self.libs / 'unreviewed.jar'; extra.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, 'roster'): DEPS.verify(self.libs, [self.row])
        extra.unlink(); path.unlink()
        with self.assertRaisesRegex(ValueError, 'roster'): DEPS.verify(self.libs, [self.row])
        outside = self.root / 'outside.aar'; outside.write_bytes(raw); path.symlink_to(outside)
        with self.assertRaisesRegex(ValueError, 'regular'): DEPS.verify(self.libs, [self.row])

    def test_stage_never_selects_another_cached_version(self):
        cache = self.root / 'cache'
        newer = cache / 'androidx.fixture/fixture/9.0/hash'; newer.mkdir(parents=True)
        (newer / 'fixture-9.0.aar').write_bytes((self.libs / self.row['file']).read_bytes())
        with self.assertRaisesRegex(ValueError, 'missing locked'): DEPS.stage(cache, self.root / 'out', [self.row])
        exact = cache / 'androidx.fixture/fixture/1.0/hash'; exact.mkdir(parents=True)
        (exact / self.row['file']).write_bytes((self.libs / self.row['file']).read_bytes())
        DEPS.stage(cache, self.root / 'out', [self.row]); DEPS.verify(self.root / 'out', [self.row])

    def test_assets_contain_full_notices_apache_material_and_exact_nested_notice_bytes(self):
        out = self.root / 'assets'
        files = NOTICES.stage(self.libs, self.runtime, out, [self.row], self.runtime_rows)
        text = files['THIRD-PARTY-NOTICES.txt'].decode()
        for required in ('aarch64-linux-android-jni-chrome', 'Material Icons', 'ic_settings.xml',
                         'Apache License', 'Version 2.0', 'MIT OR Apache-2.0', self.row['coordinate'],
                         'org.jetbrains.kotlin:kotlin-stdlib:2.3.20', self.notice.decode()):
            self.assertIn(required, text)
        key = 'legal/upstream/' + hashlib.sha256(self.notice).hexdigest() + '.txt'
        self.assertEqual((out / key).read_bytes(), self.notice)
        self.assertEqual(files['legal/LICENSE-APACHE.txt'], (ROOT / 'LICENSE-APACHE').read_bytes())

    def test_artifact_without_notice_does_not_get_an_invented_notice(self):
        self.assertEqual(NOTICES.upstream_texts(archive([('module.txt', b'data')])), [])

    def test_unsafe_duplicate_or_oversized_archive_refuses(self):
        with self.assertRaisesRegex(ValueError, 'unsafe'):
            NOTICES.upstream_texts(archive([('../NOTICE', b'not extracted')]))
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', UserWarning)
                NOTICES.upstream_texts(archive([('NOTICE', b'a'), ('NOTICE', b'b')]))
        with self.assertRaisesRegex(ValueError, 'oversized'):
            NOTICES.upstream_texts(archive([('NOTICE', b'x' * (2 * 1024**2 + 1))]))

    def test_compile_fallback_must_not_replace_gradle_runtime_notices(self):
        fallback = self.root / 'kotlin-stdlib-2.3.21.jar'; fallback.write_bytes(self.stdlib.read_bytes())
        with self.assertRaisesRegex(ValueError, 'runtime roster mismatch'):
            NOTICES.stage(self.libs, {'org.jetbrains.kotlin:kotlin-stdlib:2.3.21': fallback},
                          self.root / 'out', [self.row], self.runtime_rows)

    def test_build_wiring_verifies_binaries_and_prepares_assets_for_both_variants(self):
        build = (ROOT / 'android/app/build.gradle.kts').read_text()
        shell = (ROOT / 'android/scripts/build-rust-jni.sh').read_text()
        self.assertIn('stageApkNotices("debug", "Debug")', build)
        self.assertIn('stageApkNotices("release", "Release")', build)
        self.assertIn('assets.srcDir(output.get().asFile)', build)
        self.assertIn('merge${title}Assets', build)
        self.assertIn('resolvedConfiguration.resolvedArtifacts', build)
        self.assertIn('stage-compose-libs.py" --verify "${compose_libs}"', shell)
        self.assertIn('stage-compose-libs.py" --verify "${libs}"', shell)

    def test_ui_reads_local_file_off_main_thread_and_has_back_and_full_scroll(self):
        base = ROOT / 'android/shell/src/org/aegis/android'
        source = '\n'.join((base / name).read_text() for name in
                           ('Screens.kt', 'LicensesScreen.kt', 'NoticeLoader.kt'))
        for token in ('fun LicensesScreen', 'BackHandler(onBack = onBack)', 'withContext(Dispatchers.IO)',
                      'assets.open("THIRD-PARTY-NOTICES.txt")', 'LazyColumn', 'SelectionContainer',
                      'LicensesScreen { licenses = false }'):
            self.assertIn(token, source)
        for path in (ROOT / 'android/app/src/main/res').glob('values*/strings.xml'):
            if 'about_licenses' in path.read_text():
                self.assertIn('MIT OR Apache-2.0', path.read_text())
                self.assertIn('licenses_title', path.read_text())

    def test_rust_notice_matches_pinned_android_graph_without_invoking_cargo(self):
        graph = json.loads((ROOT / 'android/rust-notice-graph.json').read_text())
        self.assertEqual((graph['target'], graph['features'], len(graph['packages'])),
                         ('aarch64-linux-android', ['chrome'], 309))
        wrapper = '''import runpy,sys,subprocess
def forbidden(*a,**k):raise AssertionError('Cargo/network subprocess forbidden')
subprocess.Popen=forbidden
sys.argv=['scripts/generate-third-party-notices.py','--android','--check','--output',sys.argv[1]]
runpy.run_path('scripts/generate-third-party-notices.py',run_name='__main__')
'''
        result = subprocess.run([sys.executable, '-I', '-B', '-c', wrapper, str(NOTICES.RUST)],
                                cwd=ROOT, capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__': unittest.main()
