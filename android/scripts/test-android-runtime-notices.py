#!/usr/bin/env python3
"""Every artifact Gradle resolves into an APK must be pinned and named in its notices.

kotlin-stdlib 2.3.20 brings org.jetbrains:annotations:13.0 onto both runtime
classpaths; the debug dex carried its 32 classes while THIRD-PARTY-NOTICES did
not name it. No Gradle, Cargo or network here: fixtures and the committed roster.
"""
import hashlib
import importlib.util
import inspect
import io
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
STDLIB = 'org.jetbrains.kotlin:kotlin-stdlib:2.3.20'
ANNOTATIONS = 'org.jetbrains:annotations:13.0'


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem.replace('-', '_'), path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module


def archive(entries):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w') as output:
        for name, raw in entries: output.writestr(name, raw)
    return stream.getvalue()


def row(coordinate, path):
    raw = path.read_bytes()
    return {'coordinate': coordinate, 'file': path.name, 'bytes': len(raw),
            'sha256': hashlib.sha256(raw).hexdigest(), 'license': 'Apache-2.0'}


class RuntimeNotices(unittest.TestCase):
    def module(self, name):
        path = HERE / name
        self.assertTrue(path.is_file(), 'missing ' + name)
        return load(path)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name).resolve(); self.root = root
        self.stdlib = root / 'kotlin-stdlib-2.3.20.jar'
        self.stdlib.write_bytes(archive([('kotlin/Unit.class', b'fixture stdlib')]))
        self.annotations = root / 'annotations-13.0.jar'
        self.annotations.write_bytes(archive([('org/jetbrains/annotations/NotNull.class', b'fixture')]))
        self.rows = [row(STDLIB, self.stdlib), row(ANNOTATIONS, self.annotations)]
        self.libs = root / 'libs'; self.libs.mkdir()
        aar = self.libs / 'fixture-1.0.aar'; aar.write_bytes(archive([('classes.jar', archive([]))]))
        self.lib_rows = [row('androidx.fixture:fixture:1.0', aar)]

    def test_committed_runtime_roster_pins_stdlib_and_its_transitive_annotations(self):
        rows = {r['coordinate']: r for r in self.module('android_runtime_roster.py').load()}
        self.assertEqual(set(rows), {STDLIB, ANNOTATIONS})
        pinned = {c: (r['file'], r['bytes'], r['sha256'], r['license']) for c, r in rows.items()}
        self.assertEqual(pinned[STDLIB], ('kotlin-stdlib-2.3.20.jar', 1804720,
                         '0ae12504a5040ebaf37703908483420d1a5624dd1d93f357665f8c77c848a01e', 'Apache-2.0'))
        self.assertEqual(pinned[ANNOTATIONS], ('annotations-13.0.jar', 17536,
                         'ace2a10dc8e2d5fd34925ecac03e4988b2c0f851650c94b8cef49ba1bd111478', 'Apache-2.0'))

    def test_unpinned_transitive_runtime_artifact_is_refused(self):
        roster = self.module('android_runtime_roster.py')
        resolved = {STDLIB: self.stdlib, ANNOTATIONS: self.annotations}
        with self.assertRaisesRegex(ValueError, 'unpinned.*annotations'):
            roster.checked(resolved, self.rows[:1])

    def test_pinned_runtime_artifact_that_gradle_did_not_resolve_is_refused(self):
        roster = self.module('android_runtime_roster.py')
        with self.assertRaisesRegex(ValueError, 'missing.*annotations'):
            roster.checked({STDLIB: self.stdlib}, self.rows)

    def test_runtime_bytes_and_file_names_are_pinned(self):
        roster = self.module('android_runtime_roster.py')
        resolved = {STDLIB: self.stdlib, ANNOTATIONS: self.annotations}
        self.assertEqual([c for c, _, _ in roster.checked(resolved, self.rows)], [STDLIB, ANNOTATIONS])
        raw = self.annotations.read_bytes()
        self.annotations.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
        with self.assertRaisesRegex(ValueError, 'SHA'): roster.checked(resolved, self.rows)
        self.annotations.write_bytes(raw)
        fallback = self.root / 'kotlin-stdlib-2.3.21.jar'; fallback.write_bytes(self.stdlib.read_bytes())
        with self.assertRaisesRegex(ValueError, 'file'):
            roster.checked({STDLIB: fallback, ANNOTATIONS: self.annotations}, self.rows)
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            roster.parse([STDLIB + '=' + str(self.stdlib), STDLIB + '=' + str(fallback)])

    def test_every_runtime_artifact_is_named_in_the_notice_text(self):
        notices = self.module('stage-apk-notices.py')
        self.assertIn('runtime', inspect.signature(notices.stage).parameters,
                      'stage() must take every Gradle runtime artifact, not one stdlib')
        resolved = {STDLIB: self.stdlib, ANNOTATIONS: self.annotations}
        files = notices.stage(self.libs, resolved, self.root / 'out', self.lib_rows, self.rows)
        text = files['THIRD-PARTY-NOTICES.txt'].decode()
        for r in self.rows:
            self.assertIn('%s | %s | SHA256 %s | Apache-2.0' % (r['coordinate'], r['file'], r['sha256']), text)

    def test_gradle_hands_every_resolved_artifact_to_the_notice_generator(self):
        build = (ROOT / 'android/app/build.gradle.kts').read_text()
        start = build.index('resolvedConfiguration.resolvedArtifacts')
        block = build[start:build.index('commandLine(', start)]
        self.assertIn('--runtime=', block)
        self.assertNotRegex(block, r'\.(?:single|singleOrNull|filter|first|firstOrNull|find)\b',
                            'a filter here lets a transitive runtime artifact escape the notices')

    def test_cli_takes_runtime_artifacts_not_a_single_stdlib(self):
        result = subprocess.run([sys.executable, '-I', '-B', str(HERE / 'stage-apk-notices.py'), '--help'],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--runtime', result.stdout)
        self.assertNotIn('--stdlib', result.stdout)


if __name__ == '__main__': unittest.main()
