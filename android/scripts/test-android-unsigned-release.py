#!/usr/bin/env python3
"""Text contract over the release packaging guard in the app build script.

Gradle is not run here. A release package needs the signing file, unless the
caller asks for unsigned bytes with -Paegis.unsignedRelease=true; that request
refuses while the signing file exists. Nothing else may skip the guard.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / 'android/app/build.gradle.kts'


def guard_block(text):
    start = text.index('task.name == "assembleRelease" || task.name == "signRelease" || task.name == "packageRelease"')
    end = text.index('\nconfigurations.configureEach', start)
    return text[start:end]


class UnsignedReleaseGuard(unittest.TestCase):
    def setUp(self):
        self.text = BUILD.read_text()
        self.guard = guard_block(self.text)

    def test_only_an_explicit_true_property_requests_unsigned_bytes(self):
        found = re.findall(r'val unsignedRelease = (.+)', self.text)
        self.assertEqual(found, ['providers.gradleProperty("aegis.unsignedRelease").orNull == "true"'])

    def test_release_revision_accepts_an_update_from_0353(self):
        self.assertEqual(re.findall(r'^\s*versionCode = (\d+)$', self.text, re.M), ['10'])
        self.assertEqual(re.findall(r'^\s*versionName = "([^"]+)"$', self.text, re.M), ['0.1.0-r10'])

    def test_both_branches_refuse(self):
        self.assertIn('if (unsignedRelease) {\n            if (releaseSigningFile.isFile) {\n'
                      '                throw GradleException("An unsigned release refuses while release signing properties exist.")',
                      self.guard)
        self.assertIn('} else if (!releaseSigningFile.isFile) {\n'
                      '            throw GradleException("Release signing properties are missing outside the repository.")',
                      self.guard)
        self.assertEqual(self.guard.count('throw GradleException('), 2)

    def test_signing_config_still_comes_only_from_the_signing_file(self):
        self.assertEqual(self.text.count('signingConfig = signingConfigs.getByName("release")'), 1)
        self.assertIn('if (releaseSigningFile.isFile) {\n                signingConfig = signingConfigs.getByName("release")',
                      self.text)
        self.assertNotIn('signingConfigs.getByName("debug")', self.text)


if __name__ == '__main__':
    unittest.main()
