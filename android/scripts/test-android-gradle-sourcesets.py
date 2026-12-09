#!/usr/bin/env python3
"""AGP 9 refuses Gradle Providers in the Android SourceSet API at configuration.

Gradle is not run by these tests, so this is a text contract over the app build
script: every directory handed to srcDir/srcDirs must be a File or a path, and a
lazy value (layout.buildDirectory, provider {}, tasks.register, .map/.flatMap,
objects.*Property) must be unwrapped with .get() first.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / 'android/app/build.gradle.kts'
CALL = re.compile(r'\.(?:srcDir|srcDirs|setSrcDirs)\((.*)\)\s*$')
BINDING = re.compile(r'^\s*(?:val|var)\s+(\w+)\s*(?::[^=]+)?=\s*(.+?)\s*$')
LAZY = re.compile(r'layout\.buildDirectory|\bprovider\s*\{|providers\.|tasks\.(?:register|named)\b|'
                  r'\.(?:map|flatMap)\s*[{(]|objects\.\w*[Pp]roperty|\.locationOnly')


def provider_arguments(text):
    """Return (line number, argument) for SourceSet directory calls given a Provider."""
    bindings = {}
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        bound = BINDING.match(line)
        if bound: bindings[bound.group(1)] = bound.group(2)
        call = CALL.search(line)
        if not call: continue
        for argument in (a.strip() for a in call.group(1).split(',')):
            expression = argument
            for _ in range(3):  # Follow val chains such as output -> layout.buildDirectory.dir(...).
                head = re.match(r'(\w+)(.*)$', expression)
                if not head or head.group(1) not in bindings: break
                expression = bindings[head.group(1)] + head.group(2)
            lazy = list(LAZY.finditer(expression))
            if lazy and '.get()' not in expression[lazy[-1].end():]:
                found.append((number, argument))
    return found


class AndroidSourceSetDirectories(unittest.TestCase):
    def test_provider_forms_are_recognised_and_unwrapped_files_are_not(self):
        lazy = ['val output = layout.buildDirectory.dir("generated/x")\nassets.srcDir(output)',
                'assets.srcDir(layout.buildDirectory.dir("generated/x"))',
                'val gen = tasks.register<Exec>("x")\nassets.srcDir(gen.map { it.outputs.files })',
                'assets.srcDir(provider { file("x") })',
                'val d = objects.directoryProperty()\nres.srcDirs(file("a"), d)']
        unwrapped = ['val output = layout.buildDirectory.dir("generated/x")\nassets.srcDir(output.get().asFile)',
                     'assets.srcDir(layout.buildDirectory.dir("x").get().asFile)',
                     'assets.srcDir(file("src/extra"))', 'assets.srcDir("src/extra")',
                     'assets.srcDir(layout.projectDirectory.dir("src/extra").asFile)']
        for text in lazy:
            self.assertTrue(provider_arguments(text), text)
        for text in unwrapped:
            self.assertEqual(provider_arguments(text), [], text)

    def test_app_build_gives_android_source_sets_files_not_providers(self):
        found = provider_arguments(BUILD.read_text())
        self.assertEqual(found, [], 'AGP 9 fails configuration: Provider passed to SourceSet API')

    def test_generated_notice_directory_is_still_an_asset_source(self):
        self.assertRegex(BUILD.read_text(), r'assets\.srcDir\(output[.\w()]*\)')


if __name__ == '__main__': unittest.main()
