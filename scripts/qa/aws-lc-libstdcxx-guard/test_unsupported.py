#!/usr/bin/env python3
"""Fail-closed и происхождение строк неподдерживаемого препроцессора."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check


class UnsupportedTests(unittest.TestCase):
    def assert_unsupported(self, found):
        self.assertTrue(any(item["kind"] == "unsupported construct" for item in found), found)

    def test_multiline_macro_argument_changed(self):
        old = '#define HOLD(v) static int probe = (v)\nint f() {\n HOLD(\n  1\n );\n return probe;\n}\n'
        for previous in (old, old.replace('int f() {\n HOLD(', 'int f() { HOLD(')):
            self.assert_unsupported(check.patch_findings(previous.replace('  1\n', '  g_value\n'), previous))
        self.assertEqual(check.patch_findings(old + '// comment\n', old), [])

    def test_changed_definition_and_unchanged_invocation(self):
        old = '#define HOLD(v) static int probe = 1\nint f() { HOLD(g_value); return probe; }\n'
        for definition in ('#define HOLD(v) sta##tic int probe = v',
                           '#define HOLD(...) static int probe = __VA_ARGS__',
                           '#define HOLD(v) HOLD(v)'):
            with self.subTest(definition=definition):
                current = definition + '\n' + old.split('\n', 1)[1]
                self.assert_unsupported(check.patch_findings(current, old))

    def test_unsupported_directives_and_splicing(self):
        for source in ('#undef HOLD\n', '#define TEXT(v) #v\n',
                       '#define HOLD(v) v\nint f() { HOLD(1, 2); }\n',
                       'sta\\\ntic int probe = invoke();\n'):
            with self.subTest(source=source):
                self.assert_unsupported(check.findings_in(source))
                self.assert_unsupported(check.patch_findings(source, ''))

    def test_runtime_const_shadow_invalidates_constant(self):
        source = 'extern int value; constexpr int N = 7;\nint f() { const int N = value; static int probe = N; return probe; }\n'
        self.assertTrue(check.findings_in(source))
        self.assertTrue(check.patch_findings(source, ''))

    def test_comments_and_strings_are_not_constructs(self):
        self.assertEqual(check.findings_in('const char *s = "## HOLD("; // ##\n'), [])


if __name__ == '__main__':
    unittest.main()
