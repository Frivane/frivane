#!/usr/bin/env python3
"""Real Rust sudo-prefix flags with inert cached/uncached stdin consumers.

Does not execute sudo/SSH. Only a fixture-generated value is compared, never
printed. This tests framing intent, not an installed sudo policy implementation.
Checks balanced Rust expressions, not lines: literal concatenation, arrays and
format! argument substitution. NOT Rust macro expansion or cross-statement data
flow: computed flags/commands require Rust tests and review (see QA helper doc).
Literal evidence can over-approximate unrelated strings in the same statement;
unsupported relevant format syntax fails closed for explicit review.
"""
import ast
import importlib.util
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('ownserver_sudo_source', ROOT / 'scripts/ownserver_sudo_source.py')
SOURCE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = SOURCE
SPEC.loader.exec_module(SOURCE)


def password_sudo_sites(directory):
    for path in sorted(directory.rglob('*.rs')):
        for number, expression in SOURCE.password_sudo_expressions(path.read_text()):
            yield path, number, expression


resets_before_password = SOURCE.resets_before_password


SUDO = '''import subprocess, sys
args = sys.argv[2:]
if sys.argv[1] == 'uncached' or '-k' in args:
    sys.stdin.buffer.readline()
payload = sys.stdin.buffer.read()
command = args[args.index('--')+1:]
result = subprocess.run(command, input=payload, capture_output=True)
sys.stdout.buffer.write(result.stdout)
raise SystemExit(result.returncode)
'''
RECEIVER = '''import json,sys
try:
    value=json.load(sys.stdin)
except Exception:
    raise SystemExit(22)
print(json.dumps(value))
'''


class SudoFraming(unittest.TestCase):
    def test_public_overlay_entrypoints_load_without_excluded_helpers(self):
        rules_path = ROOT / 'scripts/security/public-export-rules.json'
        admitted = lambda path: True
        if rules_path.exists():
            # Private-tree check: reproduce the exporter's ordered first match.
            spec = importlib.util.spec_from_file_location(
                'ownserver_public_import_scope', ROOT / 'scripts/security/export-public-source-tree.py')
            export = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(export)
            rules = export.load_rules(rules_path)
            admitted = lambda path: (row := export.classify(path, rules)) is not None and row.cls in ('a', 'c')
        # In a real public tree the private rules are absent. Do not skip: its
        # actual files must still support both entrypoint imports without QA.
        entries = ['scripts/test_ownserver_sudo_framing.py',
                   'scripts/test_ownserver_update_precheck.py']
        with tempfile.TemporaryDirectory(prefix='ownserver-public-imports-') as temporary:
            public = Path(temporary)
            pending, seen = entries.copy(), set()
            while pending:
                relative = pending.pop()
                if relative in seen:
                    continue
                seen.add(relative)
                path = ROOT / relative
                if not path.is_file() or not admitted(relative):
                    continue
                target = public / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, target)
                pending.extend(node.value for node in ast.walk(ast.parse(path.read_text()))
                               if isinstance(node, ast.Constant) and isinstance(node.value, str)
                               and node.value.startswith('scripts/') and node.value.endswith('.py'))
            for relative in entries:
                with self.subTest(entrypoint=relative):
                    result = subprocess.run([
                        sys.executable, '-I', '-B', '-c',
                        'import runpy,sys; runpy.run_path(sys.argv[1], run_name="public_import_probe")',
                        str(public / relative),
                    ], capture_output=True, text=True, timeout=15)
                    self.assertEqual(result.returncode, 0,
                                     'public entrypoint import failed; missing helper=' +
                                     str('FileNotFoundError' in result.stderr))

    def test_all_provision_password_sudo_sites_reset_timestamp_before_reading_stdin(self):
        sites = list(password_sudo_sites(ROOT / 'aegis-provision/src'))
        self.assertTrue(sites, 'no password sudo sites discovered')
        for path, number, line in sites:
            with self.subTest(path=str(path.relative_to(ROOT)), line=number):
                self.assertTrue(resets_before_password(line),
                                'password sudo must have an exact -k flag before -S')

    def test_discovery_catches_new_nested_helpers_and_rejects_missing_or_late_reset(self):
        with tempfile.TemporaryDirectory(prefix='own-sudo-source-') as temporary:
            directory = Path(temporary)
            nested = directory / 'new_module'
            nested.mkdir()
            lines = [
                '"exec sudo -S -p empty --"',
                '"exec sudo -S -k -p empty --"',
                '"exec sudo -keep -S -p empty --"',
                '"exec sudo -k -S -p empty --"',
                '["sudo", "-k", "-S", "-p", "", "--"]',
            ]
            (nested / 'helper.rs').write_text(';\n'.join(lines) + ';')
            sites = list(password_sudo_sites(directory))
            self.assertEqual([number for _, number, _ in sites], list(range(1, 6)))
            self.assertEqual([resets_before_password(line) for _, _, line in sites],
                             [False, False, False, True, True])

    def test_multiline_concat_array_and_format_mutants_are_red(self):
        mutants = [
            'let cmd = "sudo ".to_owned() +\n "-S -- true";',
            'let args = ["sudo",\n "-S", "--", "true"];',
            'let cmd = format!("sudo {} -- true",\n "-S");',
            'let cmd = format!("sudo {} {} -- true", "-S", "-k");',
            'let cmd = concat!("su", "do ", "-S -- true");',
            'let safe = "sudo -k -S -- true"; let bad = "sudo -S -- true";',
            'let pair = ("sudo -k -S -- true", "sudo -S -- true");',
        ]
        for index, mutant in enumerate(mutants):
            with self.subTest(mutant=index):
                sites = list(SOURCE.password_sudo_expressions(mutant))
                self.assertTrue(sites, 'mutant escaped discovery')
                self.assertTrue(any(not resets_before_password(value) for _, value in sites),
                                'unsafe mutant was accepted')

    def test_multiline_fixed_expressions_are_green_and_comments_do_not_lend_reset(self):
        for source in [
            'let cmd = "sudo ".to_owned() +\n "-k -S -- true";',
            'let args = ["sudo",\n "-k", "-S", "--", "true"];',
            'let cmd = format!("sudo {} -S -- true",\n "-k");',
            'let cmd = format!("{} {} {} -- true", "sudo", "-k", "-S");',
            'let cmd = format! { "sudo {} -S -- true", "-k" };',
            'let cmd = concat!("sudo ", "-k ", "-S -- true");',
            'let cmd = r##"sudo -k -S -- true"##;',
        ]:
            sites = list(SOURCE.password_sudo_expressions(source))
            self.assertTrue(sites)
            self.assertTrue(all(resets_before_password(value) for _, value in sites))
        for source in ['let cmd = "sudo -S -- true"; // -k',
                       r'let cmd = "sudo \\x2dk -S -- true";',
                       'let cmd = "sudo " + /* nested /* -k */ comment */ "-S";']:
            self.assertFalse(resets_before_password(list(SOURCE.password_sudo_expressions(source))[0][1]))

    def test_unsupported_relevant_format_requires_review_instead_of_silent_pass(self):
        for source in ['let cmd = format!("sudo {:?}", "-S");',
                       'let cmd = format!(TEMPLATE, "sudo", "-S");']:
            with self.assertRaises(ValueError):
                list(SOURCE.password_sudo_expressions(source))

    def test_password_line_is_consumed_with_and_without_cached_global_timestamp(self):
        source = (ROOT / 'aegis-provision/src/ssh.rs').read_text()
        match = re.search(r'SudoMode::NeedsPassword\s*=>\s*(?:\{\s*)?parts.extend\(\[(.*?)\]', source, re.S)
        self.assertIsNotNone(match, 'actual privileged sudo prefix absent')
        prefix = ast.literal_eval('[' + match[1] + ']')
        secret = secrets.token_hex(32).encode()
        payload = b'{"fixture":true}\n'
        with tempfile.TemporaryDirectory(prefix='own-sudo-framing-') as temporary:
            shim = Path(temporary) / 'sudo-fixture.py'
            shim.write_text(SUDO)
            for cache in ('cached', 'uncached'):
                with self.subTest(cache=cache):
                    command = [sys.executable, '-I', '-B', str(shim), cache, *prefix[1:],
                               sys.executable, '-I', '-B', '-c', RECEIVER]
                    result = subprocess.run(command, input=secret + b'\n' + payload, capture_output=True, timeout=10)
                    self.assertEqual(result.returncode, 0, 'cached sudo left a password in the JSON stream')
                    self.assertTrue(result.stdout == b'{"fixture": true}\n', 'JSON framing changed')
                    self.assertTrue(secret not in result.stdout + result.stderr, 'fixture secret was disclosed')
                    self.assertTrue(all(secret not in arg.encode() for arg in command), 'secret crossed argv')


if __name__ == '__main__':
    unittest.main()
