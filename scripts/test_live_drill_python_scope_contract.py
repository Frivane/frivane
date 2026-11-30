#!/usr/bin/env python3
"""Run the drill parsers contract against python-scope variants of the drill.

The drill is an operator QA tool (owner rule 16.11: Python only for tests and
QA). Its contract allows exactly one python3 -I -B call: the metadata-only
path check in ssh_private_file_ready. Any other python must still fail. Only
text fixtures and the bash/awk contract run; no SSH, keys or network.
"""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

HERE = Path(__file__).parent
CONTRACT = HERE / 'test-aegis-full-ubuntu-drill-parsers-contract.sh'
DRILL = (HERE / 'aegis-full-ubuntu-live-drill.sh').read_text()
CALL = '    python3 -I -B - "$path" ${2+"$2"} <<\'PYSSH\'\n'
BODY_START = CALL + 'import os\n'
BLOCK = CALL + DRILL.split(CALL, 1)[1].split('\nPYSSH\n', 1)[0] + '\nPYSSH\n'
HELPERS_END = '# ---- pre-flight ----\n'
STRAY = 'FAIL: python outside the ssh_private_file_ready metadata check'
SCOPE = 'FAIL: python metadata check scope'


class PythonScopeContractTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(DRILL.count(CALL), 1)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.scripts = Path(self.tmp.name) / 'scripts'
        self.scripts.mkdir()
        shutil.copy2(CONTRACT, self.scripts / CONTRACT.name)

    def contract(self, drill):
        (self.scripts / 'aegis-full-ubuntu-live-drill.sh').write_text(drill)
        return subprocess.run(['bash', str(self.scripts / CONTRACT.name)],
                              capture_output=True, text=True, timeout=60)

    def assert_refused(self, drill, *messages):
        result = self.contract(drill)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertTrue(any(m in result.stderr for m in messages), result.stderr)
        self.assertNotIn('PASS', result.stdout)

    def test_single_metadata_check_passes(self):
        result = self.contract(DRILL)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('PASS: drill parser awks', result.stdout)

    def test_any_other_python_in_the_drill_fails(self):
        stray = (
            "python3 -c 'print(1)'\n",
            'echo 1 | python3\n',
            'out="$(python3 - <<\'PY\'\nprint(1)\nPY\n)"\n',
            '/usr/bin/python3 -I -B helper.py\n',
            '"python3" -V\n',
            'python -c 1\n',
            'interpreter=python3.12; "$interpreter" -c 1\n',
            'exec  python3 -I -B -m http.server  # comment\n',
            BLOCK,
        )
        for extra in stray:
            with self.subTest(extra=extra.splitlines()[0]):
                self.assert_refused(DRILL.replace(HELPERS_END, extra + HELPERS_END, 1), STRAY)

    def test_metadata_check_must_stay_single_and_metadata_only(self):
        changes = (
            # A second copy inside the same function.
            (BLOCK, BLOCK + BLOCK),
            # Weaker isolation flags are not the allowed call.
            (CALL, CALL.replace('-I -B', '-B')),
            # The body may import only os, stat and sys, and run nothing.
            (BODY_START, BODY_START + 'import subprocess\n'),
            (BODY_START, BODY_START + 'from os import system\n'),
            (BODY_START, BODY_START + "os.system('true')\n"),
            (BODY_START, BODY_START + "os.execv('/bin/true', ['true'])\n"),
            (BODY_START, BODY_START + "__import__('subprocess')\n"),
            (BODY_START, BODY_START + "exec('1')\n"),
            # Metadata only: never read the key or write anything.
            (BODY_START, BODY_START + "os.read(0, 1)\n"),
            (BODY_START, BODY_START + "open('/dev/null').read()\n"),
        )
        for index, (old, new) in enumerate(changes):
            with self.subTest(index=index):
                drill = DRILL.replace(old, new, 1)
                self.assertNotEqual(drill, DRILL)
                self.assert_refused(drill, STRAY, SCOPE)

    def test_allowed_call_only_inside_ssh_private_file_ready(self):
        # Moved to another function, it is no longer the allowed call.
        moved = DRILL.replace(BLOCK, '', 1).replace(
            'ssh_host_ready() {\n', 'ssh_host_ready() {\n' + BLOCK, 1)
        self.assertNotIn(BLOCK, moved.split('ssh_host_ready() {', 1)[0])
        self.assert_refused(moved, STRAY, SCOPE)
        # Removed entirely, the metadata check is gone: also a scope failure.
        self.assert_refused(DRILL.replace(BLOCK, '    return 1\n', 1), SCOPE)


if __name__ == '__main__':
    unittest.main()
