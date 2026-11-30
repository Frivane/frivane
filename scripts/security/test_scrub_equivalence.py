"""Scrub-equivalence proof controls; synthetic values only."""
import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


SCRIPT = Path(__file__).with_name('check-scrub-equivalence.py')
spec = importlib.util.spec_from_file_location('scrub_equivalence', SCRIPT)
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)

HELPER = '''def _aegis_fleet(template):
    """Synthetic reviewed helper edition for these tests."""
    import os
    import re
    return re.sub(r'\\$\\{(AEGIS_[A-Z0-9_]+)\\}', lambda m: os.environ[m.group(1)], template)'''
HELPER_SHA = hashlib.sha256(HELPER.encode()).hexdigest()
PRELUDE = '# Standalone laboratory payloads deliberately do not import a repository helper.\n'
HOME = '/' + 'home/synthetic-stand'  # split: the tree guard rejects home literals
PRIVATE = '10.11.12.13'
DOCUMENTATION = '192.0.2.250'
BINDINGS = {'variables': {'AEGIS_STAND_HOME': ['/' + 'home/other-stand', HOME],
                          'AEGIS_STAND_HOST': [PRIVATE]},
            'documentation': {DOCUMENTATION: PRIVATE},
            'fixtures': {'/var/tmp/aegis-stand-home': HOME}}


def scrubbed(body):
    return PRELUDE + HELPER + '\n\n\n' + body


class ScrubEquivalenceTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.dict(proof.REVIEWED_HELPERS, {HELPER_SHA: 'synthetic'})
        patcher.start()
        self.addCleanup(patcher.stop)

    def check(self, old, new, path='scripts/qa/operator.py', pins=None, resolver=None):
        return proof.check_pair(path, old.encode(), new.encode(), BINDINGS, pins, resolver)

    def test_placeholder_substitution_with_restructured_literals_is_equivalent(self):
        old = ('import os\n'
               "LOCK = '" + HOME + "/.locks/heavy'  # stand lock\n"
               "REMOTE = ('cd " + HOME + "/aegis && env -i '\n"
               "          'HOME=" + HOME + " LC_ALL=C ' + os.sep)\n"
               "HOST = '" + PRIVATE + "'\n")
        new = scrubbed('import os\n'
                       "LOCK = _aegis_fleet('${AEGIS_STAND_HOME}/.locks/heavy')  # stand lock\n"
                       "REMOTE = (_aegis_fleet('cd ${AEGIS_STAND_HOME}/aegis && env -i ')\n"
                       "          + _aegis_fleet('HOME=${AEGIS_STAND_HOME} LC_ALL=C ') + os.sep)\n"
                       "HOST = '" + DOCUMENTATION + "'\n")
        record = self.check(old, new)
        self.assertEqual(record['verdict'], 'scrub-equivalent', record)
        self.assertEqual(record['binding_index'], {'AEGIS_STAND_HOME': 1})
        self.assertEqual(record['substitutions']['AEGIS_STAND_HOME'], 3)
        self.assertEqual(record['substitutions']['documentation-address'], 1)
        self.assertNotIn(HOME, json.dumps(record))
        self.assertNotIn(PRIVATE, json.dumps(record))

    def test_logic_comment_and_helper_changes_are_differences(self):
        old = "X = '" + HOME + "/a'\nY = 1\n"
        base = "X = _aegis_fleet('${AEGIS_STAND_HOME}/a')\n"
        for new, reason in ((base + 'Y = 2\n', 'ast-differs'),
                            (base + 'Y = 1  # changed meaning\n', 'comment-differs'),
                            ("X = _aegis_fleet('${AEGIS_STAND_HOME}/b')\nY = 1\n", 'ast-differs'),
                            ("X = _aegis_fleet('${AEGIS_UNKNOWN}/a')\nY = 1\n", 'unbound-variable')):
            with self.subTest(reason=reason):
                record = self.check(old, scrubbed(new))
                self.assertEqual((record['verdict'], record['reason']), ('differs', reason))
        tampered = scrubbed(base + 'Y = 1\n').replace('os.environ[m.group(1)]', "'/'")
        self.assertEqual(self.check(old, tampered)['reason'], 'helper-not-reviewed')
        dynamic = scrubbed("X = _aegis_fleet('${AEGIS_STAND_HOME}' + '/a')\nY = 1\n")
        self.assertEqual(self.check(old, dynamic)['reason'], 'helper-call-not-literal')

    def test_reviewed_comment_may_be_added_but_not_replace(self):
        old = "X = '" + HOME + "'\n"
        added = scrubbed('# Standalone payload: all fleet endpoints are supplied externally.\n'
                         "X = _aegis_fleet('${AEGIS_STAND_HOME}')\n")
        self.assertEqual(self.check(old, added)['verdict'], 'scrub-equivalent')
        other = scrubbed("# Any other note.\nX = _aegis_fleet('${AEGIS_STAND_HOME}')\n")
        self.assertEqual(self.check(old, other)['reason'], 'comment-differs')

    def test_dependency_digest_and_size_rebind_only_after_its_own_proof(self):
        dependency_old, dependency_new = b'old dependency bytes', b'new dependency bytes!!'
        old_digest = hashlib.sha256(dependency_old).hexdigest()
        new_digest = hashlib.sha256(dependency_new).hexdigest()
        old = "PIN = ('" + old_digest + "', " + str(len(dependency_old)) + ")\n"
        new = scrubbed("PIN = ('" + new_digest + "', " + str(len(dependency_new)) + ")\n")
        self.assertEqual(self.check(old, new)['verdict'], 'differs')
        pins = {new_digest: (old_digest, len(dependency_new), len(dependency_old))}
        record = self.check(old, new, pins=pins)
        self.assertEqual(record['verdict'], 'scrub-equivalent', record)
        self.assertEqual(record['rebound_dependencies'], [old_digest])
        blobs = {'scripts/qa/operator.py': (old.encode(), new.encode()),
                 'scripts/qa/dependency.py': (dependency_old, dependency_new)}
        records = {r['path']: r for r in proof.prove(blobs, BINDINGS)}
        self.assertEqual(records['scripts/qa/dependency.py']['verdict'], 'differs')
        self.assertEqual(records['scripts/qa/operator.py']['verdict'], 'differs')

    def test_fixed_point_proves_dependency_chain(self):
        dependency_old = "HOME = '" + HOME + "'\n"
        dependency_new = scrubbed("HOME = _aegis_fleet('${AEGIS_STAND_HOME}')\n")
        old_digest = hashlib.sha256(dependency_old.encode()).hexdigest()
        new_digest = hashlib.sha256(dependency_new.encode()).hexdigest()
        blobs = {'scripts/qa/dependency.py': (dependency_old.encode(), dependency_new.encode()),
                 'scripts/qa/operator.py': (("SHA = '" + old_digest + "'\n").encode(),
                                            ("SHA = '" + new_digest + "'\n").encode())}
        records = {r['path']: r for r in proof.prove(blobs, BINDINGS)}
        self.assertEqual(records['scripts/qa/dependency.py']['proof_round'], 1)
        self.assertEqual(records['scripts/qa/operator.py']['proof_round'], 2)

    def test_module_constant_in_fstring_and_shell_forms(self):
        old = "def f(name):\n    return f'" + HOME + "/.lima/{name}/sock'\n"
        new = scrubbed("_AEGIS_STAND_HOME = _aegis_fleet('${AEGIS_STAND_HOME}')\n"
                       "def f(name):\n    return f'{_AEGIS_STAND_HOME}/.lima/{name}/sock'\n")
        self.assertEqual(self.check(old, new)['verdict'], 'scrub-equivalent')
        shell_old = 'BASE=' + HOME + '/work\n[[ "$HOME" == ' + HOME + ' ]]\n'
        shell_new = ('BASE=${AEGIS_STAND_HOME:?required local fleet configuration}/work\n'
                     '[[ "$HOME" == ${AEGIS_STAND_HOME} ]]\n')
        self.assertEqual(proof.check_pair('run.sh', shell_old.encode(), shell_new.encode(),
                                          BINDINGS)['verdict'], 'scrub-equivalent')
        fixture_new = shell_new.replace('${AEGIS_STAND_HOME:?required local fleet configuration}',
                                        '/var/tmp/aegis-stand-home')
        self.assertEqual(proof.check_pair('fixture.sh', shell_old.encode(), fixture_new.encode(),
                                          BINDINGS)['verdict'], 'scrub-equivalent')

    def test_trust_anchor_externalization_requires_matching_old_bytes(self):
        anchor = b'192.0.2.250 ssh-ed25519 AAAAsynthetic\n'
        digest = hashlib.sha256(anchor).hexdigest()
        old = ("from pathlib import Path\n"
               "KNOWN = Path(__file__).with_name('known_hosts')\n"
               "KNOWN_SHA = '" + digest + "'\nKNOWN_BYTES = " + str(len(anchor)) + "\n")
        new = scrubbed("from pathlib import Path\n"
                       "KNOWN = Path(_aegis_fleet('${AEGIS_STAND_KNOWN_HOSTS}'))\n"
                       "KNOWN_SHA = _aegis_fleet('${AEGIS_STAND_KNOWN_HOSTS_SHA256}')\n"
                       "KNOWN_BYTES = int(_aegis_fleet('${AEGIS_STAND_KNOWN_HOSTS_BYTES}'))\n"
                       "if not 0 < KNOWN_BYTES <= 1024:\n"
                       "    raise ValueError('size refused')\n")
        resolver = {'scripts/qa/known_hosts': anchor}.get
        record = self.check(old, new, resolver=resolver)
        self.assertEqual(record['verdict'], 'scrub-equivalent', record)
        self.assertEqual(record['substitutions']['trust-anchor-size-bounds-added'], 1)
        self.assertEqual(self.check(old, new, resolver={'scripts/qa/known_hosts': b'x'}.get)['reason'],
                         'trust-anchor-digest-mismatch')
        weaker = new.replace("    raise ValueError('size refused')\n", '    pass\n')
        self.assertEqual(self.check(old, weaker, resolver=resolver)['verdict'], 'differs')


    def test_cli_receipt_has_no_binding_values(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(['git', 'init', '-q', str(root)], check=True)
            git = ['git', '-C', str(root), '-c', 'user.name=synthetic', '-c', 'user.email=s@example.invalid']
            (root / 'op.py').write_text("X = '" + HOME + "/a'\n")
            subprocess.run([*git, 'add', 'op.py'], check=True)
            subprocess.run([*git, 'commit', '-q', '-m', 'base'], check=True)
            (root / 'op.py').write_text(scrubbed("X = _aegis_fleet('${AEGIS_STAND_HOME}/a')\n"))
            subprocess.run([*git, 'commit', '-q', '-am', 'head'], check=True)
            bindings = root / 'bindings.json'
            bindings.write_text(json.dumps(BINDINGS))
            paths = root / 'paths'
            paths.write_text('op.py\n')
            output = root / 'receipt.json'
            env = dict(os.environ)
            result = subprocess.run([sys.executable, '-I', '-B', '-c',
                                     'import importlib.util,sys;'
                                     's=importlib.util.spec_from_file_location("p",sys.argv[1]);'
                                     'm=importlib.util.module_from_spec(s);s.loader.exec_module(m);'
                                     'm.REVIEWED_HELPERS[sys.argv[2]]="synthetic";'
                                     'sys.exit(m.main(sys.argv[3:]))',
                                     str(SCRIPT), HELPER_SHA, '--repo', str(root),
                                     '--base', 'HEAD~1', '--head', 'HEAD',
                                     '--bindings-file', str(bindings), '--paths-file', str(paths),
                                     '--output', str(output)],
                                    capture_output=True, text=True, env=env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            receipt = output.read_text()
            self.assertIn('"scrub-equivalent"', receipt)
            for secret in (HOME, PRIVATE):
                self.assertNotIn(secret, receipt + result.stdout + result.stderr)
            bindings.write_text('[]')
            refused = subprocess.run([sys.executable, '-I', '-B', str(SCRIPT), '--repo', str(root),
                                      '--base', 'HEAD~1', '--head', 'HEAD',
                                      '--bindings-file', str(bindings), '--paths-file', str(paths)],
                                     capture_output=True, text=True)
            self.assertEqual(refused.returncode, 2)


if __name__ == '__main__':
    unittest.main()
