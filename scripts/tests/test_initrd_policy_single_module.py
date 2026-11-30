"""The boot-policy helper is one pinned file, shipped and published unchanged.

Review cases M06 (a helper that cannot load is published) and M07 (a planted
sibling runs beside the published helper) and the configure divergence notice.
Rootless; no cargo or rustc.
"""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from public_initrd_fixtures import p

ROOT = Path(__file__).resolve().parents[2]
LIB = ROOT / 'scripts/lib'
HELPER_NAMES = ('aegis_initrd_policy.py', 'aegis_initrd_classic.py',
                'aegis_auto_foreign_policy.py', 'aegis_auto_ufw_pins.json')


def bundle(directory):
    for name in HELPER_NAMES:
        (directory / name).write_bytes((LIB / name).read_bytes())
        (directory / name).chmod(0o644)


class SingleModule(unittest.TestCase):
    def test_published_helpers_are_the_source_bytes(self):
        files = p.release_helper_bytes(str(LIB))
        for name in HELPER_NAMES:
            self.assertEqual(files[p.POLICY_LIB / name], (LIB / name).read_bytes(), name)

    def test_no_sibling_module_and_no_loader(self):
        self.assertFalse((LIB / 'aegis_initrd_policy_order.py').exists())
        source = (LIB / 'aegis_initrd_policy.py').read_text()
        self.assertNotIn('aegis_initrd_policy_order', source)
        self.assertNotIn('INITRD_ORDER_BODY', source)
        self.assertNotIn('exec(compile(', source)


    def test_m06_helper_that_does_not_compile_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle(root)
            raw = (LIB / 'aegis_initrd_policy.py').read_bytes()
            (root / 'aegis_initrd_policy.py').write_bytes(raw[:len(raw) // 2] + b'\ndef (\n')
            with self.assertRaisesRegex(ValueError, p.HELPER_UNVERIFIED + '.*does not compile'):
                p.release_helper_bytes(str(root))

    def test_cached_compilation_checks_changed_bytes_with_the_same_metadata(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle(root)
            target = root / 'aegis_initrd_policy.py'
            valid = target.read_bytes() + b'\n# compilation cache regression\n'
            target.write_bytes(valid)
            original = target.stat()
            with mock.patch.object(p, 'compile', wraps=compile, create=True) as compiler:
                p.release_helper_bytes(str(root))
                checked = compiler.call_count
                self.assertGreaterEqual(checked, 1)
                p.release_helper_bytes(str(root))
                self.assertEqual(compiler.call_count, checked)
                invalid = b'def (\n' + valid[6:]
                self.assertEqual(len(invalid), len(valid))
                target.write_bytes(invalid)
                os.utime(target, ns=(original.st_atime_ns, original.st_mtime_ns))
                with self.assertRaisesRegex(
                        ValueError, p.HELPER_UNVERIFIED + '.*does not compile'):
                    p.release_helper_bytes(str(root))
                self.assertEqual(compiler.call_count, checked + 1)

    def test_m06_published_policy_copy_runs_alone(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for path, raw in p.release_helper_bytes(str(LIB)).items():
                (root / path.name).write_bytes(raw)
            done = subprocess.run(
                [sys.executable, '-I', '-B', str(root / 'aegis_initrd_policy.py'), '--help'],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn('kernel-hook', done.stdout)

    def test_m07_planted_sibling_beside_the_copy_does_not_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for path, raw in p.release_helper_bytes(str(LIB)).items():
                (root / path.name).write_bytes(raw)
            marker = root / 'planted-ran'
            (root / 'aegis_initrd_policy_order.py').write_text(
                'from pathlib import Path\nPath(%r).write_text("x")\n' % str(marker))
            done = subprocess.run(
                [sys.executable, '-I', '-B', str(root / 'aegis_initrd_policy.py'), '--help'],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertFalse(marker.exists())
            self.assertNotIn(p.POLICY_LIB / 'aegis_initrd_policy_order.py',
                             p.release_helper_bytes(str(root)))


class ConfigureDivergence(unittest.TestCase):
    """The configure notice is shell and cmp; it reports and does not fail."""

    def block(self, policy, package):
        text = (ROOT / 'scripts/build-split-deb-packages.sh').read_text()
        start = text.index('  # The boot policy copy is the dracut source of truth.')
        end = text.index('    done\n  fi\n', start) + len('    done\n  fi\n')
        self.assertNotIn('python', text[start:end])
        return (text[start:end].replace('/usr/lib/aegis/initrd-policy', str(policy))
                .replace('/usr/local/lib/aegis/helpers/lib/', str(package) + '/'))

    def run_block(self, policy, package):
        script = 'set -e\n' + self.block(policy, package) + 'echo configure-continued\n'
        return subprocess.run(['sh', '-c', script], capture_output=True, text=True, timeout=30)

    def test_equal_differing_missing_and_absent(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            policy, package = root / 'policy', root / 'package'
            policy.mkdir()
            package.mkdir()
            bundle(policy)
            bundle(package)
            done = self.run_block(policy, package)
            self.assertEqual((done.returncode, done.stderr), (0, ''))
            self.assertIn('configure-continued', done.stdout)
            (package / 'aegis_initrd_classic.py').write_bytes(b'other\n')
            (package / 'aegis_auto_ufw_pins.json').unlink()
            done = self.run_block(policy, package)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn('configure-continued', done.stdout)
            self.assertIn('initrd_policy_helper_diverged: aegis_initrd_classic.py (cmp 1',
                          done.stderr)
            self.assertIn('initrd_policy_helper_diverged: aegis_auto_ufw_pins.json (cmp 2',
                          done.stderr)
            self.assertNotIn('aegis_initrd_policy.py', done.stderr)
            (policy / 'aegis-debian13').write_bytes(b'\x7fELF-policy-program\n')
            done = self.run_block(policy, package)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertNotIn('aegis-debian13', done.stderr)
            self.assertIn('initrd_policy_helper_diverged: aegis_initrd_classic.py (cmp 1',
                          done.stderr)
            done = self.run_block(root / 'absent', package)
            self.assertEqual((done.returncode, done.stderr), (0, ''))

    def test_configure_runs_no_added_python(self):
        text = (ROOT / 'scripts/build-split-deb-packages.sh').read_text()
        configure = text[text.index('if [ "${1:-}" = configure ]; then'):]
        configure = configure[:configure.index('\nEOF\n')]
        self.assertNotIn('report-helper-divergence', configure)
        self.assertNotIn('atexit', configure)
        self.assertIn('if [ -n "${sums}" ] && [ -f "${sums}" ] && [ ! -L "${sums}" ]; then',
                      configure)


class HelperGenerations(unittest.TestCase):
    """A policy applied with other helper bytes is not recognised by this helper.

    The configure notice and the install guide must not advise what the code
    refuses. When a transition between helper generations exists, the first
    test fails and both texts are due for a rewrite.
    """

    def other_generation(self, directory):
        bundle(directory)
        with open(directory / 'aegis_initrd_classic.py', 'ab') as stream:
            stream.write(b'# another release\n')
        files = dict(p.policy_files())
        files.update(p.release_helper_bytes(str(directory)))
        return p.policy_hashes(files)

    def test_other_helper_bytes_are_refused_for_every_action(self):
        with tempfile.TemporaryDirectory() as temporary:
            owned = self.other_generation(Path(temporary))
        self.assertNotEqual(owned, p.policy_hashes(p.policy_files()))
        manifest = {'schema': 'aegis_initrd_policy_owner_v1', 'phase': 'active', 'owned': owned}
        for allow_previous in (False, True):
            with self.assertRaisesRegex(ValueError, 'initrd ownership manifest differs from source'):
                p.owned_policy_sources(manifest, allow_previous=allow_previous)
        # apply after an uninstall accepts only a history it knows.
        known = [p.policy_hashes(files) for files in (p.policy_files(), *p.previous_policy_files())]
        self.assertNotIn(owned, known)

    def test_notice_and_guide_do_not_advise_the_refused_apply(self):
        builder = (ROOT / 'scripts/build-split-deb-packages.sh').read_text()
        notice = next(line for line in builder.splitlines()
                      if 'echo "initrd_policy_helper_diverged:' in line)
        guide = (ROOT / 'docs/users/linux/install.md').read_text()
        guide = guide[guide.index('## Update and version rollback'):
                      guide.index('## Interrupted installation and removal')]
        guide = ' '.join(guide.split())
        for text in (notice, guide):
            self.assertNotIn('apply the matching', text)
            self.assertNotIn('matches the package just installed', text)
            self.assertIn('boot source of truth' if text is notice else 'source of truth', text)
        self.assertIn('is not supported in this version', notice)
        self.assertIn('Keep the bundle the policy was applied from', notice)
        self.assertIn('Update and version rollback in docs/users/linux/install.md', notice)
        self.assertIn('cannot move an applied boot policy', guide)
        self.assertIn('`initrd ownership manifest differs from source`', guide)
        self.assertIn('`unrecognized inactive initrd history`', guide)
        self.assertIn('Do not answer the notice with `initrd-policy apply` from the newer bundle',
                      guide)


if __name__ == '__main__':
    unittest.main()
