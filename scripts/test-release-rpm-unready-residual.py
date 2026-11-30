#!/usr/bin/env python3
"""Exercise the real RPM step and unready-RPM residual guard with inert temporary files."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'scripts/build-release-delivery.sh').read_text()
START = 'if [[ "${RPM_STATUS}" != "ready" ]]; then\n'
END = '\n# The public client is a separate artifact;'
assert SOURCE.count(START) == SOURCE.count(END) == 1
BLOCK = START + SOURCE.split(START, 1)[1].split(END, 1)[0]

STEP_START = 'RPM_STATUS="unavailable"\n'
assert SOURCE.count(STEP_START) == 1
STEP = STEP_START + SOURCE.split(STEP_START, 1)[1].split('# A builder without the RPM tools', 1)[0]


class RpmStep(unittest.TestCase):
    def run_step(self, tools, build, verify=0, revision=''):
        with tempfile.TemporaryDirectory() as name:
            top = Path(name)
            (top / 'bin').mkdir()
            (top / 'scripts').mkdir()
            programs = {top / 'scripts/build-rpm-packages.sh': build, top / 'bin/python3': verify}
            programs.update({top / 'bin' / tool: 0 for tool in tools})
            for path, code in programs.items():
                path.write_text('#!/bin/sh\necho "$0 $*" >> "$ROOT/calls"\nexit %d\n' % code)
                path.chmod(0o755)
            script = 'set -euo pipefail\n' + STEP + 'echo "${RPM_STATUS}:${RPM_REASON}"\n'
            done = subprocess.run(['/bin/bash', '-c', script], capture_output=True, text=True,
                                  env={'PATH': str(top / 'bin'), 'ROOT': name, 'OUTPUT_DIR': name,
                                       'ARCH': 'x86_64', 'VERSION': '0.0.1', 'DEBIAN_REVISION': revision})
            done.calls = (top / 'calls').read_text() if (top / 'calls').exists() else ''
            return done

    def test_built_set_is_ready(self):
        done = self.run_step(('rpmbuild', 'rpm'), 0)
        self.assertEqual((done.returncode, done.stdout), (0, 'ready:\n'), done.stderr)

    def test_the_rpm_build_and_check_take_the_debian_revision(self):
        # B-02 F6: the RPM Release is the DEB build revision, 1 without one.
        done = self.run_step(('rpmbuild', 'rpm'), 0, revision='16400')
        self.assertEqual(done.stdout, 'ready:\n', done.stderr)
        self.assertIn('scripts/build-rpm-packages.sh', done.calls)
        self.assertIn('--build-revision 16400', done.calls)
        self.assertIn('--rpm-release 16400', done.calls)
        done = self.run_step(('rpmbuild', 'rpm'), 0)
        self.assertNotIn('--build-revision', done.calls)
        self.assertIn('--rpm-release 1', done.calls)

    def test_failed_build_refuses_the_delivery(self):
        done = self.run_step(('rpmbuild', 'rpm'), 1)
        self.assertNotEqual(done.returncode, 0)
        self.assertNotIn('unavailable', done.stdout)
        self.assertIn('the RPM packages were not built', done.stderr)

    def test_unverified_set_refuses_the_delivery(self):
        self.assertNotEqual(self.run_step(('rpmbuild', 'rpm'), 0, verify=1).returncode, 0)

    def test_builder_without_the_tools_says_so(self):
        done = self.run_step((), 1)
        self.assertEqual((done.returncode, done.stdout), (0, 'unavailable:rpmbuild_or_rpm_missing\n'), done.stderr)


class UnreadyRpmResidual(unittest.TestCase):
    def run_case(self, filename=None, symlink=False):
        with tempfile.TemporaryDirectory() as name:
            output = Path(name)
            if filename:
                target = output / filename
                if symlink:
                    target.symlink_to(output / 'missing-target')
                else:
                    target.write_text('inert stale data')
            script = 'set -euo pipefail\n' + BLOCK
            return subprocess.run(['bash', '-c', script], env={'OUTPUT_DIR': str(output),
                                                               'RPM_STATUS': 'unavailable',
                                                               'PATH': '/usr/bin:/bin'},
                                  capture_output=True, text=True)

    def test_clean_unavailable_directory_passes(self):
        self.assertEqual(self.run_case().returncode, 0)

    def test_marker_only_refused(self):
        self.assertNotEqual(self.run_case('rpm-packages.manifest.json').returncode, 0)

    def test_arch_specific_marker_only_refused(self):
        self.assertNotEqual(self.run_case('rpm-packages-aarch64.manifest.json').returncode, 0)

    def test_dangling_marker_symlink_refused(self):
        self.assertNotEqual(self.run_case('rpm-packages.manifest.json', symlink=True).returncode, 0)

    def test_orphan_sidecar_refused(self):
        self.assertNotEqual(self.run_case('orphan.rpm.sha256').returncode, 0)


if __name__ == '__main__':
    unittest.main()
