"""The RPM Release carries the build revision of the split DEBs. No rpmbuild.

B-02 set 10 F6: sets 9 and 10 both built aegis-client-0.3.50-1.el9 with
different bytes, so dnf upgrade and downgrade between them said "Nothing to
do". The DEBs of the same sets were 0.3.50-16380 and 0.3.50-16390.
"""

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / "scripts/build-rpm-packages.sh"
DELIVERY = ROOT / "scripts/build-release-delivery.sh"
VERIFIER = ROOT / "scripts/verify-rpm-package-set.py"


def pair(directory, releases, arch="x86_64"):
    packages = {}
    for role, release in zip(("server", "client"), releases):
        package = "frivane-" + role
        name = "%s-0.3.50-%s.el9.%s.rpm" % (package, release, arch)
        data = ("inert %s %s" % (role, release)).encode()
        (directory / name).write_bytes(data)
        (directory / (name + ".sha256")).write_text("%s  %s\n" % (hashlib.sha256(data).hexdigest(), name))
        packages[package] = {"rpm_file": name, "sha256_file": name + ".sha256"}
    (directory / "rpm-packages.manifest.json").write_text(
        json.dumps({"version": "0.3.50", "arch": arch, "packages": packages}))


def verify(directory, *extra):
    return subprocess.run([sys.executable, "-I", "-B", str(VERIFIER), str(directory), "--arch", "x86_64",
                           "--version", "0.3.50", *extra], capture_output=True, text=True, timeout=30)


class RpmBuildRevision(unittest.TestCase):
    def test_spec_release_is_the_build_revision(self):
        source = BUILDER.read_text()
        self.assertNotIn("Release:        1%{?dist}", source)
        self.assertEqual(re.findall(r"^Release: +(.+)$", source, re.M), ["${RPM_RELEASE}%{?dist}"])
        self.assertIn('--release "${RPM_RELEASE}"', source)
        self.assertEqual(source.count('--rpm-release "${RPM_RELEASE}"'), 2)

    def test_delivery_passes_the_debian_revision_to_the_rpm_build(self):
        source = DELIVERY.read_text()
        rpm = source.split('"${ROOT}/scripts/build-rpm-packages.sh"', 1)[1].split("RPM_STATUS=", 1)[0]
        self.assertIn('rpm_revision_args=(--build-revision "${DEBIAN_REVISION}")', source)
        self.assertIn('${rpm_revision_args[@]+"${rpm_revision_args[@]}"}', rpm)
        self.assertIn('--rpm-release "${DEBIAN_REVISION:-1}"', rpm)

    def test_builder_refuses_a_noncanonical_revision_before_building(self):
        for revision in ("0", "016390", "16390a", "1" * 19):
            done = subprocess.run(["bash", str(BUILDER), "/nonexistent-output", "--build-revision", revision],
                                  capture_output=True, text=True, timeout=30)
            self.assertEqual(done.returncode, 1, revision)
            self.assertIn("build revision must be a canonical positive integer", done.stderr)

    def test_verifier_accepts_the_revision_pair(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            pair(directory, ("16400", "16400"))
            done = verify(directory, "--rpm-release", "16400")
            self.assertEqual(done.returncode, 0, done.stderr)
            done = verify(directory)
            self.assertEqual(done.returncode, 0, done.stderr)

    def test_verifier_refuses_another_or_mixed_release(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            pair(directory, ("16400", "16400"))
            self.assertNotEqual(verify(directory, "--rpm-release", "1").returncode, 0)
            self.assertNotEqual(verify(directory, "--rpm-release", "016400").returncode, 0)
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            pair(directory, ("16390", "16400"))
            done = verify(directory)
            self.assertNotEqual(done.returncode, 0)
            self.assertIn("RPM pair release mismatch", done.stderr)


if __name__ == "__main__":
    unittest.main()
