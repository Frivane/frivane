#!/usr/bin/env python3
"""One commit gives one archive: names are sorted and times come from the source.

Covers release_source_date_epoch and release_tar with a real GNU tar and Git,
and the use of both by the Linux archive and RPM builders. Needs no Rust build.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
LIBRARY = ROOT / "scripts/lib/release-path-remap.sh"
STAMP = "1700000000 +0000"


def gnu_tar():
    for name in ("tar", "gtar"):
        path = shutil.which(name)
        if path and "GNU tar" in subprocess.run([path, "--version"], capture_output=True, text=True, check=False).stdout:
            return path
    return None


class Shell(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-archives-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()

    def run_shell(self, root, command, **env):
        kept = {name: value for name, value in os.environ.items()
                if name != "SOURCE_DATE_EPOCH" and not name.startswith("GIT_")}
        kept["GIT_CEILING_DIRECTORIES"] = str(self.base.parent)
        tool = gnu_tar()
        if tool and Path(tool).name != "tar":
            (self.base / "bin").mkdir(exist_ok=True)
            if not (self.base / "bin/tar").exists():
                (self.base / "bin/tar").symlink_to(tool)
            kept["PATH"] = f"{self.base / 'bin'}{os.pathsep}{kept['PATH']}"
        script = f"set -euo pipefail\nROOT='{root}'\n. '{LIBRARY}'\n{command}"
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                              check=False, timeout=60, env={**kept, **env})

    def commit(self, root):
        git = ["git", "-C", str(root), "-c", "user.name=a", "-c", "user.email=a@b", "-c", "commit.gpgsign=false"]
        env = {**os.environ, "GIT_COMMITTER_DATE": STAMP}
        subprocess.run(["git", "-C", str(root), "init", "-q"], check=True, env=env)
        subprocess.run([*git, "commit", "-q", "--allow-empty", "--no-verify", "-m", "a"], check=True, env=env)


class Epoch(Shell):
    def test_the_time_is_the_commit_of_the_tree_itself(self):
        show = "release_source_date_epoch"
        self.assertEqual(self.run_shell(self.base, show).stdout, "")
        self.commit(self.base)
        self.assertEqual(self.run_shell(self.base, show).stdout, "1700000000")
        nested = self.base / "exported"
        nested.mkdir()
        result = self.run_shell(nested, show)
        self.assertEqual((result.returncode, result.stdout), (0, ""), "another repository's time was taken")
        self.assertEqual(self.run_shell(nested, show, SOURCE_DATE_EPOCH="1600000000").stdout, "1600000000")

    def test_a_linked_path_to_the_tree_is_the_tree(self):
        real = self.base / "real"
        real.mkdir()
        self.commit(real)
        (self.base / "link").symlink_to(real)
        self.assertEqual(self.run_shell(self.base / "link", "release_source_date_epoch").stdout, "1700000000")

    def test_a_wrong_value_refuses_before_an_archive_exists(self):
        (self.base / "stage").mkdir()
        for wrong in ("now", "-1", "1;2", "1234567890123"):
            result = self.run_shell(self.base, f"release_tar -C '{self.base}' -czf '{self.base}/a.tgz' stage",
                                    SOURCE_DATE_EPOCH=wrong)
            self.assertNotEqual(result.returncode, 0, wrong)
            self.assertFalse((self.base / "a.tgz").exists(), wrong)


class Archive(Shell):
    def build(self, name, order, stamp, **env):
        root = self.base / name
        (root / "out/stage/dir").mkdir(parents=True)
        for leaf in order:
            path = root / "out/stage" / leaf
            path.write_bytes(leaf.encode())
            path.chmod(0o644)
            os.utime(path, (stamp, stamp))
        for path in (root / "out/stage/dir", root / "out/stage"):
            path.chmod(0o755)
            os.utime(path, (stamp, stamp))
        archive = root / "a.tar.gz"
        result = self.run_shell(root, "release_tar --format=ustar --owner=0 --group=0 --numeric-owner "
                                f"-C '{root}/out' -czf '{archive}' stage", **env)
        self.assertEqual(result.returncode, 0, result.stderr)
        return archive

    @unittest.skipUnless(gnu_tar(), "no GNU tar")
    def test_two_archives_of_one_source_are_the_same_bytes(self):
        leaves = ["b", "a", "dir/z", "dir/y"]
        first = self.build("one", leaves, 1500000000, SOURCE_DATE_EPOCH="1700000000")
        second = self.build("two", leaves[::-1], 1600000000, SOURCE_DATE_EPOCH="1700000000")
        self.assertEqual(first.read_bytes(), second.read_bytes())
        with tarfile.open(first, "r:gz") as archive:
            members = archive.getmembers()
        self.assertEqual([item.name for item in members],
                         ["stage", "stage/a", "stage/b", "stage/dir", "stage/dir/y", "stage/dir/z"])
        self.assertEqual({(item.mtime, item.uid, item.gid) for item in members}, {(1700000000, 0, 0)})
        # Without a time of the source the same stages differ: the options matter.
        self.assertNotEqual(self.build("three", leaves, 1500000000).read_bytes(),
                            self.build("four", leaves, 1600000000).read_bytes())

    def test_a_failed_tar_is_a_failure(self):
        result = self.run_shell(self.base, f"release_tar -C '{self.base}' -czf '{self.base}/a.tgz' missing",
                                SOURCE_DATE_EPOCH="1700000000")
        self.assertNotEqual(result.returncode, 0)


class DebAndMessages(Shell):
    def test_dpkg_deb_gets_the_time_of_the_source(self):
        (self.base / "bin").mkdir()
        stub = self.base / "bin/dpkg-deb"
        stub.write_text('#!/bin/sh\nprintf "%s|%s" "${SOURCE_DATE_EPOCH-none}" "$*"\nexit "${STUB_RC:-0}"\n')
        stub.chmod(0o755)
        path = f"{self.base / 'bin'}{os.pathsep}{os.environ['PATH']}"
        call = "release_dpkg_deb --build -Zxz 'a b' c"
        self.assertEqual(self.run_shell(self.base, call, PATH=path).stdout, "none|--build -Zxz a b c")
        self.commit(self.base)
        self.assertEqual(self.run_shell(self.base, call, PATH=path).stdout, "1700000000|--build -Zxz a b c")
        self.assertEqual(self.run_shell(self.base, call, PATH=path, STUB_RC="7").returncode, 7)
        wrong = self.run_shell(self.base, call, PATH=path, SOURCE_DATE_EPOCH="now")
        self.assertNotEqual(wrong.returncode, 0)
        self.assertEqual(wrong.stdout, "")

    def test_build_messages_have_one_order(self):
        lines = ['{"reason":"b"}', '{"reason":"build-finished","success":true}', '{"reason":"a"}', '{"reason":"a"}']
        seen = set()
        for number, order in enumerate((lines, lines[::-1])):
            path = self.base / f"{number}.jsonl"
            path.write_text("\n".join(order) + "\n")
            path.chmod(0o600)
            result = self.run_shell(self.base, f"release_order_build_messages '{path}'", LC_ALL="en_US.UTF-8")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(sorted(path.read_text().splitlines()), sorted(lines))
            seen.add(path.read_bytes())
        self.assertEqual(len(seen), 1)
        self.assertNotEqual(self.run_shell(self.base, f"release_order_build_messages '{self.base}/missing'").returncode, 0)


class Wiring(unittest.TestCase):
    def source(self, name):
        return (ROOT / "scripts" / name).read_text(encoding="utf-8")

    def test_every_linux_archive_is_made_by_the_common_function(self):
        for name, count in (("build-package-root.sh", 1), ("build-release-bundle.sh", 2), ("build-rpm-packages.sh", 1)):
            created = [line for line in self.source(name).splitlines() if re.search(r"tar\b.* -C .* -czf ", line)]
            self.assertEqual(len(created), count, name)
            for line in created:
                self.assertRegex(line, r"^\s*release_tar ", name)
            self.assertIn('. "${ROOT}/scripts/lib/release-path-remap.sh"', self.source(name))

    def test_every_deb_and_the_client_record_use_them(self):
        for name in ("build-deb-package.sh", "build-split-deb-packages.sh"):
            built = re.findall(r"^.*dpkg-deb --root-owner-group --build.*$|^.*dpkg_deb --root-owner-group --build.*$",
                               self.source(name), re.M)
            self.assertEqual(len(built), 1, name)
            self.assertRegex(built[0], r"^\s*release_dpkg_deb ", name)
        bundle = self.source("build-release-bundle.sh")
        build = bundle.index('> "${CLIENT_BUILD_MESSAGES}"')
        order = bundle.index('release_order_build_messages "${CLIENT_BUILD_MESSAGES}"')
        self.assertLess(build, order)
        self.assertGreater(bundle.index("CLIENT_BUILD_MESSAGES", order + 60), order)

    def test_the_rpm_takes_its_build_time_from_the_source(self):
        source = self.source("build-rpm-packages.sh")
        self.assertIn('env ${epoch:+SOURCE_DATE_EPOCH="${epoch}"} rpmbuild', source)
        for macro in ("use_source_date_epoch_as_buildtime 1", "clamp_mtime_to_source_date_epoch 1",
                      "source_date_epoch_from_changelog 0"):
            self.assertIn(f'--define "{macro}"', source)
        self.assertEqual(len(re.findall(r"\brpmbuild --define", source)), 1)


if __name__ == "__main__":
    unittest.main()
