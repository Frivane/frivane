#!/usr/bin/env python3
"""The arm64 DEB cross build: pinned host toolchain and target-only environment.

No compiler runs here: the toolchain is a fixture tree, `uname` is a fixture
program. The real build is the release builder's own acceptance.
"""
import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
CROSS = ROOT / "scripts/lib/portable-cross-arm64.sh"
DRIVER = ROOT / "scripts/build-portable-split-deb.sh"


def load():
    path = ROOT / "scripts/lib/portable_cross_toolchain.py"
    spec = importlib.util.spec_from_file_location("portable_cross_toolchain", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Toolchain(unittest.TestCase):
    def setUp(self):
        self.module = load()
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-cross-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.host = self.base / "host"
        for name in self.module.FILES:
            self.put(self.host / name[1:], name.encode())
        for link, target in self.module.LINKS.items():
            (self.host / link[1:]).parent.mkdir(parents=True, exist_ok=True)
            os.symlink(target, self.host / link[1:])
        for name in self.module.TREES:
            self.put(self.host / name[1:] / "nested/header.h", name.encode())
            os.symlink("header.h", self.host / name[1:] / "nested/alias.h")
        self.rust = self.base / "rust"
        for name in ("bin/rustc", "bin/cargo", "rustup",
                     "lib/rustlib/aarch64-unknown-linux-gnu/lib/libstd.rlib"):
            self.put(self.rust / name, name.encode())
        self.lock = self.observe()

    @staticmethod
    def put(path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def observe(self):
        started = {name: self.rust / "rustup" for name in ("cargo", "rustc")}
        return self.module.observe(str(self.host), "1.97.1", self.rust, started)

    def test_the_reviewed_host_is_admitted(self):
        self.assertEqual(self.module.differences(self.lock, self.observe()), [])

    def test_every_pinned_file_is_load_bearing(self):
        names = [self.host / name[1:] for name in self.module.FILES]
        names += [self.host / name[1:] / "nested/header.h" for name in self.module.TREES]
        names += [self.rust / "bin/rustc", self.rust / "bin/cargo",
                  self.rust / "lib/rustlib/aarch64-unknown-linux-gnu/lib/libstd.rlib"]
        for path in names:
            original = path.read_bytes()
            path.write_bytes(original + b"x")
            self.assertEqual(len(self.module.differences(self.lock, self.observe())), 1, path)
            path.write_bytes(original)
        self.assertEqual(self.module.differences(self.lock, self.observe()), [])

    def test_added_removed_and_redirected_headers_are_refused(self):
        tree = self.host / self.module.TREES[0][1:]
        self.put(tree / "stddef.h", b"extra")
        self.assertNotEqual(self.module.differences(self.lock, self.observe()), [])
        (tree / "stddef.h").unlink()
        (tree / "nested/alias.h").unlink()
        os.symlink("other.h", tree / "nested/alias.h")
        self.assertNotEqual(self.module.differences(self.lock, self.observe()), [])
        shutil.rmtree(tree / "nested")
        with self.assertRaises(ValueError):
            self.observe()

    def test_the_programs_that_are_started_are_the_reviewed_ones(self):
        (self.rust / "rustup").write_bytes(b"#!/bin/sh\nexec another-cargo\n")
        self.assertEqual(self.module.differences(self.lock, self.observe()),
                         ["cargo command", "rustc command"])

    def test_a_header_link_may_not_leave_the_hashed_tree(self):
        outside = self.host / "outside.h"
        outside.write_bytes(b"x")
        os.symlink(outside, self.host / self.module.TREES[0][1:] / "outside.h")
        with self.assertRaises(ValueError):
            self.observe()

    def test_the_names_gcc_starts_are_pinned(self):
        for link in self.module.LINKS:
            path = self.host / link[1:]
            target = os.readlink(path)
            path.unlink()
            os.symlink("/tmp/other", path)
            with self.assertRaises(ValueError):
                self.observe()
            path.unlink()
            os.symlink(target, path)

    def test_a_substituted_driver_link_or_file_kind_is_refused(self):
        link = self.host / "usr/bin/aarch64-linux-gnu-gcc"
        link.unlink()
        os.symlink("aarch64-linux-gnu-gcc-14", link)
        with self.assertRaises(ValueError):
            self.observe()
        link.unlink()
        self.put(link, b"#!/bin/sh\n")
        with self.assertRaises(ValueError):
            self.observe()

    def test_a_lock_cannot_drop_a_name_or_change_its_subject(self):
        for change in (lambda d: d["files"].popitem(), lambda d: d["trees"].clear(),
                       lambda d: d.pop("rust"), lambda d: d.update(schema="other"),
                       lambda d: d.update(rust_toolchain="1.98.0"),
                       lambda d: d["files"].update({"/usr/bin/x": "0" * 64})):
            lock = copy.deepcopy(self.lock)
            change(lock)
            self.assertNotEqual(self.module.differences(lock, self.observe()), [])

    def test_the_committed_lock_names_the_whole_toolchain(self):
        lock = json.loads(self.module.LOCK.read_text(encoding="utf-8"))
        self.assertEqual(set(lock["files"]), set(self.module.FILES))
        self.assertEqual(set(lock["trees"]), set(self.module.TREES))
        self.assertEqual(set(lock["rust"]), {"rustc", "cargo", "std", "cargo command", "rustc command"})
        self.assertEqual(set(lock["packages"]), set(self.module.PACKAGES))
        self.assertEqual(lock["rust_toolchain"], self.module.pinned_toolchain(ROOT))
        for section in ("files", "trees", "rust"):
            for digest in lock[section].values():
                self.assertRegex(digest, r"^[0-9a-f]{64}$")


class Environment(unittest.TestCase):
    def run_shell(self, script, machine="x86_64", system="Linux", arch="arm64", **env):
        with tempfile.TemporaryDirectory(prefix="aegis-cross-env-") as name:
            uname = Path(name) / "uname"
            uname.write_text(f'#!/bin/sh\n[ "$1" = -m ] && echo {machine} || echo {system}\n')
            uname.chmod(0o755)
            base = {"PATH": f"{name}:/usr/bin:/bin", "HOME": "/nonexistent"}
            base.update(env)
            head = (f"set -euo pipefail\nROOT='{ROOT}' arch={arch} sysroot=/pin/sysroot\n"
                    f"cc_wrapper=/pin/cc cxx_wrapper=/pin/cxx\n. '{CROSS}'\n")
            return subprocess.run(["bash", "-c", head + script], capture_output=True, text=True,
                                  timeout=30, env=base, check=False)

    def environment(self, **env):
        result = self.run_shell("portable_cross_environment\nenv", **env)
        self.assertEqual(result.returncode, 0, result.stderr)
        return dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)

    def test_only_an_x86_64_linux_host_crosses_and_only_to_arm64(self):
        for machine, system, arch, wanted in (
                ("x86_64", "Linux", "arm64", 0), ("x86_64", "Linux", "amd64", 1),
                ("aarch64", "Linux", "arm64", 1), ("x86_64", "Darwin", "arm64", 1),
                ("arm64", "Darwin", "arm64", 1)):
            result = self.run_shell("portable_cross_wanted", machine, system, arch)
            self.assertEqual(result.returncode, wanted, (machine, system, arch))

    def test_generic_variables_never_name_the_cross_compiler(self):
        inherited = {name: "/pin/cc --sysroot=/pin/sysroot" for name in (
            "CC", "CXX", "CFLAGS", "CXXFLAGS", "HOST_CFLAGS", "TARGET_CFLAGS", "RUSTFLAGS",
            "CMAKE_SYSROOT", "CMAKE_C_COMPILER", "CMAKE_CXX_COMPILER", "CMAKE_C_FLAGS",
            "CMAKE_CXX_FLAGS", "PKG_CONFIG_SYSROOT_DIR", "PKG_CONFIG_LIBDIR", "CARGO_BUILD_TARGET")}
        values = self.environment(**inherited)
        for name in inherited:
            self.assertNotIn(name, values)
        self.assertEqual(values["CC_x86_64_unknown_linux_gnu"], "/usr/bin/gcc")
        self.assertEqual(values["CC_aarch64_unknown_linux_gnu"], "/pin/cc")
        self.assertEqual(values["CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER"], "/pin/cc")
        self.assertEqual(values["CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS"],
                         "-C link-arg=--sysroot=/pin/sysroot")

    def test_a_variable_that_selects_another_tool_refuses_the_build(self):
        clean = self.run_shell("portable_cross_refuse_environment", CARGO_HOME="/c",
                               CARGO_BUILD_JOBS="2", CARGO_TARGET_DIR="/t", RUSTUP_HOME="/r",
                               CARGO_NET_OFFLINE="true", CARGO_PROFILE_DEV_DEBUG="0",
                               AEGIS_BUILD_GIT_SHA="x", LANG="C", LC_ALL="C")
        self.assertEqual(clean.returncode, 0, clean.stderr)
        for name in ("RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTFLAGS",
                     "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_BUILD_RUSTFLAGS",
                     "CARGO_BUILD_TARGET", "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER",
                     "CC", "CC_aarch64-unknown-linux-gnu", "CFLAGS_aarch64-unknown-linux-gnu",
                     "TARGET_CC", "HOST_CFLAGS", "AR", "CMAKE", "CMAKE_TOOLCHAIN_FILE",
                     "CMAKE_TOOLCHAIN_FILE_aarch64-unknown-linux-gnu", "CPATH", "C_INCLUDE_PATH",
                     "CPLUS_INCLUDE_PATH", "LIBRARY_PATH", "COMPILER_PATH", "GCC_EXEC_PREFIX",
                     "PKG_CONFIG_PATH", "PKG_CONFIG", "LD_PRELOAD_X", "LDFLAGS",
                     "AWS_LC_SYS_CMAKE_BUILDER", "CRATE_CC_NO_DEFAULTS", "CROSS_COMPILE", "CXXSTDLIB",
                     "CXXSTDLIB_aarch64-unknown-linux-gnu", "TARGET_CXXSTDLIB", "TARGET_CMAKE",
                     "HOST_CMAKE_GENERATOR", "TARGET_CMAKE_TOOLCHAIN_FILE", "TARGET_PKG_CONFIG_PATH",
                     "MAKE", "MAKEFLAGS", "ASM_NASM", "CC_ENABLE_DEBUG_OUTPUT"):
            refused = self.run_shell("portable_cross_refuse_environment", **{name: "x"})
            self.assertEqual(refused.returncode, 1, name)
            self.assertIn("refuses " + name, refused.stderr)

    def test_the_cross_compiler_gets_no_header_of_the_build_host(self):
        values = self.environment()
        for name in ("CFLAGS_aarch64_unknown_linux_gnu", "CXXFLAGS_aarch64_unknown_linux_gnu"):
            words = values[name].split()
            self.assertIn("-nostdinc", words)
            places = [words[i + 1] for i, word in enumerate(words) if word == "-isystem"]
            self.assertIn("/pin/sysroot/usr/include", places)
            for place in places:
                self.assertRegex(place, r"^(/pin/sysroot/|/usr/lib/gcc-cross/aarch64-linux-gnu/13/"
                                        r"include$|/usr/aarch64-linux-gnu/include/c\+\+/13)")
        self.assertIn("-nostdinc++", values["CXXFLAGS_aarch64_unknown_linux_gnu"].split())

    def test_names_and_targets_follow_the_cross_target_only_when_it_is_set(self):
        arch = f". '{ROOT}/scripts/lib/host-arch.sh'\nhost_arch\nmap_deb_arch \"$(host_arch)\""
        crossed = self.run_shell("portable_cross_environment\n" + arch)
        self.assertEqual(crossed.stdout.split(), ["aarch64", "arm64"])
        native = self.run_shell(arch)
        self.assertEqual(native.stdout.split(), ["x86_64", "amd64"])
        remap = f". '{ROOT}/scripts/lib/release-path-remap.sh'\n"
        show = "release_remapped sh -c 'echo ${CARGO_BUILD_TARGET:-native}'\necho ${CARGO_BUILD_TARGET:-native}"
        crossed = self.run_shell("portable_cross_environment\n" + remap + show)
        self.assertEqual(crossed.stdout.split(), ["aarch64-unknown-linux-gnu", "native"])
        self.assertEqual(self.run_shell(remap + show).stdout.split(), ["native", "native"])

    def test_a_refused_toolchain_or_probe_stops_before_the_build(self):
        with tempfile.TemporaryDirectory(prefix="aegis-cross-admit-") as name:
            base = Path(name)
            (base / "scripts/lib").mkdir(parents=True)
            check = base / "scripts/lib/portable_cross_toolchain.py"
            cc, nm = base / "cc", base / "aarch64-linux-gnu-nm"
            cc.write_text('#!/bin/sh\nexit ${CC_RC:-0}\n')
            nm.write_text('#!/bin/sh\nprintf "%s\\n" $NM_SYMBOLS\n')
            for tool in (cc, nm):
                tool.chmod(0o755)
            # The real program is started by its absolute path.
            script = (f"portable_cross_environment\nROOT='{base}' cc_wrapper='{cc}'\n"
                      f"function /usr/bin/aarch64-linux-gnu-nm {{ '{nm}' \"$@\"; }}\n"
                      "portable_cross_admit")
            for body, env, expected in (
                    ("raise SystemExit(0)", {"NM_SYMBOLS": "__isoc99_sscanf strtol"}, 0),
                    ("raise SystemExit(1)", {"NM_SYMBOLS": "__isoc99_sscanf strtol"}, 1),
                    ("raise SystemExit(0)", {"NM_SYMBOLS": "__isoc23_sscanf __isoc23_strtol"}, 1),
                    ("raise SystemExit(0)", {"NM_SYMBOLS": "__isoc99_sscanf __isoc23_strtol"}, 1),
                    ("raise SystemExit(0)", {"NM_SYMBOLS": ""}, 1),
                    ("raise SystemExit(0)", {"NM_SYMBOLS": "__isoc99_sscanf", "CC_RC": "1"}, 1)):
                check.write_text(body + "\n")
                result = self.run_shell(script, **env)
                self.assertEqual(result.returncode, expected, (body, env, result.stderr))

    def test_archive_times_come_from_the_commit(self):
        with tempfile.TemporaryDirectory(prefix="aegis-epoch-") as name:
            show = f"ROOT='{name}'; portable_source_date_epoch && sh -c 'echo ${{SOURCE_DATE_EPOCH:-none}}'"
            git = ["git", "-C", name, "-c", "user.name=a", "-c", "user.email=a@b"]
            stamp = {**os.environ, "GIT_COMMITTER_DATE": "1700000000 +0000", "GIT_CEILING_DIRECTORIES": str(Path(name).parent)}
            self.assertEqual(self.run_shell(show, GIT_CEILING_DIRECTORIES=str(Path(name).parent)).stdout, "none\n")
            subprocess.run([*git[:3], "init", "-q"], check=True, env=stamp)
            subprocess.run([*git, "commit", "-q", "--allow-empty", "--no-verify", "-m", "a"], check=True, env=stamp)
            self.assertEqual(self.run_shell(show).stdout, "1700000000\n")
            self.assertEqual(self.run_shell(show, SOURCE_DATE_EPOCH="1600000000").stdout, "1600000000\n")
            for wrong in ("now", "-1", "1;2"):
                refused = self.run_shell(show, SOURCE_DATE_EPOCH=wrong)
                self.assertEqual((refused.returncode, refused.stdout), (1, ""), wrong)

    @unittest.skipUnless(shutil.which("dpkg-deb"), "no dpkg-deb")
    def test_two_packages_of_one_source_are_the_same_bytes(self):
        found = []
        for step in (1, 2):
            with tempfile.TemporaryDirectory(prefix="aegis-epoch-") as name:
                stage = Path(name) / "stage"
                (stage / "DEBIAN").mkdir(parents=True)
                (stage / "DEBIAN/control").write_text(
                    "Package: a\nVersion: 1\nArchitecture: all\nMaintainer: a <a@b>\nDescription: a\n")
                (stage / "file").write_text("x")
                for path in (stage, stage / "DEBIAN", stage / "DEBIAN/control", stage / "file"):
                    path.chmod(0o755)
                    os.utime(path, (1700000000 + step, 1700000000 + step))
                for epoch in ("1600000000", ""):
                    env = {"PATH": os.environ["PATH"], **({"SOURCE_DATE_EPOCH": epoch} if epoch else {})}
                    out = Path(name) / f"{epoch}.deb"
                    subprocess.run(["dpkg-deb", "--root-owner-group", "--build", "-Zxz", str(stage), str(out)],
                                   check=True, env=env, capture_output=True)
                    found.append((epoch, out.read_bytes()))
        self.assertEqual(found[0], found[2])
        self.assertNotEqual(found[1], found[3])

    def test_driver_admits_the_cross_toolchain_before_cargo(self):
        source = DRIVER.read_text(encoding="utf-8")
        self.assertLess(source.index("portable_source_date_epoch || exit 1"),
                        source.index('exec nice -n 19 "${ROOT}/scripts/build-split-deb-packages.sh"'))
        self.assertLess(source.index("portable_cross_environment\n"), source.index("portable_cross_admit"))
        self.assertLess(source.index("portable_cross_admit || exit 1"),
                        source.index('exec nice -n 19 "${ROOT}/scripts/build-split-deb-packages.sh"'))
        self.assertIn("unset AEGIS_RELEASE_CROSS_TARGET\n", source)
        self.assertLess(source.index("portable_cross_refuse_environment || exit 1"),
                        source.index('export CC="$cc_wrapper"'))
        for name in ("build-release-bundle.sh", "build-rpm-packages.sh"):
            self.assertIn("the cross build produces split DEBs only",
                          (ROOT / "scripts" / name).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
