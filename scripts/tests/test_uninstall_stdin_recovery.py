"""The two recovery paths of the Ubuntu uninstall wrapper find the manual purge module.

1. The documented recovery reads the wrapper from standard input
   (sudo bash -s -- purge < scripts/aegis-ubuntu-uninstall.sh). It has no file
   and no sibling lib/. It takes the first present fixed copy of the module
   (installed helper, active journal's retained lib/, passive retained tree),
   with the same owner and mode walk and only with this commit's exact bytes.
   Its preflight runs the first fixed copy of the wrapper by a held descriptor.
2. The AUTO coordinator retains the wrapper in
   /var/lib/aegis-auto-uninstall/recovery/ and runs it after dpkg removed the
   packaged helpers. The retained lib/ module goes with it, under the recovery
   manifest. No root; the walk admits the caller as owner in a fake root.
"""

import hashlib
import importlib.util
import os
import shutil
import stat
import subprocess
import tempfile
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from private_uninstall_fixture import private_uninstall

ROOT = Path(__file__).resolve().parents[2]
UNINSTALL = ROOT / "scripts/aegis-ubuntu-uninstall.sh"
MANUAL = ROOT / "scripts/lib/aegis-ubuntu-manual-purge.sh"
REFUSED = "FATAL: manual purge module refused"
INSTALLED = "usr/local/lib/aegis/helpers"
ACTIVE = "var/lib/aegis-auto-uninstall/recovery"
PASSIVE = ACTIVE + "/helpers"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def stdin_run(root, action, extra_env=None):
    env = {**os.environ, "AEGIS_UNINSTALL_SKIP_ROOT_CHECK": "1",
           "AEGIS_UNINSTALL_FAKE_ROOT": str(root), **(extra_env or {})}
    return subprocess.run(["bash", "-s", "--", action], input=UNINSTALL.read_bytes(),
                          capture_output=True, env=env, timeout=300)


class Fixture(unittest.TestCase):
    def root(self):
        # As root, the retained-source check admits no writable ancestor, not
        # even sticky /tmp (production: /var/lib is root 0755).
        base = "/root" if os.geteuid() == 0 and os.path.isdir("/root") else None
        raw = tempfile.mkdtemp(prefix="aegis-stdin-", dir=base)
        self.addCleanup(shutil.rmtree, raw, True)
        root = Path(os.path.realpath(raw))
        root.chmod(0o755)
        return root

    def place(self, root, base, mode=0o644, body=None, directory_mode=0o755):
        library = root / base / "lib"
        library.mkdir(parents=True)
        for part in [library, *library.relative_to(root).parents]:
            if str(part) != ".":
                (root / part).chmod(directory_mode)
        module = library / "aegis-ubuntu-manual-purge.sh"
        module.write_bytes(MANUAL.read_bytes() if body is None else body)
        module.chmod(mode)
        return module


class StandardInputModule(Fixture):
    def test_the_pin_is_this_commits_module(self):
        pin = [line for line in UNINSTALL.read_text().splitlines()
               if line.startswith("MANUAL_PURGE_MODULE_SHA256=")]
        self.assertEqual(pin, ["MANUAL_PURGE_MODULE_SHA256=" +
                               hashlib.sha256(MANUAL.read_bytes()).hexdigest()])

    def test_stdin_verify_reaches_the_main_section_with_the_installed_module(self):
        root = self.root()
        self.place(root, INSTALLED)
        done = stdin_run(root, "verify")
        stderr = done.stderr.decode(errors="replace")
        self.assertNotIn(REFUSED, stderr)
        self.assertNotIn("unbound variable", stderr)
        self.assertIn(b"verify=", done.stdout)

    def test_each_retained_copy_serves_when_the_installed_one_is_gone(self):
        for base, mode in ((ACTIVE, 0o600), (PASSIVE, 0o755)):
            with self.subTest(base=base):
                root = self.root()
                self.place(root, base, mode=mode, directory_mode=0o700)
                done = stdin_run(root, "verify")
                self.assertNotIn(REFUSED, done.stderr.decode(errors="replace"))
                self.assertIn(b"verify=", done.stdout)

    def test_other_bytes_a_writable_module_a_link_or_no_copy_are_refused(self):
        cases = {
            "changed": dict(body=MANUAL.read_bytes() + b"\n# changed\n"),
            "writable": dict(mode=0o664),
            "writable-directory": dict(directory_mode=0o775),
        }
        for name, options in cases.items():
            with self.subTest(case=name):
                root = self.root()
                self.place(root, INSTALLED, **options)
                done = stdin_run(root, "verify")
                self.assertNotEqual(done.returncode, 0)
                self.assertIn(REFUSED, done.stderr.decode(errors="replace"))
        with self.subTest(case="link"):
            root = self.root()
            module = self.place(root, INSTALLED)
            module.unlink()
            module.symlink_to(MANUAL)
            done = stdin_run(root, "verify")
            self.assertIn(REFUSED, done.stderr.decode(errors="replace"))
        with self.subTest(case="none"):
            done = stdin_run(self.root(), "verify")
            self.assertIn(REFUSED, done.stderr.decode(errors="replace"))

    def test_the_first_present_copy_decides_without_falling_through(self):
        root = self.root()
        self.place(root, INSTALLED, body=b"# another release\n")
        self.place(root, ACTIVE, mode=0o600, directory_mode=0o700)
        done = stdin_run(root, "verify")
        self.assertIn(REFUSED, done.stderr.decode(errors="replace"))


class StandardInputPreflight(Fixture):
    def copy(self, root, mode=0o755):
        marker = root / "preflight.args"
        self.place(root, INSTALLED)
        wrapper = root / INSTALLED / "aegis-ubuntu-uninstall.sh"
        wrapper.write_text('printf "%s %s\\n" "$0" "$*" > "$AEGIS_TEST_MARKER"\nexit 7\n')
        wrapper.chmod(mode)
        return marker

    def test_stdin_purge_runs_the_fixed_copy_preflight_by_descriptor_first(self):
        root = self.root()
        marker = self.copy(root)
        done = stdin_run(root, "purge", {"AEGIS_TEST_MARKER": str(marker)})
        self.assertEqual(done.returncode, 7, done.stderr)
        self.assertNotIn(b"unbound variable", done.stderr)
        path, action = marker.read_text().split()
        self.assertRegex(path, r"^/proc/self/fd/[0-9]+$")
        self.assertEqual(action, "purge-preflight")
        self.assertNotIn(b"method=", done.stdout)

    def test_a_writable_or_absent_copy_refuses_before_any_route(self):
        root = self.root()
        marker = self.copy(root, mode=0o777)
        done = stdin_run(root, "purge", {"AEGIS_TEST_MARKER": str(marker)})
        self.assertEqual(done.returncode, 1)
        self.assertIn(b"purge preflight copy unavailable", done.stderr)
        self.assertFalse(marker.exists())
        done = stdin_run(self.root(), "purge")
        self.assertEqual(done.returncode, 1)
        self.assertIn(b"purge preflight copy unavailable", done.stderr)


class RetainedRecoveryCopy(Fixture):
    """The AUTO coordinator's retained wrapper copy keeps its lib/ module."""

    def stage(self):
        auto = load("stdin_recovery_auto", ROOT / "scripts/lib/aegis_installer_auto_v2.py")
        journal_module = auto.uninstall_journal
        root = self.root()
        journal = root / "var/lib/aegis-auto-uninstall"
        journal.mkdir(parents=True, mode=0o700)
        for part in (root / "var", root / "var/lib"):
            part.chmod(0o755)  # not the umask of the host
        journal.chmod(0o700)
        sources = {
            "/usr/local/lib/aegis/helpers/lib/aegis_installer_auto_v2.py":
                ROOT / "scripts/lib/aegis_installer_auto_v2.py",
            "/usr/local/lib/aegis/helpers/lib/aegis_auto_uninstall_journal.py":
                ROOT / "scripts/lib/aegis_auto_uninstall_journal.py",
            "/usr/local/lib/aegis/helpers/purge-installed-aegis.sh":
                ROOT / "scripts/purge-installed-aegis.sh",
            "/usr/local/lib/aegis/helpers/aegis-ubuntu-uninstall.sh": UNINSTALL,
            "/usr/local/lib/aegis/helpers/lib/aegis-ubuntu-manual-purge.sh": MANUAL,
        }
        uid, gid = os.geteuid(), os.getegid()
        real_fstat = os.fstat

        def fstat(fd):
            # The coordinator requires root:root directories; the caller
            # stands in for root. File checks stay real (publish owner=uid).
            info = real_fstat(fd)
            if stat.S_ISDIR(info.st_mode) and info.st_uid == uid and info.st_gid == gid:
                values = list(info)
                values[stat.ST_UID], values[stat.ST_GID] = 0, 0
                return os.stat_result(values)
            return info

        real_publish = journal_module.publish

        def publish(fd, name, raw, **options):
            return real_publish(fd, name, raw, owner=uid, group=gid, **options)

        fd = os.open(journal, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        with mock.patch.object(auto, "bounded_root_bytes",
                               side_effect=lambda path, *_a, **_k: sources[str(path)].read_bytes()), \
             mock.patch.object(auto.os, "fstat", side_effect=fstat), \
             mock.patch.object(auto.uninstall_journal, "publish", side_effect=publish):
            manifest = auto._uninstall_stage_recovery_sources(fd)
        for name in ("package-handoff.json", "generic-purged.json"):
            (journal / name).write_bytes(b"{}")
            (journal / name).chmod(0o600)
        return journal_module, root, journal, fd, manifest

    def test_the_retained_copy_holds_the_module_under_the_manifest(self):
        journal_module, _root, journal, fd, manifest = self.stage()
        module = journal / "recovery/lib/aegis-ubuntu-manual-purge.sh"
        self.assertEqual(module.read_bytes(), MANUAL.read_bytes())
        self.assertEqual(stat.S_IMODE(module.parent.stat().st_mode), 0o700)
        self.assertEqual(manifest["lib/aegis-ubuntu-manual-purge.sh"],
                         hashlib.sha256(MANUAL.read_bytes()).hexdigest())
        self.assertEqual(journal_module.verify_recovery_sources(
            fd, owner=os.geteuid(), group=os.getegid()), manifest)
        module.write_bytes(MANUAL.read_bytes() + b"# changed\n")
        with self.assertRaises(journal_module.Refused):
            journal_module.verify_recovery_sources(fd, owner=os.geteuid(), group=os.getegid())

    def test_the_wrapper_authenticates_the_retained_module(self):
        _journal, _root, journal, _fd, _manifest = self.stage()
        recovery = journal / "recovery"
        script = ('wrapper="$1" recovery="$2"; set -- verify; source "${wrapper}"; '
                  'verified_v2_recovery_source "${recovery}" "$(id -u)" "$(id -g)"')
        run = lambda: subprocess.run(
            # A root CI runner over another user's checkout: the same bytes
            # from a private copy the caller owns (private_uninstall_fixture).
            ["bash", "-c", script, "x", str(private_uninstall()), str(recovery)],
            capture_output=True, text=True,
            env={**os.environ, "AEGIS_UNINSTALL_SKIP_ROOT_CHECK": "1"})
        done = run()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip(), str(recovery / "aegis_installer_auto_v2.py"))
        (recovery / "lib/extra").write_bytes(b"x")
        self.assertNotEqual(run().returncode, 0)

    @unittest.skipUnless(os.path.isdir("/proc/self/fd"), "Linux descriptors")
    def test_the_retained_wrapper_run_by_descriptor_finds_its_module(self):
        _journal, _root, journal, _fd, _manifest = self.stage()
        wrapper = journal / "recovery/aegis-ubuntu-uninstall.sh"
        held = os.open(wrapper, os.O_RDONLY)
        self.addCleanup(os.close, held)
        probe = 'source "$1" verify; printf "%s\\n" "$(type -t purge_manual)"'
        run = lambda: subprocess.run(
            ["bash", "-c", probe, "x", "/proc/self/fd/%d" % held],
            capture_output=True, text=True, pass_fds=(held,),
            env={**os.environ, "AEGIS_UNINSTALL_SKIP_ROOT_CHECK": "1"})
        done = run()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip(), "function")
        (journal / "recovery/lib/aegis-ubuntu-manual-purge.sh").chmod(0o666)
        done = run()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn(REFUSED, done.stderr)


if __name__ == "__main__":
    unittest.main()
