"""Residue after package removal. No root.

A killed retain used to leave a random helper temp in the private backup, and
a finished removal used to leave an empty /usr/lib/aegis. A killed purge used
to leave its private quarantine where the manual sweep never looked. Retry
removes only those names. A foreign file, a link, another mode, or another
owner stays.
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import test_removal_after_update as removal
import test_split_deb_upgrade_hooks as hooks

ROOT = Path(__file__).resolve().parents[2]
UNINSTALL = ROOT / "scripts/aegis-ubuntu-uninstall.sh"
MANUAL = ROOT / "scripts/lib/aegis-ubuntu-manual-purge.sh"
HEX = "0123456789abcdef"
SLOT = "ab" * 12


def fail_closed():
    source = UNINSTALL.read_text()
    marker = ("# >>> AEGIS fail-closed tree removal", "# <<< AEGIS fail-closed tree removal")
    block = marker[0] + source.split(marker[0], 1)[1].split(marker[1], 1)[0]
    scope = {"__name__": "removal_residue"}
    exec(compile(block, "<fail-closed tree removal>", "exec"), scope)
    return scope


def quarantine_names(root):
    text = MANUAL.read_text()
    start = text.index("list_killed_quarantines() {")
    function = text[start:text.index("\n# CHG-2026-11-14-32", start)]
    done = subprocess.run(
        ["bash", "-c", function + "\nlist_killed_quarantines"],
        capture_output=True, text=True, timeout=15, check=True,
        env={"PATH": "/bin:/usr/bin", "ROOT_PREFIX": str(root)})
    return done.stdout.splitlines()


class RemovalResidue(unittest.TestCase):
    """The generated removal hook, under a fixture root."""

    def setUp(self):
        self.inner = removal.RemovalAfterHelperUpdate(
            methodName="test_remove_after_upgrade_uses_the_recorded_generation")
        self.inner.setUp()
        self.addCleanup(self.inner.doCleanups)
        self.root = self.inner.root
        self.applied = self.inner.applied

    def hook(self):
        return self.inner.hook()

    def remove_policy(self, hook):
        self.inner.remove_policy(hook)

    def plant(self, name, data=b"partial\n", mode=0o600):
        directory = self.root / hooks.BOOT_BACKUP / "purge-helper"
        directory.mkdir(mode=0o700, exist_ok=True)
        directory.chmod(0o700)
        path = directory / name
        path.write_bytes(data)
        path.chmod(mode)
        return path

    def test_retry_discards_only_our_partial_helper(self):
        ours = self.plant(".aegis_initrd_policy.py." + HEX)
        foreign = self.plant(".keep-me")
        other_mode = self.plant(".aegis_initrd_policy.py." + HEX[::-1], mode=0o644)
        anchor = self.plant("anchor")
        linked = self.root / hooks.BOOT_BACKUP / "purge-helper" / (
            ".aegis_initrd_classic.py." + HEX)
        os.link(anchor, linked)
        hook = self.hook()
        hook["retain_boot_policy_helper"]()
        self.assertFalse(ours.exists())
        self.assertEqual(foreign.read_bytes(), b"partial\n")
        self.assertEqual(other_mode.read_bytes(), b"partial\n")
        self.assertEqual(linked.stat().st_nlink, 2)
        helper = self.root / hooks.BOOT_BACKUP / "purge-helper"
        for name, raw in self.applied.items():
            self.assertEqual((helper / name).read_bytes(), raw)
            self.assertFalse((helper / (".%s.partial" % name)).exists())

    def test_partial_symlink_is_not_replaced(self):
        helper = self.root / hooks.BOOT_BACKUP / "purge-helper"
        helper.mkdir(mode=0o700)
        helper.chmod(0o700)
        target = self.root / "outside-partial"
        target.write_bytes(b"foreign target\n")
        for name in hooks.BOOT_HELPER_FILES:
            (helper / (".%s.partial" % name)).symlink_to(target)
        hook = self.hook()
        with self.assertRaises(OSError):
            hook["retain_boot_policy_helper"]()
        self.assertEqual(target.read_bytes(), b"foreign target\n")
        for name in hooks.BOOT_POLICY_FILES:
            self.assertTrue((self.root / name).exists(), name)

    def test_remove_drops_an_empty_owned_parent_only(self):
        hook = self.hook()
        self.remove_policy(hook)
        parent = self.root / "usr/lib/aegis"
        self.assertTrue(parent.is_dir())
        hook["postrm_cleanup"]("remove")
        self.assertFalse(parent.exists())
        self.assertTrue((self.root / "usr/lib").is_dir())
        self.assertTrue((self.root / "var/lib/aegis-install/boot-backup").is_dir())

    def test_empty_parent_keeps_a_foreign_file_link_mode_and_owner(self):
        hook = self.hook()
        parent = self.root / "usr/lib/aegis"
        parent.mkdir(parents=True, exist_ok=True)
        parent.chmod(0o755)
        (self.root / "usr").chmod(0o755)
        (self.root / "usr/lib").chmod(0o755)
        policy = parent / "initrd-policy"
        if policy.exists() or policy.is_symlink():
            shutil.rmtree(policy)
        foreign = parent / "foreign"
        foreign.write_bytes(b"not ours to delete\n")
        hook["finish_removal_residue"]()
        self.assertEqual(foreign.read_bytes(), b"not ours to delete\n")
        foreign.unlink()
        link_target = self.root / "elsewhere"
        link_target.mkdir()
        link_target.chmod(0o755)
        parent.rmdir()
        parent.symlink_to(link_target)
        hook["finish_removal_residue"]()
        self.assertTrue(parent.is_symlink())
        self.assertTrue(link_target.is_dir())
        parent.unlink()
        parent.mkdir()
        parent.chmod(0o777)
        hook["finish_removal_residue"]()
        self.assertTrue(parent.is_dir())
        parent.chmod(0o755)
        hook["OWNER_UID"] = 0
        hook["finish_removal_residue"]()
        self.assertTrue(parent.is_dir())

    def test_finish_drops_an_empty_install_parent(self):
        base = Path(tempfile.mkdtemp(prefix="aegis-residue-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(base))
        root = base / "root"
        install = root / "var/lib/aegis-install"
        install.mkdir(parents=True)
        for directory in (root, root / "var", root / "var/lib", install):
            directory.chmod(0o755)
        kept = install / "foreign"
        kept.write_bytes(b"stay\n")
        hook, _reporter = removal.load_removal_hook(root, "postrm")
        hook["finish_removal_residue"]()
        self.assertEqual(kept.read_bytes(), b"stay\n")
        kept.unlink()
        hook["finish_removal_residue"]()
        self.assertFalse(install.exists())
        self.assertTrue((root / "var/lib").is_dir())


class KilledQuarantine(unittest.TestCase):
    """The manual sweep names a killed private quarantine and the same removal deletes it."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="aegis-quarantine-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.parent = self.root / "var/lib/aegis-install"
        self.parent.mkdir(parents=True)
        for directory in (self.root, self.root / "var", self.root / "var/lib", self.parent):
            directory.chmod(0o755)
        self.fs = fail_closed()

    def quarantine(self, name, mode=0o700):
        path = self.parent / name
        path.mkdir()
        path.chmod(mode)
        return path

    def erase(self, relative):
        plan = self.fs["inspect"](str(self.root), relative, (), str(self.root))
        try:
            self.fs["erase"](*plan)
        finally:
            self.fs["release"](plan)

    def test_retry_lists_and_removes_only_our_private_quarantine(self):
        name = ".aegis-quarantine-" + SLOT
        ours = self.quarantine(name)
        slot = ours / SLOT
        slot.write_bytes(b"held\n")
        slot.chmod(0o600)
        other = self.parent / ".aegis-quarantine-not-ours"
        other.mkdir()
        other.chmod(0o700)
        sibling = self.parent / "stay"
        sibling.write_bytes(b"stay\n")
        listed = quarantine_names(self.root)
        self.assertEqual(listed, ["var/lib/aegis-install/" + name])
        self.erase(listed[0])
        self.assertFalse(ours.exists())
        self.assertTrue(other.is_dir())
        self.assertEqual(sibling.read_bytes(), b"stay\n")

    def test_a_link_or_open_quarantine_is_not_deleted(self):
        link = self.parent / (".aegis-quarantine-" + ("ef" * 12))
        target = self.root / "elsewhere"
        target.mkdir()
        link.symlink_to(target)
        open_dir = self.quarantine(".aegis-quarantine-" + ("cd" * 12), 0o777)
        listed = set(quarantine_names(self.root))
        self.assertIn("var/lib/aegis-install/" + link.name, listed)
        self.assertIn("var/lib/aegis-install/" + open_dir.name, listed)
        for relative in listed:
            with self.assertRaises(self.fs["Refused"]):
                self.erase(relative)
        self.assertTrue(link.is_symlink())
        self.assertTrue(target.is_dir())
        self.assertTrue(open_dir.is_dir())

    def test_the_manual_purge_calls_the_lister(self):
        text = MANUAL.read_text()
        self.assertEqual(text.count("list_killed_quarantines"), 3)
        listed = text[text.index("purge_fs_targets()"):text.index("preflight_purge_fs_targets")]
        self.assertIn("\n    list_killed_quarantines\n", listed)
        self.assertIn(
            'while IFS= read -r p; do targets+=("${p}"); done < <(list_killed_quarantines)\n'
            '    fs_purge remove "${targets[@]}" || return 1',
            text)


class ManualPurgeModule(unittest.TestCase):
    def source(self, script):
        return subprocess.run(
            ["bash", "-c", 'source "$1" verify; printf "%s\\n" "$(type -t purge_manual)"',
             "x", str(script)],
            capture_output=True, text=True,
            env={**os.environ, "AEGIS_UNINSTALL_SKIP_ROOT_CHECK": "1"})

    def test_the_real_module_loads(self):
        done = self.source(UNINSTALL)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip(), "function")

    def test_help_does_not_load_the_module(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(os.path.realpath(raw))
            script = root / "aegis-ubuntu-uninstall.sh"
            script.write_text(UNINSTALL.read_text())
            script.chmod(0o755)
            done = subprocess.run(["bash", str(script), "--help"], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("purge", done.stdout)

    def place(self, mode=0o644, link=False):
        raw = tempfile.TemporaryDirectory()
        self.addCleanup(raw.cleanup)
        root = Path(os.path.realpath(raw.name))
        script = root / "aegis-ubuntu-uninstall.sh"
        script.write_text(UNINSTALL.read_text())
        script.chmod(0o755)
        library = root / "lib"
        library.mkdir()
        module = library / "aegis-ubuntu-manual-purge.sh"
        if link:
            module.symlink_to(MANUAL)
        else:
            module.write_bytes(MANUAL.read_bytes())
            module.chmod(mode)
        return script

    def test_a_symlink_module_is_refused(self):
        done = self.source(self.place(link=True))
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("FATAL: manual purge module refused", done.stderr)

    def test_a_group_writable_module_is_refused(self):
        done = self.source(self.place(mode=0o666))
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("FATAL: manual purge module refused", done.stderr)

    def held(self, script, replace=False):
        # The AUTO coordinator's uninstall preflight: bash /proc/self/fd/N.
        fd = os.open(script, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        if replace:
            # Another inode now has the name; the held one has none.
            body = script.read_bytes()
            script.unlink()
            script.write_bytes(body)
        return subprocess.run(
            ["bash", "-c", 'source "$1" verify; printf "%s\\n" "$(type -t purge_manual)"',
             "x", "/proc/self/fd/%d" % fd],
            capture_output=True, text=True, pass_fds=(fd,),
            env={**os.environ, "AEGIS_UNINSTALL_SKIP_ROOT_CHECK": "1"})

    @unittest.skipUnless(os.path.isdir("/proc/self/fd"), "Linux descriptors")
    def test_a_held_descriptor_finds_its_sibling_module(self):
        done = self.held(self.place())
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip(), "function")

    @unittest.skipUnless(os.path.isdir("/proc/self/fd"), "Linux descriptors")
    def test_a_held_descriptor_whose_path_was_replaced_is_refused(self):
        done = self.held(self.place(), replace=True)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("FATAL: manual purge module refused", done.stderr)

    @unittest.skipUnless(os.path.isdir("/proc/self/fd"), "Linux descriptors")
    def test_a_held_descriptor_keeps_the_module_checks(self):
        done = self.held(self.place(mode=0o666))
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("FATAL: manual purge module refused", done.stderr)

    def test_the_header_matches_commit_31223fb3(self):
        current = UNINSTALL.read_text().split("# Usage:\n", 1)[0]
        old = subprocess.check_output(
            ["git", "show", "31223fb3:scripts/aegis-ubuntu-uninstall.sh"], text=True)
        self.assertEqual(current, old.split("# Usage:\n", 1)[0])
