"""Boot policy uninstall: a failed initrd regeneration falls back only to the verified original.

Ubuntu 26.04 stand: removal stopped at "initrd command failed: nice"; dracut
failed after the policy gate was removed (a module depending on the gate).
`uninstall()` now keeps the dracut stderr tail, discards a partial candidate
and installs the pre-policy backup only when its manifest record, exact hash
(before and after the copy) and absence of the AEGIS id all hold; otherwise it
refuses and leaves /boot as it was. These cases reuse the root transaction
fixture of public_initrd_fixtures (real root-owned files; CI runs them as root)
and close the gaps an independent review found with mutants.

The last class joins this to the package removal order: the generated prerm
runs the real policy uninstall inside the guarded teardown, so a refused
restore leaves the package installed, the guard armed and /boot unchanged.
"""

import contextlib
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import public_initrd_fixtures as policy_tests  # noqa: E402
import test_installer_removal_fail_closed as removal_tests  # noqa: E402
import test_split_deb_upgrade_hooks as hooks  # noqa: E402

p = policy_tests.p
ROOT_ONLY = unittest.skipUnless(os.geteuid() == 0, "transaction fixtures require root-owned files")


def failing_regeneration(command, partial=None):
    """The substituted regeneration: `nice -n 10 dracut ...` fails."""
    def run(*argv, **kwargs):
        if argv[0] == "nice":
            if partial is not None:
                Path(argv[-1]).write_bytes(partial)
                Path(argv[-1]).chmod(0o600)
            raise ValueError("initrd command failed: nice: dracut: module needs the gate")
        return command(*argv, **kwargs)
    return run


class RestoreFixture:
    setUp = policy_tests.Transactions.setUp
    manifest = policy_tests.Transactions.manifest

    def boot_state(self):
        return {k: (self.boot / ("initrd.img-" + k)).read_bytes() for k in self.kernels}

    def assert_refused_and_unchanged(self, before, pattern, **patches):
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(p, "command",
                                                  side_effect=failing_regeneration(p.command)))
            for name, value in patches.items():
                stack.enter_context(mock.patch.object(p, name, value))
            with self.assertRaisesRegex(ValueError, pattern):
                p.uninstall()
        self.assertNotEqual(self.manifest().get("phase"), "removed")
        self.assertEqual(before, self.boot_state())


@ROOT_ONLY
class VerifiedOriginalRestore(RestoreFixture, unittest.TestCase):
    def test_missing_backup_record_still_refuses(self):
        p.apply(opt_in=True)
        before = self.boot_state()
        value = self.manifest()
        del value["backups"][self.kernels[0]]
        p.save_manifest(value)
        self.assert_refused_and_unchanged(before, "original initrd backup missing")

    def test_missing_backup_file_still_refuses(self):
        p.apply(opt_in=True)
        before = self.boot_state()
        Path(self.manifest()["backups"][self.kernels[0]]["path"]).unlink()
        with mock.patch.object(p, "command", side_effect=failing_regeneration(p.command)), \
                self.assertRaises((ValueError, OSError)):
            p.uninstall()
        self.assertNotEqual(self.manifest().get("phase"), "removed")
        self.assertEqual(before, self.boot_state())

    def test_backup_with_the_aegis_id_refuses_even_with_a_matching_hash(self):
        p.apply(opt_in=True)
        before = self.boot_state()
        kernel = self.kernels[0]
        value = self.manifest()
        record = value["backups"][kernel]
        Path(record["path"]).write_bytes(before[kernel])  # the policy image itself
        record["sha256"] = p.sha_file(Path(record["path"]))
        p.save_manifest(value)
        self.assert_refused_and_unchanged(before, "still contains AEGIS")

    def test_backup_changed_after_its_hash_check_is_not_installed(self):
        p.apply(opt_in=True)
        before = self.boot_state()
        backup = Path(self.manifest()["backups"][self.kernels[0]]["path"])
        real = p.archive_entries

        def swap(path, *args, **kwargs):
            result = real(path, *args, **kwargs)
            if Path(path) == backup:
                backup.write_bytes(backup.read_bytes() + b"\0" * 4)
            return result
        self.assert_refused_and_unchanged(before, "staged original initrd differs",
                                          archive_entries=mock.Mock(side_effect=swap))

    def test_partial_candidate_of_a_failed_regeneration_is_discarded(self):
        p.apply(opt_in=True)
        with mock.patch.object(p, "command",
                               side_effect=failing_regeneration(p.command, b"partial")):
            p.uninstall()
        self.assertEqual(self.manifest()["phase"], "removed")
        self.assertEqual([x.name for x in self.boot.iterdir()
                          if x.name.startswith(".aegis-restored-")], [])
        self.assertEqual(set(self.boot_state().values()), {self.original})

    def test_regenerated_image_that_keeps_the_aegis_id_falls_back_to_the_original(self):
        p.apply(opt_in=True)
        policy_image = self.boot_state()[self.kernels[0]]
        real = p.command

        def still_aegis(*argv, **kwargs):
            if argv[0] == "nice":
                Path(argv[-1]).write_bytes(policy_image)
                Path(argv[-1]).chmod(0o600)
                return b""
            return real(*argv, **kwargs)
        with mock.patch.object(p, "command", side_effect=still_aegis):
            p.uninstall()
        self.assertEqual(self.manifest()["phase"], "removed")
        self.assertEqual(set(self.boot_state().values()), {self.original})


@ROOT_ONLY
class RemovalWithFailingRegeneration(RestoreFixture, unittest.TestCase):
    """End to end: generated prerm/postrm, real coordinator, real policy uninstall."""

    def setUp(self):
        RestoreFixture.setUp(self)
        self.removal = removal_tests.RemovalFailsClosed(
            "test_successful_remove_ends_the_policy_and_the_guard_once")
        self.removal.setUp()
        self.addCleanup(self.removal.doCleanups)
        run = self.removal.hook_run

        def helper(argv, **kwargs):
            """The retained helper's 'uninstall', executed in this fixture."""
            if argv[:1] != ["/usr/bin/python3"]:
                return run(argv, **kwargs)
            self.removal.calls.append(tuple(argv))
            try:
                p.uninstall()
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                self.mirror()
                detail = ("AEGIS initrd policy refused: " + str(error)).encode()
                return subprocess.CompletedProcess(argv, 1, b"", detail)
            self.mirror()
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        self.removal.hook_run = helper
        p.apply(opt_in=True)
        self.policy_images = self.boot_state()

    def mirror(self):
        """The hook reads the owner state of its own root: copy what the helper left."""
        root = self.removal.root
        (root / removal_tests.BOOT / "manifest.json").write_text(
            json.dumps({"phase": self.manifest()["phase"]}))
        if not self.paths["DROPIN"].exists() and (root / hooks.BOOT_POLICY_FILES[0]).exists():
            hooks.remove_boot_policy_files(root)

    def remove(self, regeneration):
        self.removal.coordinator_patches()
        with mock.patch.object(p, "command", side_effect=regeneration):
            return self.removal.remove()

    def assert_guard_never_released(self, err):
        """The policy ends before guard recovery, so a refusal has nothing to re-arm."""
        self.assertFalse([call for call in self.removal.calls if "recover" in call], err)
        self.assertNotIn("armed again", err)

    def test_refused_restore_keeps_package_guard_and_boot_image(self):
        Path(self.manifest()["backups"][self.kernels[0]]["path"]).write_bytes(b"not the original")
        rc, err = self.remove(failing_regeneration(p.command))
        self.assertEqual((rc, self.removal.prerm_rc), (1, 1), err)  # dpkg keeps the files
        self.assertTrue(self.removal.table, "guard left disarmed: " + err)
        self.assert_guard_never_released(err)
        self.assertIn("original initrd backup", err)
        self.assertNotIn(removal_tests.OFF, err)
        self.assertEqual(self.policy_images, self.boot_state())
        self.assertNotEqual(self.manifest().get("phase"), "removed")

    def test_failed_regeneration_with_a_verified_backup_completes_the_removal(self):
        rc, err = self.remove(failing_regeneration(p.command, b"partial"))
        self.assertEqual(rc, 0, err)
        self.assertEqual(set(self.boot_state().values()), {self.original})
        self.assertEqual(self.manifest()["phase"], "removed")
        self.assertFalse(self.removal.table)
        self.assertIn("networkless boot policy was uninstalled", err)
        self.assertNotIn(removal_tests.OFF, err)

    def refuse_on_the_second_kernel(self):
        """Review N1: kernel a is restored, then kernel b's backup refuses."""
        first, second = self.kernels
        backup = Path(self.manifest()["backups"][second]["path"])
        backup.write_bytes(b"not the original")
        rc, err = self.remove(failing_regeneration(p.command))
        self.assertEqual((rc, self.removal.prerm_rc), (1, 1), err)
        self.assertTrue(self.removal.table, "guard left disarmed: " + err)
        state = self.boot_state()
        self.assertEqual(state[first], self.original, "kernel a boots its ordinary original")
        self.assertEqual(state[second], self.policy_images[second])
        self.assertEqual(self.manifest()["phase"], "uninstalling")
        for name in ("DROPIN", "GATE", "HOOK", "PREHOOK"):
            self.assertFalse(self.paths[name].exists(), name)
        self.assertNotIn(removal_tests.KEPT, err, "the part-way state is reported as kept: " + err)
        self.assertIn(removal_tests.PART_WAY, err)
        self.assertIn("its owned policy files are removed", err)
        self.assert_guard_never_released(err)
        self.assertNotIn(removal_tests.OFF, err)
        backup.write_bytes(self.original)  # the administrator fixes the cause

    def test_part_way_refusal_then_remove_again_finishes_the_policy_removal(self):
        self.refuse_on_the_second_kernel()
        rc, err = self.remove(p.command)
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.manifest()["phase"], "removed")
        self.assertEqual(set(self.boot_state().values()), {self.original})
        self.assertFalse(self.removal.table)

    def test_part_way_refusal_then_rollback_and_apply_restore_the_policy(self):
        """The message's other way: keep AEGIS with its networkless boot."""
        self.refuse_on_the_second_kernel()
        p.rollback()
        self.assertEqual(self.manifest()["phase"], "rolled_back")
        p.apply(opt_in=True)
        self.assertEqual(self.manifest()["phase"], "awaiting_reboot")
        for name in ("DROPIN", "HOOK", "PREHOOK"):
            self.assertTrue(self.paths[name].exists(), name)
        self.assertNotIn(self.original, set(self.boot_state().values()))
        self.assertTrue(self.removal.table)


if __name__ == "__main__":
    unittest.main()
