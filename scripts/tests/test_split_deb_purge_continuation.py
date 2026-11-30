#!/usr/bin/env python3
"""A purge killed inside its erasure finishes on the next purge."""
import io
import os
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_split_deb_upgrade_hooks as hooks  # noqa: E402


class KilledPurgeContinues(unittest.TestCase):
    setUp = hooks.ClientPurgeLeavesNoInstallationResidue.setUp
    put = hooks.ClientPurgeLeavesNoInstallationResidue.put

    def test_a_killed_purge_continues_from_its_private_quarantines(self):
        left = []
        for index, parent in enumerate(("etc/aegis", "var/lib", "usr/local/lib/aegis",
                                        "usr/local/lib/aegis", "var/lib/aegis-install",
                                        "var/lib/aegis-identity", "etc/systemd/system",
                                        "var/lib/aegis-gateway-recovery")):
            (self.root / parent).mkdir(mode=0o755, exist_ok=True)
            quarantine = self.root / parent / (".aegis-quarantine-" + "%024x" % index)
            quarantine.mkdir(mode=0o700)
            if index != 3:  # killed between the rename and the unlink
                (quarantine / ("%024x" % 7)).write_text("AEGIS leftover\n")
            left.append(quarantine)
        hooks.generated_postrm(self.root)["postrm_cleanup"]("purge")
        for path in left:
            self.assertFalse(os.path.lexists(path), path)
        self.assertFalse(os.path.lexists(self.root / "usr/local/lib/aegis"))
        rc, out = hooks.run_verify(self.root)
        self.assertEqual(rc, 0, out)

    def test_a_left_log_staging_is_named_and_kept(self):
        staging = self.root / "var" / (".aegis-purge-" + "b" * 32)
        (staging / "aegis-client").mkdir(parents=True, mode=0o700)
        with mock.patch("sys.stderr", io.StringIO()) as errors:
            hooks.generated_postrm(self.root)["postrm_cleanup"]("purge")
        self.assertIn("/var/" + staging.name, errors.getvalue())
        self.assertTrue((staging / "aegis-client").is_dir())

    def test_a_quarantine_name_without_private_custody_refuses_before_deletion(self):
        for kind in ("open", "file", "link", "other-name"):
            with self.subTest(kind):
                name = "other" if kind == "other-name" else ".aegis-quarantine-" + "a" * 24
                path = self.root / "usr/local/lib/aegis" / name
                if kind == "file":
                    path.write_text("foreign\n")
                elif kind == "link":
                    path.symlink_to("/tmp")
                else:
                    path.mkdir(mode=0o755)
                    path.chmod(0o755)
                with self.assertRaisesRegex(ValueError, "AEGIS removal refused"):
                    hooks.generated_postrm(self.root)["postrm_cleanup"]("purge")
                self.assertTrue(os.path.lexists(path))
                self.assertTrue((self.root / "usr/local/lib/aegis/helpers").is_dir())
                path.rmdir() if path.is_dir() and not path.is_symlink() else path.unlink()


if __name__ == "__main__":
    unittest.main()
