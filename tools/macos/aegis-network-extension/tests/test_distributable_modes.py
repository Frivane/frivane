"""Distributable bundle mode contracts."""
import os
import pathlib
import subprocess
import tempfile
import unittest
from shutil import which as shutil_which

from test_assemble_observe_staging import APP, GROUP, PROVIDER, SCRIPT, TEAM, pipeline


class DistributableModeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-s09-modes-")
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)

    def bundle(self, umask):
        old = os.umask(umask)
        try:
            app = self.root / f"u{umask:03o}" / "Frivane.app"
            (app / "Contents" / "MacOS").mkdir(parents=True)
            (app / "Contents" / "Info.plist").write_bytes(b"x")
            exe = app / "Contents" / "MacOS" / "aegis-ne-host"
            exe.write_bytes(b"x")
            exe.chmod(0o755)
        finally:
            os.umask(old)
        return app

    @unittest.skipUnless(shutil_which('ditto'), 'macOS ditto required')
    def test_owner_only_bundle_and_zip_are_refused(self):
        private = self.bundle(0o077)
        refused = pipeline("check-modes", "--bundle", private)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("0700", refused.stderr)
        public = self.bundle(0o022)
        ok = pipeline("check-modes", "--bundle", public)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        for app, expect in ((private, 1), (public, 0)):
            archive = self.root / f"{app.parent.name}.zip"
            made = subprocess.run(["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent",
                                   str(app), str(archive)], capture_output=True, text=True)
            self.assertEqual(made.returncode, 0, made.stderr)
            result = pipeline("check-modes", "--zip", archive)
            self.assertEqual(result.returncode, expect, result.stderr)

    def test_product_assembly_under_pipeline_umask_is_distributable(self):
        source = self.root / "bins"
        source.mkdir()
        binaries = []
        for index in range(2):
            path = source / f"bin-{index}"
            path.write_bytes(b"\xcf\xfa\xed\xfe" + bytes([index]) * 16)
            binaries.append(path)
        out = self.root / "product"
        script = ("umask 077; (umask 022; exec python3 -I -B \"$0\" --product --output \"$1\" "
                  f"--host-binary \"$2\" --provider-binary \"$3\" --app-id {APP} "
                  f"--provider-id {PROVIDER} "
                  f"--app-group {GROUP} --team-id {TEAM} "
                  "--bundle-version 7 --short-version 0.2.0)")
        made = subprocess.run(["/bin/bash", "-c", script, str(SCRIPT), str(out),
                               str(binaries[0]), str(binaries[1])], capture_output=True, text=True)
        self.assertEqual(made.returncode, 0, made.stderr)
        result = pipeline("check-modes", "--bundle", out / "Frivane.app")
        self.assertEqual(result.returncode, 0, result.stderr)
