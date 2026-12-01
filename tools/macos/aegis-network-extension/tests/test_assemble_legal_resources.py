#!/usr/bin/python3 -I
"""Product legal resources are exact source bytes and refuse drift before output."""
import hashlib
import json
import plistlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class LegalResources(unittest.TestCase):
    def test_product_copies_pinned_texts_and_refuses_mutated_source(self):
        source = Path(__file__).resolve().parents[1] / "assemble-unsigned.py"
        project = source.parents[3]
        names = ("THIRD-PARTY-NOTICES", "NOTICE", "LICENSE-MIT", "LICENSE-APACHE")
        native_names = ("LICENSE-LIBVPX", "PATENTS-LIBVPX")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "project"
            script = root / "tools/macos/aegis-network-extension/assemble-unsigned.py"
            script.parent.mkdir(parents=True)
            shutil.copyfile(source, script)
            (root / 'scripts/lib').mkdir(parents=True)
            shutil.copyfile(project / 'scripts/lib/qa_wire_inventory.py', root / 'scripts/lib/qa_wire_inventory.py')
            shutil.copytree(source.parent / "packaging/entitlements",
                            script.parent / "packaging/entitlements")
            for name in names:
                shutil.copyfile(project / name, root / name)
            (script.parent / "resources").mkdir()
            # Artwork is distributed separately. Bind a synthetic test icon in
            # the temporary assembler; production pins remain untouched.
            icon_bytes = b"icns" + (24).to_bytes(4, "big") + b"synthetic-icon!! "
            (script.parent / "resources/AppIcon.icns").write_bytes(icon_bytes)
            import re
            text = script.read_text()
            text, count = re.subn(r"APP_ICON_SHA256 = '[0-9a-f]{64}'",
                                 "APP_ICON_SHA256 = '" + hashlib.sha256(icon_bytes).hexdigest() + "'", text)
            self.assertEqual(count, 1)
            script.write_text(text)
            (script.parent / "legal").mkdir()
            for name in native_names:
                shutil.copyfile(source.parent / "legal" / name,
                                script.parent / "legal" / name)
            host, provider = Path(temp) / "host", Path(temp) / "provider"
            for binary in (host, provider):
                binary.write_bytes(bytes.fromhex("cffaedfe") + b"synthetic")
            base = [sys.executable, "-I", "-B", str(script), "--product",
                    "--host-binary", str(host), "--provider-binary", str(provider),
                    "--app-id", "dev.aegis.macos",
                    "--provider-id", "dev.aegis.macos.PacketTunnel",
                    "--app-group", "group.ABCDE12345.dev.aegis.macos",
                    "--team-id", "ABCDE12345", "--bundle-version", "42",
                    "--short-version", "0.1.0"]
            first = Path(temp) / "first"
            ok = subprocess.run(base + ["--output", str(first)], capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            manifest = json.loads((first / "assembly.json").read_text())
            for name in names:
                actual = (first / "AEGIS.app/Contents/Resources/Legal" / name).read_bytes()
                self.assertEqual(actual, (root / name).read_bytes())
                self.assertEqual(hashlib.sha256(actual).hexdigest(), manifest["legal_resources"][name])
            for name in native_names:
                native_file = first / "AEGIS.app/Contents/Resources/Legal" / name
                self.assertTrue(native_file.is_file(), name)
                actual_native = native_file.read_bytes()
                self.assertEqual(actual_native, (script.parent / "legal" / name).read_bytes())
                self.assertEqual(hashlib.sha256(actual_native).hexdigest(), manifest["legal_resources"][name])
            app = first / "AEGIS.app/Contents"
            info = plistlib.loads((app / "Info.plist").read_bytes())
            self.assertEqual(info["CFBundleIconFile"], "AppIcon")
            self.assertEqual((app / "Resources/AppIcon.icns").read_bytes(),
                             (script.parent / "resources/AppIcon.icns").read_bytes())
            # A changed icon is refused before any output, like a changed notice.
            icon = script.parent / "resources/AppIcon.icns"
            original_icon = icon.read_bytes()
            icon.write_bytes(original_icon[:-1] + bytes([original_icon[-1] ^ 1]))
            iconless = Path(temp) / "iconless"
            refused = subprocess.run(base + ["--output", str(iconless)], capture_output=True, text=True)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("app icon", refused.stderr)
            self.assertFalse(iconless.exists())
            icon.write_bytes(original_icon)
            patents = script.parent / "legal/PATENTS-LIBVPX"
            original_patents = patents.read_bytes()
            for missing in (False, True):
                patents.unlink(missing_ok=True)
                if not missing:
                    patents.write_bytes(b"changed patent grant")
                bad = Path(temp) / ("missing-patents" if missing else "changed-patents")
                refused = subprocess.run(base + ["--output", str(bad)], capture_output=True)
                self.assertNotEqual(refused.returncode, 0)
                self.assertFalse(bad.exists())
            patents.write_bytes(original_patents)
            (root / "NOTICE").write_bytes(b"mutated\n")
            second = Path(temp) / "second"
            failed = subprocess.run(base + ["--output", str(second)], capture_output=True, text=True)
            self.assertNotEqual(failed.returncode, 0)
            self.assertFalse(second.exists())


if __name__ == "__main__":
    unittest.main()
