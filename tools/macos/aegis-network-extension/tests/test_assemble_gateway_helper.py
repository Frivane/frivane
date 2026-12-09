#!/usr/bin/python3 -I
"""B-06 macOS LAN gateway (G6): the assembler adds the root helper daemon
and its SMAppService plist only when asked, only in product mode."""
import json
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest


class GatewayHelperAssembly(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        temp = Path(self.temp.name)
        source = Path(__file__).resolve().parents[1] / "assemble-unsigned.py"
        project = source.parents[3]
        root = temp / "project"
        self.script = root / "tools/macos/aegis-network-extension/assemble-unsigned.py"
        self.script.parent.mkdir(parents=True)
        shutil.copyfile(source, self.script)
        (root / 'scripts/lib').mkdir(parents=True)
        shutil.copyfile(project / 'scripts/lib/qa_wire_inventory.py', root / 'scripts/lib/qa_wire_inventory.py')
        shutil.copytree(source.parent / "packaging/entitlements",
                        self.script.parent / "packaging/entitlements")
        for name in ("THIRD-PARTY-NOTICES", "NOTICE", "LICENSE-MIT", "LICENSE-APACHE"):
            shutil.copyfile(project / name, root / name)
        shutil.copytree(source.parent / "resources", self.script.parent / "resources")
        (self.script.parent / "legal").mkdir()
        shutil.copyfile(source.parent / "legal" / "LICENSE-LIBVPX",
                        self.script.parent / "legal" / "LICENSE-LIBVPX")
        shutil.copyfile(source.parent / "legal" / "PATENTS-LIBVPX",
                        self.script.parent / "legal" / "PATENTS-LIBVPX")
        self.binaries = {}
        for role in ("host", "provider", "gateway"):
            path = temp / role
            path.write_bytes(bytes.fromhex("cffaedfe") + role.encode())
            self.binaries[role] = path
        self.base = [sys.executable, "-I", "-B", str(self.script),
                     "--host-binary", str(self.binaries["host"]),
                     "--provider-binary", str(self.binaries["provider"]),
                     "--app-id", "dev.aegis.macos",
                     "--provider-id", "dev.aegis.macos.PacketTunnel",
                     "--app-group", "group.ABCDE12345.dev.aegis.macos",
                     "--team-id", "ABCDE12345", "--bundle-version", "42",
                     "--short-version", "0.1.0"]
        self.out = temp

    def tearDown(self):
        self.temp.cleanup()

    def run_assembler(self, extra, name):
        output = self.out / name
        result = subprocess.run(self.base + extra + ["--output", str(output)],
                                capture_output=True, text=True)
        return result, output

    def test_product_with_gateway_helper_adds_the_daemon_and_plist(self):
        result, output = self.run_assembler(
            ["--product", "--gateway-helper-binary", str(self.binaries["gateway"])], "gw")
        self.assertEqual(result.returncode, 0, result.stderr)
        app = output / "Frivane.app"
        helper = app / "Contents/MacOS/aegis-gateway-helper"
        self.assertEqual(helper.read_bytes(), self.binaries["gateway"].read_bytes())
        self.assertEqual(helper.stat().st_mode & 0o777, 0o755)
        plist_path = app / "Contents/Library/LaunchDaemons/dev.aegis.macos.Gateway.plist"
        plist = plistlib.loads(plist_path.read_bytes())
        self.assertEqual(plist, {
            "Label": "dev.aegis.macos.Gateway",
            "BundleProgram": "Contents/MacOS/aegis-gateway-helper",
            "MachServices": {"dev.aegis.macos.Gateway": True},
            "AssociatedBundleIdentifiers": ["dev.aegis.macos"],
            "RunAtLoad": True,
            "KeepAlive": True,
            "ProcessType": "Interactive",
        })
        # No program arguments, environment or user: launchd runs the
        # signed bundle program as root with nothing a caller controls.
        for key in ("ProgramArguments", "Program", "EnvironmentVariables", "UserName"):
            self.assertNotIn(key, plist)
        manifest = json.loads((output / "assembly.json").read_text())
        self.assertEqual(manifest["roles"],
                         ["dev.aegis.macos", "dev.aegis.macos.PacketTunnel",
                          "dev.aegis.macos.Gateway"])
        self.assertTrue(manifest["gateway_helper"])
        self.assertFalse(manifest["gateway_registered"])
        self.assertEqual(len(manifest["inputs_sha256"]), 3)

    def test_product_without_gateway_helper_is_unchanged(self):
        result, output = self.run_assembler(["--product"], "plain")
        self.assertEqual(result.returncode, 0, result.stderr)
        app = output / "Frivane.app"
        self.assertFalse((app / "Contents/Library/LaunchDaemons").exists())
        self.assertFalse((app / "Contents/MacOS/aegis-gateway-helper").exists())
        manifest = json.loads((output / "assembly.json").read_text())
        self.assertEqual(manifest["roles"], ["dev.aegis.macos", "dev.aegis.macos.PacketTunnel"])
        self.assertNotIn("gateway_helper", manifest)

    def test_gateway_helper_requires_product_mode_and_a_mach_o(self):
        result, output = self.run_assembler(
            ["--gateway-helper-binary", str(self.binaries["gateway"])], "nonproduct")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--product required", result.stderr)
        self.assertFalse(output.exists())
        script = self.out / "script.sh"
        script.write_text("#!/bin/sh\n")
        result, output = self.run_assembler(
            ["--product", "--gateway-helper-binary", str(script)], "notmacho")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
