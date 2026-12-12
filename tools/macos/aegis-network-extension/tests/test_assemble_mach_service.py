#!/usr/bin/python3 -I
"""Read the assembled plist, not a source substring; reject packaging drift."""
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest


class MachServiceAssembly(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        source = Path(__file__).resolve().parents[1]
        self.script = self.root / "project/tools/macos/aegis-network-extension/assemble-unsigned.py"
        self.script.parent.mkdir(parents=True)
        shutil.copyfile(source / "assemble-unsigned.py", self.script)
        (self.script.parents[3] / 'scripts/lib').mkdir(parents=True)
        shutil.copyfile(source.parents[2] / 'scripts/lib/qa_wire_inventory.py',
                        self.script.parents[3] / 'scripts/lib/qa_wire_inventory.py')
        shutil.copytree(source / "packaging/entitlements", self.script.parent / "packaging/entitlements")
        shutil.copytree(source / "legal", self.script.parent / "legal")
        shutil.copytree(source / "resources", self.script.parent / "resources")
        for name in ("THIRD-PARTY-NOTICES", "NOTICE", "LICENSE-MIT", "LICENSE-APACHE"):
            shutil.copyfile(source.parents[2] / name, self.script.parents[3] / name)
        binary = self.root / "binary"
        binary.write_bytes(bytes.fromhex("cffaedfe") + b"synthetic")
        self.group = "group.ABCDE12345.dev.aegis.macos"
        self.assembly_count = 0
        self.base = [sys.executable, "-I", "-B", str(self.script),
                     "--host-binary", str(binary), "--provider-binary", str(binary),
                     "--app-id", "dev.aegis.macos", "--provider-id", "dev.aegis.macos.PacketTunnel",
                     "--team-id", "ABCDE12345", "--app-group", self.group,
                     "--bundle-version", "55", "--short-version", "0.1.0"]

    def tearDown(self):
        self.temp.cleanup()

    def assemble(self, product=True):
        self.assembly_count += 1
        out = self.root / ("output" + str(self.assembly_count))
        result = subprocess.run(self.base + (["--product"] if product else []) +
                                ["--output", str(out)], capture_output=True, text=True)
        return result, out

    def test_product_and_review_plist_match_both_entitlements_and_rust(self):
        for product in (True, False):
            with self.subTest(product=product):
                result, out = self.assemble(product)
                self.assertEqual(result.returncode, 0, result.stderr)
                ext = out / "Frivane.app/Contents/Library/SystemExtensions/dev.aegis.macos.PacketTunnel.systemextension"
                info = plistlib.loads((ext / "Contents/Info.plist").read_bytes())
                service = info["NetworkExtension"]["NEMachServiceName"]
                build = info["CFBundleVersion"]
                self.assertEqual(build, "55")
                self.assertEqual(service, self.group + ".packet-tunnel." + build)
                self.assertNotIn("NEMachServiceName", info)
                rust = (Path(__file__).resolve().parents[1] / "src/provider_service_name.rs").read_text()
                self.assertIn('"' + self.group + '.packet-tunnel"', rust)
                for role in ("host", "provider"):
                    path = (self.script.parent / "packaging/entitlements" if product else out) / (role + ".entitlements")
                    ent = plistlib.loads(path.read_bytes())
                    self.assertEqual(ent["com.apple.security.application-groups"], [self.group])
                    self.assertIn("packet-tunnel-provider-systemextension",
                                  ent["com.apple.developer.networking.networkextension"])
                # Keep each assembly fresh without removing evidence on failure.
                out.rename(self.root / ("product" if product else "review"))

    def test_missing_misplaced_or_malformed_service_is_refused(self):
        original = self.script.read_text()
        for index, replacement in enumerate(("", "'NEMachServiceName':42,",
                "'NEMachServiceName':'dev.aegis.macos.packet-tunnel',",
                "'NEMachServiceName':a.app_group+'..packet-tunnel',",
                "'NEMachServiceName':a.app_group+'.packet-tunnel',")):
            with self.subTest(replacement=replacement):
                self.script.write_text(original.replace(
                    "'NEMachServiceName':mach_service,", replacement))
                result, out = self.assemble()
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("NEMachServiceName", result.stderr)
                self.assertFalse((out / "assembly.json").exists())
                if out.exists():
                    out.rename(self.root / ("rejected" + str(index)))

    def test_host_or_provider_entitlement_drift_is_refused(self):
        for role in ("host", "provider"):
            path = self.script.parent / "packaging/entitlements" / (role + ".entitlements")
            original = path.read_bytes()
            for key, value in (("com.apple.security.application-groups", [self.group + ".other"]),
                               ("com.apple.developer.team-identifier", "OTHERTEAM1"),
                               ("com.apple.developer.networking.networkextension", [])):
                with self.subTest(role=role, key=key):
                    ent = plistlib.loads(original)
                    ent[key] = value
                    path.write_bytes(plistlib.dumps(ent))
                    result, out = self.assemble()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("Mach service entitlement review", result.stderr)
                    self.assertFalse(out.exists())
                    path.write_bytes(original)

    def test_top_level_key_does_not_substitute_for_networkextension_key(self):
        text = self.script.read_text().replace(
            "'NEMachServiceName':mach_service,", "")
        text = text.replace(
            "(bundle/'Contents/Info.plist').write_bytes(plistlib.dumps(info,sort_keys=True))",
            "if kind=='SYSX':info['NEMachServiceName']=mach_service\n"
            "    (bundle/'Contents/Info.plist').write_bytes(plistlib.dumps(info,sort_keys=True))",
            1)
        self.script.write_text(text)
        result, out = self.assemble()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("NetworkExtension.NEMachServiceName", result.stderr)
        self.assertFalse((out / "assembly.json").exists())


if __name__ == "__main__":
    unittest.main()
