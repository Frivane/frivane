#!/usr/bin/python3 -I
"""B-06 macOS LAN gateway (G6): uninstall-app.sh refuses while the gateway
helper's journal exists, before any step with an effect, and otherwise
checks (and if needed unregisters) the helper first. Dry runs only."""
import os
from pathlib import Path
import plistlib
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "packaging" / "uninstall-app.sh"


class UninstallGatewayRefusal(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        app = root / "dest" / "Frivane.app"
        ext = app / "Contents/Library/SystemExtensions/dev.aegis.macos.PacketTunnel.systemextension"
        for bundle, ident in ((app, "dev.aegis.macos"), (ext, "dev.aegis.macos.PacketTunnel")):
            (bundle / "Contents/MacOS").mkdir(parents=True)
            (bundle / "Contents/Info.plist").write_bytes(plistlib.dumps(
                {"CFBundleIdentifier": ident, "CFBundleVersion": "60"}))
        self.plist = app / "Contents/Library/LaunchDaemons/dev.aegis.macos.Gateway.plist"
        host = app / "Contents/MacOS/aegis-ne-host"
        host.write_bytes(b"\xcf\xfa\xed\xfe")
        host.chmod(0o755)
        self.root = root
        self.journal = root / "gateway-journal.json"

    def tearDown(self):
        self.temp.cleanup()

    def dry_run(self):
        env = dict(os.environ, AEGIS_GATEWAY_JOURNAL=str(self.journal))
        return subprocess.run(
            ["/bin/bash", str(SCRIPT), "--dest", str(self.root / "dest"),
             "--state-dir", str(self.root / "state"),
             "--artifacts-dir", str(self.root / "artifacts"), "--dry-run"],
            capture_output=True, text=True, env=env, timeout=120)

    def test_refuses_while_the_gateway_journal_exists(self):
        self.journal.write_text("{}")
        result = self.dry_run()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("gateway: the LAN gateway is on", result.stderr)
        self.assertIn("--gateway-disable", result.stderr)
        # Nothing with an effect was even planned.
        for verb in ("--emergency-stop", "--remove-profile", "--remove-filter",
                     "--forget-identity", "--deactivate dev.aegis.macos.PacketTunnel", " mv "):
            self.assertNotIn(verb, result.stdout)

    def test_a_bundle_without_the_helper_runs_the_steps_it_always_did(self):
        result = self.dry_run()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("--gateway-", result.stdout)

    def test_checks_the_helper_first_without_a_journal(self):
        self.plist.parent.mkdir(parents=True)
        self.plist.write_bytes(plistlib.dumps({"Label": "dev.aegis.macos.Gateway"}))
        result = self.dry_run()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        lines = result.stdout.splitlines()
        status = next(i for i, l in enumerate(lines) if "--gateway-status" in l)
        stop = next(i for i, l in enumerate(lines) if "--emergency-stop" in l)
        self.assertLess(status, stop)
        self.assertIn("# step gateway-status", lines[status])


if __name__ == "__main__":
    unittest.main()
