#!/usr/bin/env python3
"""The client DEB ships the B-14 gateway account source and creates the account.

The gateway controller hashes /usr/local/lib/aegis/helpers/lib/aegis-gateway.
sysusers.conf and refuses apply unless the dedicated locked aegis-gateway
account exists. install.sh creates both; the split DEB must too.
"""

from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / "scripts/build-split-deb-packages.sh"
PACKAGE_ROOT = ROOT / "scripts/build-package-root.sh"
SOURCE = "usr/local/lib/aegis/helpers/lib/aegis-gateway.sysusers.conf"


def function(text, name, following):
    # Heredocs inside the writer contain their own column-0 braces; cut the
    # writer at the next top-level function instead.
    start = text.index("\n" + name + "() {\n") + 1
    return text[start:text.index("\n" + following + "() {\n", start) + 1]


class GatewayPackageAccount(unittest.TestCase):
    def test_package_root_installs_the_exact_account_source(self):
        text = PACKAGE_ROOT.read_text()
        self.assertIn('cp "${ROOT}/packaging/sysusers.d/aegis-gateway.conf" \\\n'
                      '  "${ROOTFS_DIR}/' + SOURCE + '"', text)
        self.assertIn('chmod 0644 "${ROOTFS_DIR}/' + SOURCE + '"', text)
        source = (ROOT / "packaging/sysusers.d/aegis-gateway.conf").read_text()
        self.assertIn('u aegis-gateway -:aegis-gateway', source)
        self.assertIn("/nonexistent /usr/sbin/nologin", source)

    def test_client_package_ships_and_postinst_creates_the_account(self):
        text = BUILDER.read_text()
        client = text.split('build_package \\\n  "aegis-client"', 1)[1].split("\n\n", 1)[0]
        self.assertIn('"' + SOURCE + '"', client)
        server = text.split('build_package \\\n  "aegis-server"', 1)[1].split("\n\n", 1)[0]
        self.assertNotIn(SOURCE, server)
        script = function(text, "write_postinst", "write_prerm")
        with tempfile.TemporaryDirectory() as temporary:
            outputs = {}
            for package in ("aegis-client", "aegis-server"):
                path = Path(temporary) / package
                subprocess.run(["bash", "-c", script + 'write_postinst "$1" "$2"', "x",
                                str(path), package], check=True, timeout=20)
                outputs[package] = path.read_text()
        client_postinst = outputs["aegis-client"]
        guarded = ("  if [ -f /" + SOURCE + " ]; then\n"
                   "    command -v systemd-sysusers >/dev/null 2>&1\n"
                   "    systemd-sysusers /" + SOURCE + "\n  fi\n")
        self.assertEqual(client_postinst.count(guarded), 1)
        # Only the non-AUTO branch may create it; an AUTO V2 host is refused
        # by the dedicated-host admission before any gateway apply.
        auto, plain = client_postinst.split("\nelse\n", 1)
        self.assertNotIn("systemd-sysusers", auto)
        self.assertIn(guarded, plain)
        self.assertNotIn(SOURCE, outputs["aegis-server"])


if __name__ == "__main__":
    unittest.main()
