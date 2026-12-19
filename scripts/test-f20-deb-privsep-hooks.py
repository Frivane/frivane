#!/usr/bin/env python3
"""F20 Debian maintainer-script contract with inert system tools.

Removal must stop the privileged capture owner after its worker so the owner's
route teardown runs, purge must refuse while installer-owned privsep units
remain, and a server upgrade must state that the new syscall allowlist applies
on the next restart with a separate rollback. No package is built and no host
unit is touched.
"""

import ast
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
COMBINED = (ROOT / "scripts/build-deb-package.sh").read_text()
SPLIT = (ROOT / "scripts/build-split-deb-packages.sh").read_text()
OWNER = "aegis-client-capture.service"
ROLLBACK_DOC = "/usr/share/doc/aegis/README.server.Debian"


def heredoc(source, start):
    marker = start + " <<'EOF'\n"
    body = source.split(marker, 1)[1].split("\nEOF\n", 1)[0]
    return body + "\n"


def stub(directory, name, body):
    path = directory / name
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)


class Tools:
    def __init__(self, active=""):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-f20-hooks-")
        self.work = Path(self.temp.name)
        self.bins = self.work / "bin"
        self.bins.mkdir()
        self.calls = self.work / "calls"
        self.calls.write_text("")
        for name in ("systemd-sysusers", "systemd-tmpfiles"):
            stub(self.bins, name, "exit 0\n")
        stub(self.bins, "stat", "printf '1:2\\n'\n")
        stub(self.bins, "systemctl", '''printf '%s\\n' "$*" >> "$AEGIS_CALLS"
if [ "$1" = is-active ]; then
  for unit in $AEGIS_ACTIVE; do
    for arg in "$@"; do [ "$arg" = "$unit" ] && exit 0; done
  done
  exit 3
fi
exit 0
''')
        self.env = {**os.environ, "PATH": f"{self.bins}:/usr/bin:/bin",
                    "AEGIS_CALLS": str(self.calls), "AEGIS_ACTIVE": active}

    def run(self, text, *args, live=False):
        script = self.work / "hook"
        if live:
            live_dir = self.work / "live-systemd"
            live_dir.mkdir(exist_ok=True)
            init_root = self.work / "init-root"
            init_root.touch()
            text = text.replace("/run/systemd/system", str(live_dir)).replace("/proc/1/root", str(init_root))
        script.write_text(text)
        result = subprocess.run(["/bin/sh", str(script), *args], env=self.env,
                                capture_output=True, text=True, timeout=10)
        return result, self.calls.read_text().splitlines()


class CombinedPackage(unittest.TestCase):
    def test_remove_stops_owner_after_client(self):
        prerm = heredoc(COMBINED, 'cat > "${DEBIAN_DIR}/prerm"')
        result, calls = Tools().run(prerm, "remove")
        self.assertEqual(result.returncode, 0, result.stderr)
        client = calls.index("--no-reload disable --now aegis-client.service")
        owner = calls.index(f"stop {OWNER}")
        self.assertLess(client, owner)

    def test_upgrade_prerm_leaves_units_running(self):
        prerm = heredoc(COMBINED, 'cat > "${DEBIAN_DIR}/prerm"')
        result, calls = Tools().run(prerm, "upgrade", "0.3.50")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, [])

    def test_upgrade_postinst_names_server_filter_and_rollback(self):
        postinst = heredoc(COMBINED, 'cat > "${DEBIAN_DIR}/postinst"')
        tools = Tools(active="aegis-server.service")
        result, calls = tools.run(postinst, "configure", "0.3.49", live=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("syscall allowlist", result.stderr)
        self.assertIn(ROLLBACK_DOC, result.stderr)
        self.assertFalse(any(call.startswith(("restart", "try-restart")) for call in calls), calls)
        fresh, _ = Tools(active="aegis-server.service").run(postinst, "configure", live=True)
        self.assertNotIn("syscall allowlist", fresh.stderr)


class SplitPackage(unittest.TestCase):
    def generated_postinst(self, package):
        match = re.search(r"(write_postinst\(\) \{\n.*?\n\})\n\nwrite_prerm\(\)", SPLIT, re.S)
        self.assertIsNotNone(match)
        with tempfile.TemporaryDirectory() as scratch:
            helper = Path(scratch) / "generator.sh"
            helper.write_text(match.group(1) + "\n")
            out = Path(scratch) / "postinst"
            subprocess.run(["/bin/bash", "-c", 'source "$1"; write_postinst "$2" "$3"', "bash",
                            str(helper), str(out), package], check=True, timeout=10)
            return out.read_text()

    def test_rename_restarts_only_a_running_client(self):
        postinst = self.generated_postinst("aegis-client")
        unit = "aegis-client.service"
        for active, previous, expected in [(unit, (), True), ("", (), False),
                                           (unit, ("0.3.55",), False)]:
            with self.subTest(active=active, previous=previous):
                tools = Tools(active=active)
                stub(tools.bins, "dpkg-query", "exit 1\n")
                script = postinst
                for path in ("/var/lib/aegis", "/etc/aegis", "/usr/lib/aegis", "/usr/local/lib/aegis"):
                    script = script.replace(path, str(tools.work) + path)
                result, calls = tools.run(script, "configure", *previous, live=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(f"try-restart {unit}" in calls, expected)

    def test_server_upgrade_postinst_names_filter_and_rollback(self):
        postinst = self.generated_postinst("aegis-server")
        result, calls = Tools(active="aegis-server.service").run(postinst, "configure", "0.3.49", live=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("syscall allowlist", result.stderr)
        self.assertIn(ROLLBACK_DOC, result.stderr)
        self.assertFalse(any(call.startswith(("restart", "try-restart")) for call in calls), calls)
        inactive, _ = Tools().run(postinst, "configure", "0.3.49", live=True)
        self.assertNotIn("syscall allowlist", inactive.stderr)

    def test_client_removal_hook_stops_owner_after_worker(self):
        body = SPLIT.split("<<'PY_REMOVAL'\n", 1)[1].split("\nPY_REMOVAL\n", 1)[0]
        prerm = body.split("    if HOOK == 'prerm':\n", 1)[1].split("    else:\n", 1)[0]
        client = prerm.index("'aegis-client.service'], maximum=4096, timeout=30)")
        owner = prerm.index(f"'{OWNER}'], maximum=4096, timeout=30)")
        self.assertLess(client, owner)
        self.assertIn(f"Path('/etc/systemd/system/{OWNER}')", prerm)

    def test_client_purge_refuses_installer_privsep_artifacts(self):
        body = SPLIT.split("<<'PY_REMOVAL'\n", 1)[1].split("\nPY_REMOVAL\n", 1)[0]
        match = re.search(r"^CLIENT_PURGE_BLOCKERS = (\(.*?\))\n\n", body, re.S | re.M)
        self.assertIsNotNone(match)
        blockers = ast.literal_eval(match.group(1))
        self.assertIn(f"etc/systemd/system/{OWNER}", blockers)
        self.assertIn("etc/systemd/system/aegis-client.service.d/15-capture-privsep.conf", blockers)
        units = ast.literal_eval(re.search(r"^CLIENT_BACKUP_UNITS = (\(.*?\))\n", body, re.S | re.M).group(1))
        self.assertIn(OWNER, units)


class RollbackDocumentation(unittest.TestCase):
    def test_server_readme_carries_independent_rollback_dropin(self):
        readme = (ROOT / "packaging/debian/README.server.Debian").read_text()
        self.assertIn("/etc/systemd/system/aegis-server.service.d/90-syscall-filter-rollback.conf", readme)
        self.assertIn("SystemCallFilter=\n", readme)


if __name__ == "__main__":
    unittest.main(verbosity=2)
