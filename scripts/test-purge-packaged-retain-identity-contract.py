#!/usr/bin/env python3
"""Packaged client purge must honor --retain-device-identity.

The installed client package makes purge-installed-aegis.sh hand the live root
to the packaged uninstall coordinator. That handoff used to drop the retain
flag and erase the admitted identity. These cases run a copy of the helper
whose coordinator command deletes a private fixture, and they never call the
host coordinator.
"""
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "scripts" / "purge-installed-aegis.sh"
INVOCATION = re.compile(
    r"/usr/bin/python3 -I -B \\\n\s+"
    r"/usr/local/lib/aegis/helpers/lib/aegis_installer_auto_v2.py uninstall"
)
IDENTITY_MARKER = b"identity-marker-v1\n"
ENROLL_MARKER = b"enroll-marker-v1\n"
ENROLL_NAME = "gateway-enrollment.failed.0123456789abcdef01234567"


class PackagedRetainIdentity(unittest.TestCase):
    def rewrite(self, text, identity, recovery, dpkg, handoff, fake, unit_path, stop_before_loop):
        # The package gate still sees the live root, but the embedded journal
        # engine must operate ONLY inside this private, synthetic fixture.
        text = text.replace('python3 -I -B - "${PURGE_ROOT}" "$@"',
                            'python3 -I -B - "' + str(identity.parents[3]) + '" "$@"')
        text = text.replace('bash "${BASH_SOURCE[0]}" client --preflight-only',
                            'AEGIS_PURGE_ROOT="' + str(identity.parents[3]) + '" '
                            'AEGIS_UNINSTALL_SKIP_ROOT_CHECK=1 bash "' + str(HELPER) +
                            '" client --preflight-only')
        text, count = INVOCATION.subn(str(fake), text)
        self.assertGreaterEqual(count, 1, "packaged uninstall invocation was not found")
        text = text.replace("/usr/bin/dpkg-query", str(dpkg))
        text = text.replace("/var/lib/aegis-auto-uninstall", str(handoff))
        if unit_path is not None:
            text = text.replace("/var/lib/aegis-auto/control", str(unit_path), 1)
        if stop_before_loop:
            needle = "  for selected in \\\n"
            guard = "  echo fell through packaged gate\n  exit 91\n" + needle
            self.assertIn(needle, text)
            text = text.replace(needle, guard, 1)
        return text

    def plant(self, work, identity_mode=0o700, key_mode=0o600):
        identity = work / "var/lib/aegis-identity/client"
        key = identity / "device.key"
        recovery = work / "var/lib/aegis-gateway-recovery"
        archive = recovery / ENROLL_NAME
        note = archive / "note"
        marker = work / "package-removed"
        for path in (identity, archive):
            path.mkdir(parents=True)
        key.write_bytes(IDENTITY_MARKER)
        note.write_bytes(ENROLL_MARKER)
        marker.write_bytes(b"present\n")
        os.chmod(identity, identity_mode)
        os.chmod(key, key_mode)
        os.chmod(recovery, 0o700)
        os.chmod(archive, 0o700)
        os.chmod(note, 0o600)
        os.chmod(marker, 0o600)
        return identity, key, recovery, note, marker

    def run_helper(self, retain, package_state, stop_before_loop, identity_mode=0o700, key_mode=0o600):
        with tempfile.TemporaryDirectory(prefix="aegis-retain-contract-") as raw:
            work = Path(raw).resolve()
            os.chmod(work, 0o700)
            identity, key, recovery, note, marker = self.plant(
                work, identity_mode=identity_mode, key_mode=key_mode)
            dpkg = work / "dpkg-query"
            dpkg.write_text("#!/bin/sh\nprintf '%s\\n' " + package_state + "\n")
            os.chmod(dpkg, 0o755)
            fake = work / "packaged-uninstall"
            fake.write_text(textwrap.dedent(f"""\
                #!/bin/sh
                rm -rf -- {identity} {archive_path(recovery)} {marker}
                exit 0
            """))
            os.chmod(fake, 0o755)
            unit = None
            if package_state == "not-installed":
                unit = work / "inactive-template.service"
                unit.write_text("[Unit]\nDescription=contract\n")
                os.chmod(unit, 0o644)
            script = work / "purge-installed-aegis.sh"
            script.write_text(self.rewrite(
                HELPER.read_text(encoding="utf-8"),
                identity, recovery, dpkg, work / "no-handoff", fake, unit, stop_before_loop))
            os.chmod(script, 0o755)
            command = ["bash", str(script), "client", "--force"]
            if retain:
                command.append("--retain-device-identity")
            result = subprocess.run(
                command, capture_output=True, text=True, timeout=30,
                env={**os.environ, "AEGIS_PURGE_TMPDIR": str(work)},
                check=False)
            return {
                "rc": result.returncode,
                "stderr": result.stderr,
                "stdout": result.stdout,
                "key": key.read_bytes() if key.is_file() else None,
                "key_mode": stat.S_IMODE(key.stat().st_mode) if key.is_file() else None,
                "note": note.read_bytes() if note.is_file() else None,
                "marker": marker.exists(),
            }

    def assert_kept(self, facts):
        self.assertEqual(facts["rc"], 0, facts["stderr"] + facts["stdout"])
        self.assertIn("full_erasure=not-claimed", facts["stdout"])
        self.assertFalse(facts["marker"], "packaged uninstall did not run")
        self.assertEqual(facts["key"], IDENTITY_MARKER, "packaged uninstall erased the retained identity")
        self.assertEqual(facts["key_mode"], 0o600)
        self.assertEqual(facts["note"], ENROLL_MARKER, "packaged uninstall erased the enrollment archive")

    def test_installed_package_retains_identity_and_enrollment_archive(self):
        self.assert_kept(self.run_helper(
            retain=True, package_state="installed", stop_before_loop=True))

    def test_inactive_package_template_retains_identity(self):
        self.assert_kept(self.run_helper(
            retain=True, package_state="not-installed", stop_before_loop=False))

    def test_installed_package_without_retain_removes_identity(self):
        facts = self.run_helper(
            retain=False, package_state="installed", stop_before_loop=True)
        self.assertEqual(facts["rc"], 0, facts["stderr"] + facts["stdout"])
        self.assertIn("full_erasure=not-claimed", facts["stdout"])
        self.assertFalse(facts["marker"])
        self.assertIsNone(facts["key"])
        self.assertIsNone(facts["note"])

    def test_group_writable_identity_refuses_before_packaged_uninstall(self):
        facts = self.run_helper(
            retain=True, package_state="installed", stop_before_loop=True,
            identity_mode=0o770)
        self.assertNotEqual(facts["rc"], 0)
        self.assertNotIn("full_erasure=not-claimed", facts["stdout"])
        self.assertTrue(facts["marker"], "packaged uninstall ran after a refused snapshot")
        self.assertEqual(facts["key"], IDENTITY_MARKER)
        self.assertEqual(facts["note"], ENROLL_MARKER)


def archive_path(recovery):
    return recovery / ENROLL_NAME


if __name__ == "__main__":
    unittest.main()
