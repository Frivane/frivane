"""EL9 removal without dpkg-query, including native database readback.

The production shell ownership block runs with absolute paths mapped into a
private EL9 filesystem. Only the coordinator command and native package tools
are fixtures; no host package database, service or privilege is used.
"""
import os
import importlib.util
import sys
from unittest import mock
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
WRAPPER = ROOT / "scripts/aegis-ubuntu-uninstall.sh"
MANUAL = ROOT / "scripts/lib/aegis-ubuntu-manual-purge.sh"


class RpmUninstall(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        for name in ("usr/bin", "etc/systemd/system", "var/lib"):
            (self.root / name).mkdir(parents=True)
        (self.root / "etc/redhat-release").write_text("AlmaLinux release 9.8")
        self.log = self.root / "calls"
        self.tool("rpm", '''echo "rpm $*" >> "$CALLS"
if [ -e "$FIXTURE/installed" ]; then echo frivane-client-0.3.50; exit 0; fi
echo "package frivane-client is not installed"; exit 1''')
        self.tool("dnf", '''echo "dnf $*" >> "$CALLS"
[ ! -e "$FIXTURE/refuse" ] || exit 1
rm -f "$FIXTURE/installed"''')
        # Run the real passive coordinator with a missing dpkg executable.
        self.tool("python3", 'exec ' + sys.executable + ' -I -B "'
                  + str(Path(__file__).resolve()) + '" --coordinator-fixture "$FIXTURE"')
        self.tool("nft", "exit 0")
        self.env = {**os.environ, "CALLS": str(self.log), "FIXTURE": str(self.root),
                    "PATH": str(self.root / "usr/bin") + ":" + os.environ["PATH"]}

    def tool(self, name, body):
        path = self.root / "usr/bin" / name
        path.write_text("#!/bin/bash\n" + body + "\n")
        path.chmod(0o755)

    def mapped(self, text):
        # Only absolute production operands are remapped; shell control flow
        # and arguments are the exact committed source.
        for prefix in ("/usr/", "/etc/", "/var/", "/run/"):
            text = text.replace(prefix, str(self.root) + prefix)
        return text

    def shell(self, body):
        return subprocess.run(["bash", "-c", body], env=self.env,
                              text=True, capture_output=True, timeout=15)

    def ownership(self, active=False):
        unit = self.root / "etc/systemd/system/aegis-auto-guardian.service"
        unit.write_text("[Service]\nExecStart=/bin/true\n")
        coordinator = self.root / "usr/local/lib/aegis/helpers/lib/aegis_installer_auto_v2.py"
        coordinator.parent.mkdir(parents=True)
        coordinator.write_text("fixture coordinator")
        if active:
            (self.root / "var/lib/aegis-auto").mkdir()
            (self.root / "var/lib/aegis-auto/control").write_text("owner")
        text = WRAPPER.read_text()
        start = text.index('if [[ "${ACTION}" == purge ]]; then\n    v2_owned=0')
        end = text.index("# Refuse before install-method detection", start)
        helpers = ""
        if "native_rpm_system() {" in text:
            helpers = text[text.index("native_rpm_system() {"):text.index("# Empty only when bash")]
        return self.shell('set -uo pipefail\nACTION=purge; ROOT_PREFIX=""; WRAPPER_SOURCE=fixture; V2_ROUTE_COMPLETED=0\n'
                          + "explicit_device_role() { return 1; }\n"
                          + "remove_backup_residue() { return 0; }\n"
                          + self.mapped(helpers + text[start:end])
                          + '\necho "V2=$V2_ROUTE_COMPLETED"\n')

    def test_passive_el9_does_not_enter_the_deb_coordinator(self):
        result = self.ownership()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("dpkg-query", result.stderr)
        self.assertNotIn("method=auto-v2", result.stdout)

    def test_rpm_ignores_dpkg_tools_added_to_the_system(self):
        self.tool("dpkg-query", 'echo forbidden-dpkg-query >&2; exit 99')
        result = self.ownership()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("forbidden-dpkg-query", result.stderr)

    def test_debian_keeps_the_existing_coordinator_route(self):
        (self.root / "etc/redhat-release").unlink()
        result = self.ownership()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("dpkg-query", result.stderr)

    def test_active_el9_does_not_bypass_typed_removal(self):
        result = self.ownership(active=True)
        self.assertNotEqual(result.returncode, 0)

    def removal(self, refuse=False):
        (self.root / "installed").touch()
        if refuse:
            (self.root / "refuse").touch()
        helpers = self.mapped(MANUAL.read_text())
        return self.shell('set -uo pipefail\nROOT_PREFIX=""; RPM_ERASED=0\n' + helpers
                          + "\npackage_boot_policy_end() { :; }\n"
                          + "teardown_wide_before_purge() { :; }\n"
                          + "stop_client_before_log_cleanup() { :; }\n"
                          + "cleanup_auto_runtime_logs() { :; }\n"
                          + "purge_manual() { echo manual >> \"$CALLS\"; }\n"
                          + "purge_via_rpm\n")

    def test_native_remove_and_absence_proof(self):
        result = self.removal()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.log.read_text()
        self.assertIn("dnf -y --setopt=clean_requirements_on_remove=False remove frivane-client", calls)
        self.assertFalse((self.root / "installed").exists())
        self.assertLess(calls.index("dnf "), calls.index("manual"))

    def test_refused_transaction_preserves_residue(self):
        result = self.removal(refuse=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((self.root / "installed").exists())
        self.assertNotIn("manual", self.log.read_text())

    def test_successful_transaction_with_an_installed_package_is_refused(self):
        self.tool("dnf", 'echo "dnf $*" >> "$CALLS"; exit 0')
        result = self.removal()
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((self.root / "installed").exists())
        self.assertNotIn("manual", self.log.read_text())

    def verify(self):
        text = WRAPPER.read_text()
        start = text.index("verify_clean() {")
        end = text.index("# A completed purge", start) if "# A completed purge" in text[start:] else text.index("finish_purge()", start)
        return self.shell('set -uo pipefail\nROOT_PREFIX=""\n'
                          + self.mapped(MANUAL.read_text() + text[start:end])
                          + "\nLEFTOVER_PATHS=(); RECOVERY_PATHS=(); LEFTOVER_UNITS=()\n"
                          + "native_rpm_system() { return 0; }\n"
                          + "backup_residue() { :; }; data_residue() { :; }\n"
                          + "verify_owned_residue() { RESIDUE_LEFTOVERS=0; }\n"
                          + "verify_network_clean() { :; }; report_retained_state() { :; }\n"
                          + "verify_clean\n")

    def test_verify_refuses_a_registered_rpm_even_without_payload_files(self):
        (self.root / "installed").touch()
        result = self.verify()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("verify=leftover package=frivane-client manager=rpm", result.stdout)

    def test_verify_accepts_proven_absence(self):
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("verify=PASS leftovers=0", result.stdout)

    def test_native_detection_does_not_fall_back_after_a_database_error(self):
        self.tool("rpm", "echo database-error >&2; exit 1")
        result = self.shell('ROOT_PREFIX=""\n'
                            + self.mapped(MANUAL.read_text())
                            + "\nnative_rpm_system() { return 0; }\n"
                            + "detect_install_method\n")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.strip(), "rpm")

    def test_database_error_refuses_before_native_remove_or_residue_cleanup(self):
        self.tool("rpm", "echo database-error >&2; exit 1")
        result = self.removal()
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((self.root / "installed").exists())
        self.assertFalse(self.log.exists())

    def test_query_error_is_not_clean(self):
        self.tool("rpm", "echo database-error >&2; exit 1")
        result = self.shell('ROOT_PREFIX=""\n' + self.mapped(MANUAL.read_text())
                            + "\nresidue_rpm_client_absent\n")
        self.assertNotEqual(result.returncode, 0)


def coordinator_fixture(root):
    path = ROOT / "scripts/lib/aegis_installer_auto_v2.py"
    spec = importlib.util.spec_from_file_location("rpm_removal_fixture", path)
    coordinator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(coordinator)
    original_run = subprocess.run

    def no_host_package_tools(argv, **kwargs):
        if argv[0] != "/usr/bin/dpkg-query":
            raise AssertionError("unexpected coordinator effect: " + repr(argv))
        argv = [str(root / "usr/bin/dpkg-query"), *argv[1:]]
        return original_run(argv, **kwargs)

    with mock.patch.object(coordinator, "_passive_removal_journal_kind", return_value=None), \
         mock.patch.object(coordinator, "Path", side_effect=lambda p: root / str(p).lstrip("/")), \
         mock.patch.object(coordinator.subprocess, "run", side_effect=no_host_package_tools):
        coordinator.passive_package_uninstall()


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--coordinator-fixture":
        coordinator_fixture(Path(sys.argv[2]))
    else:
        unittest.main()
