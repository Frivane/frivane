#!/usr/bin/env python3
"""The passive client DEB must not impersonate an administrative release."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "install.sh"
BUILDER = (ROOT / "scripts/build-split-deb-packages.sh").read_text()
PACKAGE_NOTES = (ROOT / "packaging/debian/README.client.Debian").read_text()
REFUSAL = ("The installed frivane-client DEB is a passive runtime package; run "
           "install.sh from the authenticated administrative release bundle "
           "(which contains this exact DEB).")


class InstalledClientDebEntrypoint(unittest.TestCase):
    def run_installer(self, *arguments, extra_env=None):
        environment = dict(os.environ, AEGIS_NO_BANNER="1",
                           AEGIS_TEST_INSTALLED_CLIENT_PACKAGE_ENTRYPOINT="1")
        environment.update(extra_env or {})
        return subprocess.run(["/bin/bash", str(INSTALLER), *arguments],
                              env=environment, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=10,
                              check=False)

    def test_ordinary_auto_and_socks_routes_refuse_before_bundle_or_host_effect(self):
        with tempfile.TemporaryDirectory(prefix="aegis-passive-deb-entry-") as raw:
            absent = Path(raw) / "access-bundle"
            for profile in ("auto", "socks-only", "wide-redirect-safe"):
                with self.subTest(profile=profile):
                    result = self.run_installer(
                        "client", "--upgrade", "--profile", profile,
                        "--bundle", str(absent))
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(REFUSAL, result.stderr)
                    self.assertIn("AEGIS_INSTALL_REFUSED phase=payload_verification", result.stderr)
                    self.assertNotIn("Expected --bundle to point", result.stderr)
                    self.assertFalse(absent.exists())

    def test_client_package_cannot_be_used_as_a_server_release(self):
        result = self.run_installer("server", "--relay-address", "127.0.0.1:8443")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(REFUSAL, result.stderr)
        self.assertIn("phase=payload_verification", result.stderr)

    def test_early_administration_subcommands_cannot_bypass_package_boundary(self):
        for command in ("geneva-bridge", "relay-geneva-profile",
                        "relay-geneva-profile-remove", "initrd-policy"):
            with self.subTest(command=command):
                result = self.run_installer(command)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(REFUSAL, result.stderr)
                self.assertIn("phase=payload_verification", result.stderr)

                inherited = self.run_installer(
                    command, extra_env={"INSTALL_FAILURE_TRAP_ARMED": "1"})
                self.assertNotEqual(inherited.returncode, 0)
                self.assertIn(REFUSAL, inherited.stderr)
                self.assertIn("phase=payload_verification", inherited.stderr)

    def test_sealed_residue_resume_requires_admitted_installed_unit(self):
        with tempfile.TemporaryDirectory(prefix="aegis-residue-entry-") as raw:
            missing = str(Path(raw) / "missing-config-template")
            result = self.run_installer(
                "client", "--profile", "full-wide-tun", "--resume-enrolled-residue",
                extra_env={"AEGIS_RESUME_CONFIG_TEMPLATE": missing,
                           "AEGIS_RESUME_TMP": raw,
                           "AEGIS_TEST_INSTALLED_RESIDUE_ENTRYPOINT": "1"})
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(REFUSAL, result.stderr)
            self.assertIn("Expected the exact unrendered client unit template", result.stderr)
            self.assertIn("AEGIS_INSTALL_REFUSED phase=unit_template", result.stderr)

    def test_residue_exception_rejects_other_roles_profiles_and_extra_options(self):
        invocations = (
            ("server", "--profile", "full-wide-tun", "--resume-enrolled-residue"),
            ("client", "--profile", "auto", "--resume-enrolled-residue"),
            ("client", "--resume-enrolled-residue", "--profile", "full-wide-tun"),
            ("client", "--profile", "full-wide-tun", "--resume-enrolled-residue", "--force"),
            ("client", "--profile", "full-wide-tun", "--resume-enrolled-residue", "--upgrade"),
        )
        for arguments in invocations:
            with self.subTest(arguments=arguments):
                result = self.run_installer(
                    *arguments,
                    extra_env={"AEGIS_TEST_INSTALLED_RESIDUE_ENTRYPOINT": "1"})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(REFUSAL, result.stderr)
                self.assertIn("phase=payload_verification", result.stderr)

    def test_help_remains_available_without_crossing_package_admission(self):
        result = self.run_installer("client", "--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("AEGIS installer", result.stdout)
        self.assertNotIn(REFUSAL, result.stderr)

    def test_builder_keeps_exact_resume_entrypoint_and_admin_bundle_boundary(self):
        self.assertIn('install -m 0755 "${ROOT}/install.sh" "${stage_dir}/usr/share/aegis/install.sh"',
                      BUILDER)
        self.assertIn("AEGIS_RESUME_INSTALL_SHA256", BUILDER)
        self.assertIn("/usr/share/aegis/install.sh client --profile full-wide-tun --resume-enrolled-residue",
                      BUILDER)
        self.assertIn("authenticated administrative release bundle", BUILDER)
        self.assertIn("reserved for the package's\nsealed post-install recovery", PACKAGE_NOTES)
        self.assertIn("Do not use that\ncopy for a fresh AUTO or SOCKS lifecycle", PACKAGE_NOTES)


if __name__ == "__main__":
    unittest.main()
