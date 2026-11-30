"""Client residue after a finished purge, under a fixture root. No root.

B-02 set 10 (F2, F3, F5): a finished purge left /run/aegis-guard-recover and
/run/aegis-initrd-id before reboot, an archived cloud preparation journal per
prepare-cloud cycle, the AlmaLinux carrier ledger of the erased package and an
empty /etc/aegis, while verify printed PASS leftovers=0. Purge now removes only
those names of ours; verify names every path that is left.
"""

import fcntl
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
UNINSTALL = ROOT / "scripts/aegis-ubuntu-uninstall.sh"
HISTORY = "cloud-bootstrap-history-" + "ab" * 16 + ".json"
HELPER = "c" * 64


def ledger(phase="erasing", deny=None):
    record = {"schema": 1, "generation": 7, "phase": phase, "intent": "erase", "count": 0,
              "name": "aegis-client", "epoch": 0, "version": "0.3.50", "release": "16390",
              "arch": "x86_64", "deny_generation": deny, "services_enabled": False,
              "lease_at": "post", "helper_sha256": HELPER}
    return (json.dumps(record, separators=(",", ":")) + "\n").encode()


def journal(phase):
    value = {"before": [1, 2, 3], "edge": "/etc/systemd/system/cloud-final.service.wants/"
             "snapd.seeded.service", "phase": phase, "schema": "aegis_cloud_dependency_preparation_v1",
             "target": "/usr/lib/systemd/system/snapd.seeded.service"}
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


@unittest.skipUnless(sys.platform.startswith("linux"), "the wrapper and its fs_purge are Linux code")
class OwnedResidue(unittest.TestCase):
    def setUp(self):
        os.umask(0o022)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.root.chmod(0o700)

    def directory(self, relative, mode=0o755):
        path = self.root / relative
        path.mkdir(parents=True, exist_ok=True)
        walk = path
        while walk != self.root:
            walk.chmod(0o755)
            walk = walk.parent
        path.chmod(mode)
        return path

    def put(self, relative, data=b"", mode=0o600, parent_mode=0o755):
        path = self.root / relative
        self.directory(Path(relative).parent, parent_mode)
        path.write_bytes(data)
        path.chmod(mode)
        return path

    def set10_alma(self):
        """The AlmaLinux host after purge and reboot in receipt almaf/13."""
        carrier = self.directory("var/lib/aegis-install/alma-carrier", 0o700)
        (self.root / "var/lib/aegis-install").chmod(0o700)
        self.put("var/lib/aegis-install/alma-carrier/manifest.json", ledger(), parent_mode=0o700)
        self.put("var/lib/aegis-install/alma-carrier/lock", parent_mode=0o700)
        self.directory("etc/aegis")
        return carrier

    def set10_deb(self):
        """A DEB host after purge, before reboot (receipts u24f/22 and d13f/12).

        The root-owned coordination lock is the root-only case of
        test_installer_coordination_lock; a fixture file of this euid is not it."""
        self.directory("run/aegis-guard-recover", 0o700)
        self.put("run/aegis-initrd-id", b"nonce\n", 0o644)
        self.put("var/lib/aegis-install/cloud-bootstrap-detachment.json", journal("restored"))
        self.put("var/lib/aegis-install/" + HISTORY, journal("restored"))
        self.put("var/lib/aegis-install/classic-overlay-preparation.json", b"{}\n")
        self.put("var/lib/aegis-install/classic-overlay-before.conf", b"x\n")

    def env(self, **extra):
        return {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(self.root),
                "AEGIS_UNINSTALL_FAKE_ROOT": str(self.root), **extra}

    def verify(self, **extra):
        done = subprocess.run(["bash", str(UNINSTALL), "verify"], capture_output=True, text=True,
                              env=self.env(**extra), timeout=60)
        return done.returncode, done.stdout + done.stderr

    def purge_residue(self, **extra):
        script = 'source "$1" verify || exit 9\npurge_owned_residue\n'
        done = subprocess.run(["bash", "-c", script, "residue", str(UNINSTALL)], capture_output=True,
                              text=True, env=self.env(AEGIS_UNINSTALL_SKIP_ROOT_CHECK="1", **extra),
                              timeout=60)
        return done.returncode, done.stdout + done.stderr

    def assertLeftover(self, output, path):
        self.assertTrue(any(line.startswith("verify=leftover path=" + path) for line in output.splitlines()),
                        "%s not named\n%s" % (path, output))

    def test_verify_names_run_residue_before_reboot(self):
        self.set10_deb()
        rc, output = self.verify()
        self.assertEqual(rc, 1, output)
        self.assertNotIn("verify=PASS", output)
        self.assertLeftover(output, "/run/aegis-guard-recover")
        self.assertLeftover(output, "/run/aegis-initrd-id")
        self.assertIn("verify=FAIL leftovers=3 ", output)

    def test_verify_names_cloud_history_and_the_reinstall_step(self):
        self.set10_deb()
        rc, output = self.verify()
        self.assertEqual(rc, 1, output)
        self.assertLeftover(output, "/var/lib/aegis-install/" + HISTORY)
        self.assertIn("retained_state=cloud-preparation-journal path=/var/lib/aegis-install/"
                      "cloud-bootstrap-detachment.json phase=restored retention=preserve "
                      "reinstall=prepare-cloud-required", output)
        self.assertIn("retained_state=classic-overlay-preparation path=/var/lib/aegis-install/"
                      "classic-overlay-before.conf", output)

    def test_verify_counts_a_still_detached_cloud_dependency(self):
        self.put("var/lib/aegis-install/cloud-bootstrap-detachment.json", journal("prepared"))
        rc, output = self.verify()
        self.assertEqual(rc, 1, output)
        self.assertIn("reason=cloud-dependency-prepared", output)

    def test_verify_names_the_alma_carrier_and_empty_etc(self):
        self.set10_alma()
        rc, output = self.verify()
        self.assertEqual(rc, 1, output)
        self.assertLeftover(output, "/var/lib/aegis-install/alma-carrier")
        self.assertIn("verify=leftover-member path=/var/lib/aegis-install/alma-carrier/manifest.json", output)
        self.assertLeftover(output, "/etc/aegis reason=empty-directory")
        self.assertIn("verify=FAIL leftovers=2 ", output)

    def test_purge_removes_only_our_residue_and_verify_passes(self):
        self.set10_deb()
        self.set10_alma()
        foreign = self.put("var/lib/aegis-install/cloud-bootstrap-history-keep.json", b"{}\n")
        server = self.put("etc/aegis-keep/server.toml", b"server\n")
        rc, output = self.purge_residue(AEGIS_UNINSTALL_FAKE_RPM_CLIENT="absent")
        self.assertEqual(rc, 0, output)
        for gone in ("var/lib/aegis-install/" + HISTORY, "var/lib/aegis-install/alma-carrier",
                     "run/aegis-initrd-id", "run/aegis-guard-recover", "etc/aegis"):
            self.assertFalse(os.path.lexists(self.root / gone), gone)
            self.assertIn("cleanup=owned-residue path=/" + gone, output)
        self.assertEqual(foreign.read_bytes(), b"{}\n")
        self.assertEqual(server.read_bytes(), b"server\n")
        self.assertTrue((self.root / "var/lib/aegis-install/cloud-bootstrap-detachment.json").exists())
        foreign.unlink()
        rc, output = self.verify()
        self.assertEqual(rc, 0, output)
        self.assertIn("verify=PASS leftovers=0", output)

    def test_purge_drops_an_install_parent_that_only_the_carrier_held(self):
        self.set10_alma()
        rc, output = self.purge_residue(AEGIS_UNINSTALL_FAKE_RPM_CLIENT="absent")
        self.assertEqual(rc, 0, output)
        self.assertFalse(os.path.lexists(self.root / "var/lib/aegis-install"))
        rc, output = self.verify()
        self.assertEqual(rc, 0, output)

    def test_carrier_ledger_stays_unless_the_package_is_gone_and_ours(self):
        cases = (
            ({}, ledger()),                                          # database not proved
            ({"AEGIS_UNINSTALL_FAKE_RPM_CLIENT": "installed"}, ledger()),
            ({"AEGIS_UNINSTALL_FAKE_RPM_CLIENT": "absent"}, ledger(deny=3)),
            ({"AEGIS_UNINSTALL_FAKE_RPM_CLIENT": "absent"}, ledger(phase="sealed")),
        )
        for env, data in cases:
            with self.subTest(env=env, data=data):
                self.set10_alma()
                (self.root / "var/lib/aegis-install/alma-carrier/manifest.json").write_bytes(data)
                rc, output = self.purge_residue(**env)
                self.assertEqual(rc, 0, output)
                self.assertTrue((self.root / "var/lib/aegis-install/alma-carrier/manifest.json").exists())
        self.put("var/lib/aegis-install/alma-carrier/unknown", parent_mode=0o700)
        (self.root / "var/lib/aegis-install/alma-carrier/manifest.json").write_bytes(ledger())
        rc, output = self.purge_residue(AEGIS_UNINSTALL_FAKE_RPM_CLIENT="absent")
        self.assertEqual(rc, 0, output)
        self.assertTrue((self.root / "var/lib/aegis-install/alma-carrier/unknown").exists())

    def test_boot_identity_stays_while_a_boot_policy_remains(self):
        self.put("run/aegis-initrd-id", b"nonce\n", 0o644)
        self.directory("var/lib/aegis-install/boot-backup", 0o700)
        rc, output = self.purge_residue()
        self.assertEqual(rc, 0, output)
        self.assertTrue((self.root / "run/aegis-initrd-id").exists())

    def test_guard_recover_stays_when_busy_or_not_empty(self):
        recover = self.directory("run/aegis-guard-recover", 0o700)
        holder = os.open(recover, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(holder, fcntl.LOCK_EX)
            rc, output = self.purge_residue()
            self.assertEqual(rc, 0, output)
            self.assertTrue(recover.is_dir())
        finally:
            os.close(holder)
        self.put("run/aegis-guard-recover/intent.json", b"{}\n", parent_mode=0o700)
        rc, output = self.purge_residue()
        self.assertEqual(rc, 0, output)
        self.assertTrue((recover / "intent.json").exists())

    def test_a_linked_history_refuses_the_purge(self):
        target = self.put("var/lib/outside", b"keep\n")
        self.directory("var/lib/aegis-install")
        (self.root / "var/lib/aegis-install" / HISTORY).symlink_to(target)
        rc, output = self.purge_residue()
        self.assertNotEqual(rc, 0, output)
        self.assertIn("AEGIS purge refused", output)
        self.assertEqual(target.read_bytes(), b"keep\n")

    def test_the_purge_preflight_inspects_the_history_first(self):
        self.put("var/lib/aegis-install/" + HISTORY, journal("restored"))
        script = 'source "$1" verify || exit 9\npurge_fs_targets\n'
        done = subprocess.run(["bash", "-c", script, "residue", str(UNINSTALL)], capture_output=True,
                              text=True, env=self.env(AEGIS_UNINSTALL_SKIP_ROOT_CHECK="1"), timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("var/lib/aegis-install/" + HISTORY, done.stdout.splitlines())


if __name__ == "__main__":
    unittest.main()
