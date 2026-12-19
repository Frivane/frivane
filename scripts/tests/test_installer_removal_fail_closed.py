"""A refused package removal never leaves the device unprotected silently.

Ubuntu 26.04 stand (17 Nov, candidate 143cba2a): apt remove ran prerm, which
disarmed the device egress guard and stopped the client; postrm then ran the
boot policy uninstall, whose initrd regeneration failed ("initrd command
failed: nice"). The package reported "removal refused ... files were kept"
with exit 100 while the device had no guard: 17 client frames left outside
the tunnel afterwards.

These cases run the generated client prerm and postrm (their real top-level
refusal reporter included) with the real removal coordinator over one fixture
root. The initrd regeneration is substituted: the retained policy helper calls
`nice -n 10 dracut`, and a fake `dracut` first on PATH exits 1 (or 0). No
Ubuntu release, root or kernel state is needed.
"""

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_auto_passive_package_uninstall as passive  # noqa: E402
import test_explicit_device_uninstall_route as route  # noqa: E402
import test_split_deb_upgrade_hooks as hooks  # noqa: E402

coordinator = passive.coordinator
GUARD = "var/lib/aegis-install/client/device-guard.conf"
BOOT = hooks.BOOT_BACKUP
OFF = "AEGIS protection is OFF"
REARM_FAILED = "re-arming the device guard failed"
KEPT = "its owned files and private backups were kept"
PART_WAY = "the boot policy uninstall refused part-way"
JOURNAL = "var/lib/aegis-auto-uninstall"

# The retained helper's 'uninstall' in miniature, in the real order: owned
# policy files go first, then every kernel's initrd is regenerated.
FAKE_POLICY_HELPER = textwrap.dedent('''\
    import json, os, subprocess, sys
    from pathlib import Path
    root = Path(os.environ["AEGIS_TEST_ROOT"])
    assert sys.argv[1:] == ["uninstall"], sys.argv
    manifest = root / "%(boot)s/manifest.json"
    if json.loads(manifest.read_text())["phase"] == "removed":
        raise SystemExit(0)
    if (root / "refuse-before-start").exists():
        raise SystemExit("AEGIS initrd policy refused: initrd transaction lock deadline")
    manifest.write_text('{"phase": "uninstalling"}')
    for name in %(files)r:
        path = root / name
        if path.exists():
            path.unlink()
    gate = root / "%(gate)s"
    if gate.is_dir():
        gate.rmdir()
    done = subprocess.run(["nice", "-n", "10", "dracut", "--force", "--kver",
                           "7.0.0-38-generic", str(root / "boot/.aegis-restored")],
                          stdin=subprocess.DEVNULL, capture_output=True)
    if done.returncode != 0:
        raise SystemExit("AEGIS initrd policy refused: initrd command failed: nice")
    manifest.write_text('{"phase": "removed"}')
    ''') % {"boot": BOOT, "files": hooks.BOOT_POLICY_FILES, "gate": hooks.BOOT_GATE}


def generated_hook(root, name):
    """The generated client hook module (prerm or postrm), paths under root."""
    from test_removal_after_update import load_removal_hook
    namespace, reporter = load_removal_hook(root, name, bind_fixture=False)
    return namespace, textwrap.dedent(reporter)


class RemovalFailsClosed(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="aegis-removal-closed-")
        self.addCleanup(self.temporary.cleanup)
        base = Path(self.temporary.name).resolve()
        self.root = base / "root"
        self.bin = base / "bin"
        self.root.mkdir(mode=0o700)
        self.bin.mkdir()
        self.calls, self.table, self.block_fails, self.nft_fails = [], True, False, False
        self.put(GUARD, b"armed=1\nmanager=systemd-networkd.service\n", 0o600)
        for name in ("aegis-device-egress-guard.sh", "aegis-ubuntu-uninstall.sh"):
            self.put("usr/local/lib/aegis/helpers/" + name, b"#!/bin/sh\n", 0o755)
        self.put("var/lib/aegis-identity/client/device.key", b"secret-key", 0o600)
        self.helpers = {name: ("installed %s\n" % name).encode()
                        for name in hooks.BOOT_HELPER_FILES}
        self.helpers["aegis_initrd_policy.py"] = FAKE_POLICY_HELPER.encode()
        for name, raw in self.helpers.items():
            self.put("usr/local/lib/aegis/helpers/lib/" + name, raw, 0o644)
        for name in hooks.BOOT_POLICY_FILES:
            self.put(name, b"policy\n", 0o644)
        self.put(BOOT + "/manifest.json", b'{"phase": "active"}', 0o600)
        self.put(BOOT + "/7.0.0-38-generic.initrd", b"stock image\n", 0o600)
        self.put("var/lib/aegis-install/initrd-policy.lock", b"", 0o600)
        (self.root / BOOT).chmod(0o700)
        (self.root / "mountinfo").write_text(hooks.ROOT_MOUNT)
        self.dracut(1)

    def put(self, name, data, mode):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(mode)

    def dracut(self, code):
        """The substituted regeneration command."""
        fake = self.bin / "dracut"
        fake.write_text("#!/bin/sh\nexit %d\n" % code)
        fake.chmod(0o755)

    def mapped(self, path):
        text = str(path)
        if text == str(self.root) or text.startswith(str(self.root) + "/"):
            return Path(text)
        return self.root / text.lstrip("/") if text.startswith("/") else Path(text)

    # The kernel and systemd as the coordinator sees them.
    def output(self, argv, **_kwargs):
        self.calls.append(tuple(argv))
        if argv[:4] == ["/usr/sbin/nft", "list", "tables"]:
            return b"table inet aegis_device_guard\n" if self.table else b""
        if argv[:2] == ["/usr/bin/systemctl", "show"]:
            return b"inactive\n"
        if argv[-1] == "package-handoff-preflight":
            return b"preflight ok\n"
        if list(argv[-2:]) == ["recover", "removal"]:
            self.table = False
            (self.root / GUARD).write_text("armed=0\nmanager=systemd-networkd.service\n")
            return b"recovered\n"
        if argv[-1] == "package-handoff":
            return b"handoff=passive-package\n"
        if argv[-1] == "block" or (argv[0] == "/usr/sbin/nft" and
                                   argv[1].startswith("add table inet aegis_device_guard")):
            if self.block_fails:
                raise coordinator.Refused("block failed")
            self.table = True
            return b""
        if argv[:2] == ["/usr/bin/systemctl", "--no-reload"] or argv[:2] == [
                "/usr/bin/systemctl", "stop"]:
            return b""
        raise AssertionError(argv)

    def hook_run(self, argv, **kwargs):
        """The hook's own subprocess: the retained helper runs for real."""
        self.calls.append(tuple(argv))
        if argv[:1] == ["/usr/bin/python3"]:
            mark = kwargs.pop("env")["AEGIS_BOOT_POLICY_REMOVAL"]
            env = {"PATH": "%s:/usr/bin:/bin" % self.bin, "LANG": "C",
                   "AEGIS_TEST_ROOT": str(self.root), "AEGIS_BOOT_POLICY_REMOVAL": mark}
            return subprocess.run([sys.executable, *argv[1:]], env=env, **kwargs)
        if argv[:3] == ["/usr/sbin/nft", "list", "tables"]:
            out = b"table inet aegis_device_guard\n" if self.table else b""
            return subprocess.CompletedProcess(argv, int(self.nft_fails), out, b"")
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    def coordinator_patches(self, **extra):
        real_remove, real_geteuid = coordinator._fail_closed_remove, os.geteuid

        def remove(root, relative, table=None):
            with mock.patch.object(coordinator.os, "geteuid", real_geteuid):
                return real_remove(root, relative, table)
        values = dict(
            _passive_removal_journal_kind=mock.Mock(return_value=None),
            Path=mock.Mock(side_effect=self.mapped),
            call_output=mock.Mock(side_effect=self.output),
            _root_owned_dir=mock.Mock(return_value=None),
            bounded_root_bytes=mock.Mock(side_effect=lambda p, *a: self.mapped(p).read_bytes()),
            _FAIL_CLOSED_MOUNT_TABLE=str(self.root / "mountinfo"),
            _fail_closed_remove=remove,
            _save_explicit_guard_ownership=mock.Mock(
                side_effect=lambda: ((self.root / GUARD).read_bytes(), {})),
            _restore_explicit_guard_ownership=mock.Mock(return_value=False),
            passive_package_prerm=mock.Mock(return_value={"state": "passive-package-prepared"}),
            _passive_removal_no_owner=mock.Mock(), _passive_removal_actors=mock.Mock(),
            _passive_removal_recheck_payload=mock.Mock(),
            uninstall_journal=SimpleNamespace())
        values.update(extra)
        patches = [mock.patch.object(coordinator.sys, "platform", "linux"),
                   mock.patch.object(coordinator.os, "geteuid", return_value=0)]
        patches += [mock.patch.object(coordinator, key, value) for key, value in values.items()]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def run_hook(self, name, action):
        """One dpkg maintainer script call: (exit status, stderr)."""
        hook, reporter = generated_hook(self.root, name)
        for helper, raw in self.helpers.items():
            row = hook["EXPECTED"]["files"]["usr/local/lib/aegis/helpers/lib/" + helper]
            row["sha256"] = hashlib.sha256(raw).hexdigest()
        modules = {"aegis_verified_aegis_installer_auto_v2": coordinator,
                   "aegis_verified_aegis_auto_uninstall_journal": passive.journal}
        stderr = io.StringIO()
        hook.update(
            sys=SimpleNamespace(argv=[name, action], platform="linux", stderr=stderr,
                                exit=sys.exit),
            Path=lambda *parts: self.mapped(Path(*parts)),
            source_bytes=lambda path, _mode, _sha: (
                b"" if path.name in ("aegis_installer_auto_v2.py",
                                     "aegis_auto_uninstall_journal.py")
                else self.mapped(path).read_bytes()),
            types=SimpleNamespace(ModuleType=lambda module: modules[module]),
            exec=lambda *_args: None, compile=lambda *_args: None,
            subprocess=SimpleNamespace(run=self.hook_run, DEVNULL=subprocess.DEVNULL,
                                       PIPE=subprocess.PIPE,
                                       SubprocessError=subprocess.SubprocessError,
                                       CompletedProcess=subprocess.CompletedProcess))
        hook["MOUNT_TABLE"] = str(self.root / "mountinfo")
        hook["__name__"] = "__main__"
        files = {module: module.__dict__.get("__file__") for module in modules.values()}
        try:
            exec(compile(reporter, "<generated client %s reporter>" % name, "exec"), hook)
        except SystemExit as stopped:
            return stopped.code, stderr.getvalue()
        finally:
            for module, value in files.items():  # main() names the verified source
                module.__file__ = value
        return 0, stderr.getvalue()

    def remove(self):
        """apt remove: prerm; dpkg deletes the files only after prerm exits 0."""
        rc, err = self.run_hook("prerm", "remove")
        self.prerm_rc = rc
        if rc != 0:
            return rc, err
        rc, more = self.run_hook("postrm", "remove")
        return rc, err + more

    def uninstall_runs(self):
        return [item for item in self.calls if item[-1:] == ("uninstall",)]

    def assert_guard_warning(self, err, unknown=False):
        self.assertIn('AEGIS removal needs attention:', err)
        self.assertIn('Keep the device off untrusted networks', err)
        self.assertNotIn('Continue using untrusted networks', err)
        self.assertNotIn('client is stopped', err)
        self.assertNotIn('guard remains armed', err)
        self.assertNotIn('protection is active', err)
        if unknown:
            self.assertIn('guard state could not be read; protection is unverified', err)
            self.assertNotIn('no AEGIS egress guard is armed', err)
        else:
            self.assertIn('no AEGIS egress guard is armed', err)
            self.assertNotIn('protection is unverified', err)

    def test_socks_preflight_refusal_does_not_claim_a_stop_or_protection_off(self):
        self.table = False
        refused = mock.Mock(side_effect=coordinator.Refused('AEGIS removal refused: fixture role refused.'))
        self.coordinator_patches(prepare_package_removal=refused)
        rc, err = self.run_hook('prerm', 'remove')
        self.assertEqual(rc, 1, err)
        self.assertIn('fixture role refused', err)
        self.assertIn('AEGIS removal needs attention:', err)
        self.assert_guard_warning(err)
        self.assertNotIn('client is stopped', err)
        self.assertNotIn(OFF, err)
        self.assertNotIn('not protect', err)
        self.assertIn('systemctl is-active aegis-client.service', err)
        self.assertFalse([call for call in self.calls if 'systemctl' in call[0] or
                          call[-1] in ('recover', 'package-handoff')])
        self.assertEqual(self.uninstall_runs(), [])

    def test_failed_initrd_regeneration_keeps_the_original_guard_armed(self):
        self.coordinator_patches()
        rc, err = self.remove()
        self.assertNotEqual(rc, 0, err)
        self.assertTrue(self.table, "a refused removal left the device guard disarmed: " + err)
        self.assertEqual(self.prerm_rc, 1, "the refusal must come before dpkg deletes files")
        self.assertIn("initrd command failed: nice", err)
        self.assertIn("the boot policy uninstall refused", err)
        self.assertFalse([call for call in self.calls if "recover" in call], err)
        self.assertNotIn(OFF, err)
        self.assertEqual(len(self.uninstall_runs()), 1)
        self.assertEqual((self.root / GUARD).read_text().splitlines()[0], "armed=1")
        self.assertEqual((self.root / "var/lib/aegis-identity/client/device.key").read_bytes(),
                         b"secret-key")

    def test_boot_policy_preflight_refuses_before_the_guard_is_touched(self):
        lock = self.root / "var/lib/aegis-install/initrd-policy.lock"
        lock.unlink()
        lock.mkdir(mode=0o700)
        self.coordinator_patches()
        rc, err = self.remove()
        self.assertNotEqual(rc, 0, err)
        self.assertFalse([item for item in self.calls if item[-1:] == ("recover",)],
                         "the boot policy check ran after the guard was disarmed: " + err)
        self.assertTrue(self.table)
        self.assertEqual((self.root / GUARD).read_text().splitlines()[0], "armed=1")
        self.assertIn("initrd-policy.lock is not a regular root file", err)
        self.assertEqual(self.uninstall_runs(), [])
        self.assertNotIn(OFF, err)

    def test_failed_rearm_is_unneeded_when_boot_inverse_refuses(self):
        self.block_fails = True
        self.coordinator_patches()
        rc, err = self.remove()
        self.assertNotEqual(rc, 0, err)
        self.assertTrue(self.table)
        self.assertNotIn(REARM_FAILED, err)
        self.assertNotIn("armed again", err)
        self.assertNotIn(OFF, err)
        self.assertFalse(any('recover' in call for call in self.calls))

    def test_refusal_after_the_prerm_teardown_says_protection_is_off(self):
        self.dracut(0)
        self.coordinator_patches(passive_package_prerm=mock.Mock(
            side_effect=coordinator.Refused("AEGIS removal refused: passive payload changed.")))
        rc, err = self.remove()
        self.assertEqual(rc, 1, err)
        self.assertFalse(self.table)
        self.assertIn('AEGIS removal needs attention:', err, "a refusal with the guard down did not say so: " + err)
        self.assert_guard_warning(err)

    def test_postrm_refusal_with_the_guard_down_says_protection_is_off(self):
        """postrm runs after dpkg deleted the files; nothing can re-arm there."""
        self.check_postrm_refusal()

    def test_unreadable_guard_state_is_reported_as_unverified(self):
        self.nft_fails = True
        err = self.check_postrm_refusal()
        self.assertIn("could not be read", err)

    def check_postrm_refusal(self):
        self.table = False
        for name, raw in self.helpers.items():  # what the earlier prerm retained
            self.put(BOOT + "/purge-helper/" + name, raw, 0o600)
        (self.root / BOOT / "purge-helper").chmod(0o700)
        self.coordinator_patches()
        rc, err = self.run_hook("postrm", "remove")
        self.assertEqual(rc, 1, err)
        self.assertIn("the boot policy uninstall refused", err)
        self.assertIn('AEGIS removal needs attention:', err, "a postrm refusal with the guard down did not say so: " + err)
        self.assertIn("program files", err)
        self.assert_guard_warning(err, unknown=self.nft_fails)
        return err

    def test_successful_remove_ends_the_policy_and_the_guard_once(self):
        self.dracut(0)
        self.coordinator_patches()
        rc, err = self.remove()
        self.assertEqual(rc, 0, err)
        self.assertFalse(self.table)
        self.assertEqual(len(self.uninstall_runs()), 1)
        self.assertEqual(json.loads((self.root / BOOT / "manifest.json").read_text()),
                         {"phase": "removed"})
        for name in hooks.BOOT_POLICY_FILES:
            self.assertFalse((self.root / name).exists(), name)
        self.assertIn("networkless boot policy was uninstalled", err)
        self.assertNotIn(OFF, err)

    # Review N1: the helper removes its owned files before it regenerates the
    # images; a refusal after that point must not claim they were kept.
    def policy_left(self):
        return [name for name in hooks.BOOT_POLICY_FILES if (self.root / name).exists()]

    def phase(self):
        return json.loads((self.root / BOOT / "manifest.json").read_text())["phase"]

    def test_part_way_policy_refusal_reports_the_removed_files(self):
        self.coordinator_patches()
        rc, err = self.remove()
        self.assertEqual((rc, self.prerm_rc), (1, 1), err)
        self.assertTrue(self.table, err)
        self.assertEqual(self.phase(), "uninstalling")
        self.assertEqual(self.policy_left(), [])
        self.assertFalse((self.root / hooks.BOOT_GATE).exists())
        self.assertEqual((self.root / BOOT / "7.0.0-38-generic.initrd").read_bytes(),
                         b"stock image\n")
        self.assertNotIn(KEPT, err, "a part-way boot policy refusal claims its files were kept: " + err)
        self.assertIn(PART_WAY, err)
        self.assertIn("its owned policy files are removed", err)
        self.assertIn("Before the next reboot", err)
        self.assertIn("initrd-policy rollback", err)
        self.assertFalse([call for call in self.calls if "recover" in call], err)
        self.assertNotIn(OFF, err)

    def test_policy_refusal_before_its_first_change_keeps_the_files(self):
        (self.root / "refuse-before-start").write_text("")
        self.coordinator_patches()
        rc, err = self.remove()
        self.assertEqual((rc, self.prerm_rc), (1, 1), err)
        self.assertTrue(self.table, err)
        self.assertEqual(self.phase(), "active")
        self.assertEqual(self.policy_left(), list(hooks.BOOT_POLICY_FILES))
        self.assertIn(KEPT, err)
        self.assertNotIn(PART_WAY, err)

    def test_partly_removed_policy_files_are_named(self):
        """Removal stopped inside the file loop: the remaining files are listed."""
        first = hooks.BOOT_POLICY_FILES[0]
        raw = self.helpers["aegis_initrd_policy.py"]
        self.assertEqual(raw.count(b"        path.unlink()\n"), 1)
        self.helpers["aegis_initrd_policy.py"] = raw.replace(
            b"        path.unlink()\n", b"        path.unlink()\n        raise SystemExit('stopped')\n")
        self.put("usr/local/lib/aegis/helpers/lib/aegis_initrd_policy.py",
                 self.helpers["aegis_initrd_policy.py"], 0o644)
        self.coordinator_patches()
        rc, err = self.remove()
        self.assertEqual(self.prerm_rc, 1, err)
        self.assertFalse((self.root / first).exists())
        self.assertEqual(self.phase(), "uninstalling")
        self.assertIn(PART_WAY, err)
        self.assertIn("partly removed", err)
        self.assertIn("/" + hooks.BOOT_GATE, err)
        self.assertNotIn(KEPT, err)

    # Review N2 (fifth point): the public wrapper disarms the guard before dpkg.
    def wrapper_disarmed(self):
        self.table = False
        (self.root / GUARD).write_text("armed=0\nmanager=systemd-networkd.service\n")
        (self.root / JOURNAL).mkdir(mode=0o700)

    def test_prerm_refusal_after_the_wrappers_teardown_says_protection_is_off(self):
        self.wrapper_disarmed()
        lock = self.root / "var/lib/aegis-install/initrd-policy.lock"
        lock.unlink()
        lock.mkdir(mode=0o700)
        self.coordinator_patches(_passive_removal_journal_kind=mock.Mock(return_value="passive"))
        rc, err = self.run_hook("prerm", "remove")
        self.assertEqual(rc, 1, err)
        self.assertIn("initrd-policy.lock is not a regular root file", err)
        self.assertIn('AEGIS removal needs attention:', err, "guard down (wrapper), prerm refusal is silent: " + err)
        self.assert_guard_warning(err)

    def test_refusal_before_any_change_without_a_guard_does_not_claim_a_stop(self):
        """Review R7: no teardown and no removal journal: nothing was stopped."""
        self.table = False
        lock = self.root / "var/lib/aegis-install/initrd-policy.lock"
        lock.unlink()
        lock.mkdir(mode=0o700)
        self.coordinator_patches()
        rc, err = self.run_hook("prerm", "remove")
        self.assertEqual(rc, 1, err)
        self.assertNotIn(OFF, err, "a refusal before any change claims the client is stopped: " + err)
        self.assertFalse([item for item in self.calls if "disable" in item or "recover" in item[-1:]])

    def test_boot_policy_step_for_the_wrapper_runs_with_the_guard_armed(self):
        """prerm boot-policy-end: helper retained, preflight, uninstall; no teardown."""
        self.dracut(0)
        self.coordinator_patches()
        rc, err = self.run_hook("prerm", "boot-policy-end")
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(self.uninstall_runs()), 1, err)
        self.assertEqual(self.phase(), "removed")
        self.assertTrue(self.table)
        self.assertFalse([item for item in self.calls if item[-1:] == ("recover",)])
        for name in self.helpers:
            self.assertTrue((self.root / BOOT / "purge-helper" / name).is_file(), name)
        self.assertIn("networkless boot policy was uninstalled", err)

    def test_refused_boot_policy_step_for_the_wrapper_leaves_the_guard_armed(self):
        self.coordinator_patches()
        rc, err = self.run_hook("prerm", "boot-policy-end")
        self.assertEqual(rc, 1, err)
        self.assertTrue(self.table)
        self.assertIn(PART_WAY, err)
        self.assertNotIn(OFF, err)
        self.assertFalse([item for item in self.calls if item[-1:] == ("recover",)])

    def test_boot_policy_step_preflight_refuses_before_the_uninstall(self):
        lock = self.root / "var/lib/aegis-install/initrd-policy.lock"
        lock.unlink()
        lock.mkdir(mode=0o700)
        self.coordinator_patches()
        rc, err = self.run_hook("prerm", "boot-policy-end")
        self.assertEqual(rc, 1, err)
        self.assertEqual(self.uninstall_runs(), [])
        self.assertEqual(self.policy_left(), list(hooks.BOOT_POLICY_FILES))

    def test_boot_policy_step_says_off_only_when_the_guard_is_already_down(self):
        """A resumed wrapper run after an earlier teardown: the refusal is not silent."""
        self.wrapper_disarmed()
        self.coordinator_patches()
        rc, err = self.run_hook("prerm", "boot-policy-end")
        self.assertEqual(rc, 1, err)
        self.assertIn('AEGIS removal needs attention:', err)
        self.assert_guard_warning(err)


class WrapperPathFailsClosed(unittest.TestCase):
    """aegis-ubuntu-uninstall.sh purge: its own guard recovery has no rollback."""

    def bash(self, call, env=None, replace=()):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = os.path.realpath(tmp)
            text = route.SCRIPT.replace("/var/lib/aegis-install/", tmp + "/var/lib/aegis-install/")
            # A host that already has a client, a guard unit or a removal journal
            # must not decide what a fixture purge prints.
            text = text.replace("/var/lib/dpkg/info/frivane-client.prerm", tmp + "/client.prerm")
            text = text.replace("/etc/systemd/system/aegis-device-egress-guard.service",
                                tmp + "/guard.service")
            text = text.replace("/var/lib/aegis-auto-uninstall", tmp + "/removal-journal")
            for old, new in replace:
                text = text.replace(old, new.replace("@TMP@", tmp))
            script = Path(tmp) / "aegis-ubuntu-uninstall.sh"
            script.write_text(text)
            module = route.MANUAL.replace("/var/lib/aegis-install/", tmp + "/var/lib/aegis-install/")
            module = module.replace("/var/lib/dpkg/info/frivane-client.prerm", tmp + "/client.prerm")
            module = module.replace("/etc/systemd/system/aegis-device-egress-guard.service",
                                    tmp + "/guard.service")
            module = module.replace("/var/lib/aegis-auto-uninstall", tmp + "/removal-journal")
            for old, new in replace:
                module = module.replace(old, new.replace("@TMP@", tmp))
            library = Path(tmp) / "lib"
            library.mkdir()
            (library / "aegis-ubuntu-manual-purge.sh").write_text(module)
            environ = dict(os.environ, AEGIS_UNINSTALL_SKIP_ROOT_CHECK="1", TMPDIR_T=tmp, **(env or {}))
            done = subprocess.run(["bash", "-c", 'source "$1" verify; ' + call, "x", str(script)],
                                  capture_output=True, text=True, env=environ, cwd=tmp)
            return done.returncode, done.stdout, done.stderr

    PURGE = ("explicit_role_release_deb() { echo deb; }; "
             "package_boot_policy_end() { echo BOOT; return $BOOT_RC; }; "
             "teardown_wide_before_purge() { echo TEARDOWN; }; "
             "stop_client_before_log_cleanup() { :; }; cleanup_auto_runtime_logs() { :; }; "
             "explicit_role_package_handoff() { echo HANDOFF; }; "
             "explicit_role_passive_uninstall() { echo PASSIVE; }; apt-get() { echo APT; }; "
             "purge_manual() { :; }; EXPLICIT_DEVICE_ROLE=$ROLE; purge_via_apt; echo \"rc=$?\"")

    def test_the_boot_policy_ends_before_the_wrappers_guard_recovery(self):
        for role in ("1", "0"):
            with self.subTest(explicit_role=role):
                rc, out, err = self.bash(self.PURGE, {"BOOT_RC": "0", "ROLE": role})
                self.assertIn("BOOT", out, "the boot policy step did not run before the guard "
                              "recovery: " + out + err)
                self.assertLess(out.index("BOOT"), out.index("TEARDOWN"), out)
                self.assertIn("rc=0", out)
                rc, out, err = self.bash(self.PURGE, {"BOOT_RC": "1", "ROLE": role})
                self.assertIn("rc=1", out)
                self.assertNotIn("TEARDOWN", out, "guard recovered after a boot policy refusal")
                self.assertNotIn("HANDOFF", out)

    def boot_step(self, rc, prerm=True, root_prefix=""):
        with tempfile.TemporaryDirectory() as tmp:
            calls, hook = Path(tmp) / "calls", Path(tmp) / "prerm"
            if prerm:  # the generated prerm, as dpkg runs it (its own interpreter line)
                hook.write_text('#!/bin/sh\necho "prerm $*" >> %s\nexit %d\n' % (calls, rc))
                hook.chmod(0o755)
            body = (route.function("say_protection_state") +
                    route.function("package_boot_policy_end").replace(
                        "/var/lib/dpkg/info/frivane-client.prerm", str(hook)))
            done = subprocess.run(["bash", "-c", "ROOT_PREFIX=%s\n%s\npackage_boot_policy_end; "
                                   "echo \"rc=$?\"" % (root_prefix, body)],
                                  capture_output=True, text=True)
            return done.stdout, done.stderr, calls.read_text() if calls.exists() else "", str(hook)

    def test_boot_policy_step_is_the_installed_prerms_own(self):
        out, err, calls, hook = self.boot_step(0)
        self.assertIn("rc=0", out)
        self.assertEqual(calls, "prerm boot-policy-end\n")
        out, err, calls, hook = self.boot_step(1)
        self.assertIn("rc=1", out)
        self.assertIn("the boot policy removal refused", err)
        self.assertIn("nft unavailable", err)
        self.assertIn("treat protection as OFF", err)
        self.assertNotIn("the purge refused", err)
        self.assertNotIn("before the device guard was touched", err)
        for kwargs in ({"prerm": False}, {"root_prefix": "/fake"}):
            out, err, calls, hook = self.boot_step(1, **kwargs)
            self.assertIn("rc=0", out)
            self.assertEqual(calls, "")

    FINISH = ("erase_client_secrets() { :; }; verify_clean() { return 1; }; "
              "nft() { [[ $NFT == fail ]] && return 1; echo \"$NFT\"; }; "
              "GUARD_RECOVERED=$RECOVERED; (finish_purge $PURGE_RC); echo \"rc=$?\"")

    def finish(self, recovered="1", nft="table ip filter", purge_rc="1"):
        return self.bash(self.FINISH, {"RECOVERED": recovered, "NFT": nft, "PURGE_RC": purge_rc})

    def test_refusal_after_the_wrappers_guard_recovery_says_protection_is_off(self):
        for purge_rc, nft in (("1", "table ip filter"), ("4", "table ip filter"), ("1", "fail")):
            with self.subTest(purge_rc=purge_rc, nft=nft):
                rc, out, err = self.finish(nft=nft, purge_rc=purge_rc)
                self.assertIn(OFF, err, "a purge refused after the guard recovery is silent: " + err)
                self.assertIn("traffic is not protected now", err)
        for kwargs in ({"recovered": "0"}, {"nft": "table inet aegis_device_guard"},
                       {"purge_rc": "0"}):
            with self.subTest(**kwargs):
                rc, out, err = self.finish(**kwargs)
                self.assertNotIn(OFF, err)

    def recovery(self, guard_rc):
        helper = "/usr/local/lib/aegis/helpers/aegis-device-egress-guard.sh"
        call = ("mkdir -p $TMPDIR_T/var/lib/aegis-install/client; "
                "echo armed=1 > $TMPDIR_T/var/lib/aegis-install/client/device-guard.conf; "
                "printf '#!/bin/sh\\nexit %d\\n' > $TMPDIR_T/guard; chmod 755 $TMPDIR_T/guard; "
                "stop_foreign_policy_monitor() { :; }; restore_guard_network_manager() { :; }; "
                "verify_network_clean() { :; }; ROOT_PREFIX=; GUARD_RECOVERED=0; EXPLICIT_DEVICE_ROLE=1; "
                "teardown_wide_before_purge; echo \"rc=$? recovered=$GUARD_RECOVERED\"" % guard_rc)
        return self.bash(call, replace=((helper, "@TMP@/guard"),
                                        ("/usr/local/lib/aegis/helpers/aegis-wide-disable.sh",
                                         "@TMP@/absent-wide-disable"),
                                        ("/usr/local/lib/aegis/aegis-wide-disable.sh",
                                         "@TMP@/absent-wide-disable")))

    def test_only_a_completed_guard_recovery_marks_the_purge(self):
        rc, out, err = self.recovery(0)
        self.assertIn("rc=0 recovered=1", out, err)
        rc, out, err = self.recovery(1)
        self.assertIn("rc=1 recovered=0", out, err)
        rc, out, err = self.bash('echo "recovered=$GUARD_RECOVERED"', {"GUARD_RECOVERED": "1"})
        self.assertIn("recovered=0", out, "the marker was inherited: " + out + err)

    # A second purge after one that already recovered the guard and deleted its
    # record and unit. The boot step and the later refusal must name the guard
    # state (on, off, or partly removed) and what to do next. The removal order
    # and the refusal itself stay as they are.
    REPEAT = ("nft() { printf '%s\\n' \"$NFT_TABLE\"; }; "
              "if [[ \"$MAKE_JOURNAL\" == 1 ]]; then mkdir -p \"$TMPDIR_T/removal-journal\"; fi; "
              "if [[ \"$MAKE_RECORD\" == 1 ]]; then mkdir -p \"$TMPDIR_T/var/lib/aegis-install/client\"; "
              "printf 'armed=1\\n' > \"$TMPDIR_T/var/lib/aegis-install/client/device-guard.conf\"; fi; "
              "if [[ \"$MAKE_UNIT\" == 1 ]]; then printf x > \"$TMPDIR_T/guard.service\"; fi; "
              "printf '%s\\n' '#!/bin/sh' 'exit 1' > \"$TMPDIR_T/client.prerm\"; chmod 755 \"$TMPDIR_T/client.prerm\"; "
              "teardown_wide_before_purge() { echo TEARDOWN; }; "
              "stop_client_before_log_cleanup() { echo STOP; }; cleanup_auto_runtime_logs() { :; }; "
              "explicit_role_package_handoff() { echo HANDOFF; }; "
              "explicit_role_release_deb() { echo deb; }; "
              "explicit_role_passive_uninstall() { echo 'ERROR: the package passive removal refused; "
              "the client files are kept' >&2; return 1; }; "
              "purge_manual() { :; }; erase_client_secrets() { :; }; verify_clean() { return 1; }; "
              "ROOT_PREFIX=; EXPLICIT_DEVICE_ROLE=1; GUARD_RECOVERED=0; purge_rc=0; "
              "purge_via_apt || purge_rc=$?; echo \"purge_rc=$purge_rc\"; "
              "(finish_purge \"$purge_rc\"); echo \"rc=$?\"")

    def repeat(self, table="table ip filter", journal="0", record="0", unit="0", boot="real"):
        call = self.REPEAT
        if boot == "ok":
            call = "package_boot_policy_end() { echo BOOT; return 0; }; " + call
        env = {"NFT_TABLE": table, "MAKE_JOURNAL": journal, "MAKE_RECORD": record, "MAKE_UNIT": unit}
        return self.bash(call, env)

    def test_r2a_repeated_purge_after_the_guard_is_gone_says_protection_is_off(self):
        rc, out, err = self.repeat(journal="1", boot="ok")
        self.assertIn("purge_rc=1", out, out + err)
        self.assertIn("rc=1", out, out + err)
        self.assertLess(out.index("BOOT"), out.index("TEARDOWN"), out)
        self.assertIn(OFF, err, "a repeated purge with the guard already gone refuses without saying so: " + err)
        self.assertIn("not protected now", err)
        self.assertIn("run the purge again", err)
        self.assertNotIn("before the device guard was touched", err)
        self.assertNotIn("PARTLY REMOVED", err)

    def test_r2b_repeated_boot_refusal_does_not_claim_the_guard_was_untouched(self):
        rc, out, err = self.repeat(journal="1")
        self.assertIn("purge_rc=1", out, out + err)
        self.assertIn("rc=1", out, out + err)
        self.assertNotIn("TEARDOWN", out, "the guard recovery ran after a boot-policy refusal: " + out)
        self.assertNotIn("STOP", out)
        self.assertNotIn("HANDOFF", out)
        self.assertNotIn("before the device guard was touched", err + out)
        self.assertIn(OFF, err, "a repeated boot refusal still says the guard was not touched: " + err)
        self.assertIn("not protected now", err)
        self.assertIn("run the purge again", err)
        self.assertNotIn("PARTLY REMOVED", err)

    def test_repeated_purge_says_when_the_guard_is_only_partly_removed(self):
        rc, out, err = self.repeat(journal="1", record="1")
        self.assertIn("purge_rc=1", out, out + err)
        self.assertNotIn("TEARDOWN", out, out)
        self.assertNotIn("before the device guard was touched", err + out)
        self.assertNotIn(OFF, err, "a guard record still present is not protection fully off: " + err)
        self.assertIn("PARTLY REMOVED", err)
        self.assertIn("record or unit is still present", err)
        self.assertIn("run the purge again", err)

    def test_repeated_boot_refusal_says_when_protection_is_still_on(self):
        rc, out, err = self.repeat(table="table inet aegis_device_guard", journal="1")
        self.assertIn("purge_rc=1", out, out + err)
        self.assertNotIn("TEARDOWN", out, out)
        self.assertIn("before the device guard was touched", err)
        self.assertIn("AEGIS protection is ON", err)
        self.assertIn("run the purge again", err)
        self.assertNotIn(OFF, err)
        self.assertNotIn("PARTLY REMOVED", err)

    def test_off_names_a_client_that_never_had_a_guard_without_saying_it_was_removed(self):
        """A refusal before any teardown must not say the guard record is already gone."""
        rc, out, err = self.repeat(journal="1", boot="ok")
        self.assertIn("purge_rc=1", out, out + err)
        self.assertIn("no AEGIS egress guard table is armed", err)
        self.assertIn("no guard record or unit is present", err)
        self.assertIn("If an earlier purge recovered the guard", err)
        self.assertNotIn("already gone", err)

    def test_a_legacy_tun_guard_table_is_protection_on(self):
        """The old TUN guard table is armed, the same as the device guard table."""
        rc, out, err = self.repeat(table="table inet aegis_legacy_tun_guard", journal="1")
        self.assertIn("purge_rc=1", out, out + err)
        self.assertNotIn("TEARDOWN", out, out + err)
        self.assertIn("an AEGIS egress guard table is still armed", err)
        self.assertIn("AEGIS protection is ON", err)
        self.assertNotIn(OFF, err)
        self.assertNotIn("PARTLY REMOVED", err)

    def test_finish_purge_does_not_call_an_armed_legacy_table_off(self):
        call = 'printf x > "$TMPDIR_T/client.prerm"; ' + self.FINISH
        rc, out, err = self.bash(call, {"RECOVERED": "0", "NFT": "table inet aegis_legacy_tun_guard",
                                        "PURGE_RC": "1"})
        self.assertIn("rc=1", out, out + err)
        self.assertNotIn(OFF, err, err)
        self.assertNotIn("protection is ON", err)
        self.assertNotIn("PARTLY REMOVED", err)

    def test_finish_purge_says_nothing_while_protection_is_still_armed(self):
        """A later refusal must not reuse the boot-step ON sentence."""
        for table in ("table inet aegis_device_guard", "table inet aegis_legacy_tun_guard"):
            with self.subTest(table=table):
                rc, out, err = self.finish(recovered="0", nft=table, purge_rc="1")
                self.assertIn("rc=1", out, out + err)
                self.assertNotIn("protection is ON", err)
                self.assertNotIn("before the device guard was touched", err)
                self.assertNotIn(OFF, err)
                self.assertNotIn("PARTLY REMOVED", err)

    def test_unreadable_nft_on_a_repeated_run_does_not_claim_the_guard_was_untouched(self):
        call = self.REPEAT.replace(
            "nft() { printf '%s\\n' \"$NFT_TABLE\"; }; ",
            "nft() { return 1; }; ", 1)
        self.assertNotIn("printf", call.split(";", 1)[0])
        rc, out, err = self.bash(call, {"MAKE_JOURNAL": "1", "MAKE_RECORD": "0",
                                        "MAKE_UNIT": "0", "NFT_TABLE": ""})
        self.assertIn("purge_rc=1", out, out + err)
        self.assertNotIn("TEARDOWN", out, out + err)
        self.assertIn("the boot policy removal refused", err)
        self.assertIn("nft unavailable", err)
        self.assertIn("treat protection as OFF", err)
        self.assertNotIn("the purge refused", err)
        self.assertNotIn("before the device guard was touched", err + out)
        self.assertEqual(err.count("nft unavailable"), 1, err)

    UNREADABLE_PURGE = (
        "ERROR: the purge refused, and the AEGIS egress guard state could not be read "
        "(nft unavailable), so treat protection as OFF: keep the device off untrusted networks, "
        "fix the cause above and run the purge again. The client files are kept.")

    def test_finish_purge_with_unreadable_nft_does_not_blame_the_boot_policy(self):
        """A later refusal with nft unavailable is not a boot-policy refusal."""
        later = (
            "nft() { return 1; }; "
            "package_boot_policy_end() { echo BOOT; return 0; }; "
            "teardown_wide_before_purge() { echo TEARDOWN; return 1; }; "
            "stop_client_before_log_cleanup() { echo STOP; }; "
            "cleanup_auto_runtime_logs() { :; }; "
            "explicit_role_package_handoff() { echo HANDOFF; }; "
            "explicit_role_release_deb() { echo deb; }; "
            "explicit_role_passive_uninstall() { echo PASSIVE; }; "
            "apt-get() { echo APT; }; purge_manual() { :; }; "
            "erase_client_secrets() { :; }; verify_clean() { return 1; }; "
            "ROOT_PREFIX=; EXPLICIT_DEVICE_ROLE=0; GUARD_RECOVERED=0; purge_rc=0; "
            "purge_via_apt || purge_rc=$?; echo \"purge_rc=$purge_rc\"; "
            '(finish_purge "$purge_rc"); echo "rc=$?"')
        direct = (
            "nft() { return 1; }; erase_client_secrets() { :; }; verify_clean() { return 1; }; "
            'ROOT_PREFIX=; GUARD_RECOVERED=0; (finish_purge 1); echo "rc=$?"')
        for name, call in (("later-step", later), ("no-guard", direct)):
            with self.subTest(name=name):
                rc, out, err = self.bash(call)
                self.assertIn("rc=1", out, out + err)
                self.assertIn(self.UNREADABLE_PURGE, err, err)
                self.assertNotIn("the boot policy removal refused", err)
                self.assertNotIn("before the device guard was touched", err)
                self.assertEqual(err.count(self.UNREADABLE_PURGE), 1, err)
                if name == "later-step":
                    self.assertLess(out.index("BOOT"), out.index("TEARDOWN"), out)
                    self.assertNotIn("STOP", out)
                    self.assertNotIn("HANDOFF", out)
                    self.assertNotIn("APT", out)

    def test_finish_purge_names_unreadable_nft_when_a_removal_journal_remains(self):
        call = ('mkdir -p "$TMPDIR_T/removal-journal"; nft() { return 1; }; '
                "erase_client_secrets() { :; }; verify_clean() { return 1; }; "
                'ROOT_PREFIX=; GUARD_RECOVERED=0; (finish_purge 1); echo "rc=$?"')
        rc, out, err = self.bash(call)
        self.assertIn("rc=1", out, out + err)
        self.assertIn(self.UNREADABLE_PURGE, err, err)
        self.assertNotIn("the boot policy removal refused", err)
        self.assertNotIn("before the device guard was touched", err)

    def test_a_repeated_off_sentence_is_printed_once(self):
        """The boot step and the purge tail must not both say protection is off."""
        rc, out, err = self.repeat(journal="1")
        self.assertIn("purge_rc=1", out, out + err)
        self.assertEqual(err.count(OFF), 1, err)


if __name__ == "__main__":
    unittest.main()
