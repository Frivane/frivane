"""Passive DEBs must be removable without inventing an active V2 generation."""

import copy
import hashlib
import importlib.util
import inspect
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


journal = load("passive_uninstall_journal_test", ROOT / "scripts/lib/aegis_auto_uninstall_journal.py")
coordinator = load("passive_uninstall_coordinator_test", ROOT / "scripts/lib/aegis_installer_auto_v2.py")


class PassivePackageRemoval(unittest.TestCase):
    def intent(self):
        return {"schema": "aegis_auto_v2_passive_package_removal_v1",
                "package": "aegis-client", "version": "0.3.50-100",
                "payload_sha256": "a" * 64,
                "boot_id": "12345678-1234-1234-1234-123456789abc",
                "nonce": "b" * 32}

    def test_passive_intent_is_distinct_from_active_stop_authority(self):
        value = self.intent()
        journal.validate_passive_intent(value)
        with self.assertRaises(journal.Refused):
            journal.validate_intent(value)
        for key in value:
            missing = value.copy(); del missing[key]
            with self.subTest(missing=key), self.assertRaises(journal.Refused):
                journal.validate_passive_intent(missing)
        for key, bad in (("schema", journal.SCHEMA), ("package", "aegis-server"),
                         ("payload_sha256", "A" * 64), ("nonce", "../escape"),
                         ("version", "bad\nversion"), ("boot_id", "unknown")):
            value = self.intent(); value[key] = bad
            with self.subTest(key=key), self.assertRaises(journal.Refused):
                journal.validate_passive_intent(value)

    def test_unarmed_roster_is_closed_and_keeps_all_twenty_five_units(self):
        files = {"usr/local/bin/" + name: {"sha256": "c" * 64, "mode": 0o755, "retained_mode": 0o555}
                 for name in ("aegis-client", "aegis-debian13")}
        for name in coordinator.FRESH_CLIENT_HELPERS:
            # build-package-root.sh modes: B-14 gateway/TOML helpers are
            # root-only; the non-root client sandbox is 0555.
            gateway = (name.startswith("lib/aegis_gateway_tomli/") or
                       name in ("lib/aegis_toml_loader.py",
                                "lib/aegis-client-gateway-slice.conf") or
                       (name.startswith("lib/aegis_gateway_") and name.endswith(".py")))
            files["usr/local/lib/aegis/helpers/" + name] = {
                "sha256": "c" * 64,
                "mode": 0o555 if name == "lib/aegis_gateway_client_sandbox.py" else
                        0o500 if gateway or name.startswith("lib/aegis_auto_") or name in (
                    "lib/aegis_installer_auto_v2.py", "lib/aegis_initrd_policy.py",
                    "lib/aegis_initrd_classic.py", "lib/aegis_initrd_classic_editions.json",
                    "lib/aegis-auto-terminal-hook") else 0o755,
                "retained_mode": 0o444}
        for name in coordinator.FRESH_CLIENT_UNITS:
            files["etc/systemd/system/" + name] = {
                "sha256": "c" * 64, "mode": 0o644, "retained_mode": 0o444}
        payload = {"files": files, "install_sha256": "d" * 64, "package_version": "0.3.50-100"}
        coordinator._passive_removal_payload(payload)
        self.assertEqual(len(coordinator.FRESH_CLIENT_UNITS), 26)
        for leaf in ("lib/aegis_initrd_classic.py", "lib/aegis-auto-terminal-hook"):
            self.assertEqual(files["usr/local/lib/aegis/helpers/" + leaf]["mode"], 0o500)
        for key in ("etc/systemd/system/aegis-auto-guardian.service", "usr/local/bin/aegis-debian13",
                    "usr/local/lib/aegis/helpers/lib/aegis_auto_guardian.py"):
            bad = copy.deepcopy(payload); del bad["files"][key]
            with self.subTest(missing=key), self.assertRaises(coordinator.Refused):
                coordinator._passive_removal_payload(bad)
        bad = copy.deepcopy(payload)
        bad["files"]["etc/systemd/system/foreign.service"] = next(iter(files.values()))
        with self.assertRaises(coordinator.Refused):
            coordinator._passive_removal_payload(bad)
        for leaf, wrong in (("lib/aegis_gateway_enroll.py", 0o755),
                            ("lib/aegis_gateway_client_sandbox.py", 0o500),
                            ("lib/aegis_gateway_tomli/LICENSE", 0o755)):
            bad = copy.deepcopy(payload)
            bad["files"]["usr/local/lib/aegis/helpers/" + leaf]["mode"] = wrong
            with self.subTest(leaf=leaf), self.assertRaises(coordinator.Refused):
                coordinator._passive_removal_payload(bad)

    def test_partial_passive_journal_blocks_normal_python_mutators(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); (root / "intent.json").write_bytes(journal.canonical(self.intent()))
            (root / "intent.json").chmod(0o600)
            with mock.patch.object(coordinator, "uninstall_journal", journal), \
                 mock.patch.object(journal, "directory", side_effect=lambda: os.open(root, os.O_RDONLY)), \
                 mock.patch.object(journal, "leaf", wraps=lambda fd, name, **kw: (
                     root / name).read_bytes()), \
                 mock.patch.object(coordinator.Path, "exists", return_value=True):
                self.assertTrue(coordinator.uninstall_intent_present())

    def test_cut_after_mkdir_also_blocks_python_mutators(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with mock.patch.object(coordinator, "uninstall_journal", journal), \
                 mock.patch.object(journal, "directory", side_effect=lambda: os.open(root, os.O_RDONLY)), \
                 mock.patch.object(coordinator.Path, "exists", return_value=True):
                self.assertTrue(coordinator.uninstall_intent_present())

    def test_every_durable_owner_refuses_before_live_probes(self):
        owners = (*coordinator.UNINSTALL_OWNERS[:5], "/var/lib/aegis-install/client",
                  "/var/lib/aegis-install/auto-client",
                  "/etc/systemd/system/aegis-device-egress-guard.service",
                  "/etc/systemd/system/aegis-client.service")
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            for index, owner in enumerate(owners):
                for broken_link in (False, True):
                    root = base / f"owner-{index}-link-{int(broken_link)}"
                    selected = root / owner.lstrip("/")
                    selected.parent.mkdir(parents=True, exist_ok=True)
                    if broken_link:
                        selected.symlink_to(root / "absent-target")
                    else:
                        selected.write_bytes(b"retained ownership")
                    with self.subTest(owner=owner, broken_link=broken_link), \
                         mock.patch.object(coordinator, "uninstall_journal", journal), \
                         mock.patch.object(coordinator, "Path", side_effect=lambda p: root / str(p).lstrip("/")), \
                         mock.patch.object(coordinator, "call_output") as live:
                        with self.assertRaises(coordinator.Refused):
                            coordinator._passive_removal_no_owner()
                        live.assert_not_called()
                    selected.unlink()

    def test_slice_readback_uses_systemd_slice_schema(self):
        # systemd 255: a slice has no MainPID/ControlPID/NFileDescriptorStore
        # and a file-less slice still reports LoadState=loaded (implicit).
        requested = []
        def output(argv, **_kwargs):
            requested.extend(argv)
            return (b"Id=aegisgateway.slice\nLoadState=loaded\nActiveState=inactive\n"
                    b"SubState=dead\nControlGroup=\nNeedDaemonReload=no\nFragmentPath=\n")
        with mock.patch.object(coordinator, "call_output", side_effect=output):
            facts = coordinator._uninstall_unit_stopped("aegisgateway.slice")
        for name in ("MainPID", "ControlPID", "NFileDescriptorStore"):
            self.assertNotIn(name, requested)
        self.assertTrue(coordinator._uninstall_unit_removed("aegisgateway.slice", facts))
        self.assertFalse(coordinator._uninstall_unit_removed(
            "aegisgateway.slice", dict(facts, FragmentPath="/etc/systemd/system/aegisgateway.slice")))
        self.assertFalse(coordinator._uninstall_unit_removed(
            "aegis-auto-gateway-authority.service", dict(facts, Id="aegis-auto-gateway-authority.service")))
        with mock.patch.object(coordinator, "call_output", side_effect=lambda *a, **k:
                               output(*a, **k).replace(b"ControlGroup=\n",
                                                       b"ControlGroup=/aegisgateway.slice\n")), \
             self.assertRaises(coordinator.Refused):
            coordinator._uninstall_unit_stopped("aegisgateway.slice")

    def test_all_packaged_actors_require_dead_zero_pid_and_expected_fragment(self):
        # Templates have no PID 1 unit; test_auto_passive_uninstall_templates
        # covers their lookup and instance proof.
        names = (*(name for name in coordinator.FRESH_CLIENT_UNITS
                   if name not in coordinator.TEMPLATE_UNITS), "aegis-client.service",
                 "aegis-device-egress-guard.service")
        def facts(name):
            absent = name == "aegis-device-egress-guard.service"
            result = {"Id": name, "LoadState": "not-found" if absent else "loaded",
                      "ActiveState": "inactive", "SubState": "dead",
                      "NeedDaemonReload": "no", "FragmentPath": "" if absent else (
                          "/usr/lib/systemd/system/" if name == "aegis-client.service" else
                          "/etc/systemd/system/") + name}
            if name.endswith(".slice"):
                # systemd's slice schema: a cgroup, no process or FD-store facts.
                result.update(ControlGroup="")
            elif not name.endswith(".timer"):
                result.update(MainPID="0", ControlPID="0", ControlGroup="", NFileDescriptorStore="0")
            return result
        def state(n, **kw):
            self.assertIn(n, names)
            return facts(n)
        templates = mock.patch.object(coordinator, "_template_unit_state", return_value="loaded")
        instances = mock.patch.object(coordinator, "_uninstall_terminal_instances_stopped")
        with templates, instances, \
             mock.patch.object(coordinator, "_uninstall_unit_state", side_effect=state):
            coordinator._passive_removal_actors()
        for name in names:
            for change in ({"ActiveState": "active", "SubState": "running"},
                           {"FragmentPath": "/etc/systemd/system/foreign.service"},
                           *([] if name.endswith(".timer") else
                             [{"ControlGroup": "/aegisgateway.slice"}] if name.endswith(".slice") else [
                               {"MainPID": "42"}, {"ControlPID": "42"},
                               {"ControlGroup": "/system.slice/leftover"},
                               {"NFileDescriptorStore": "1"}])):
                def observed(n, **kw):
                    row = facts(n)
                    if n == name:
                        row.update(change)
                    return row
                with self.subTest(unit=name, change=change), templates, instances, \
                     mock.patch.object(coordinator, "_uninstall_unit_state", side_effect=observed), \
                     self.assertRaises(coordinator.Refused):
                    coordinator._passive_removal_actors()

    def test_same_bytes_replaced_inode_refuses_final_payload_recheck(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "unit"; path.write_bytes(b"exact payload")
            fd = os.open(path, os.O_RDONLY)
            payload = {"files": {"fixed/unit": {"mode": 0o600}}}
            held = [(fd, "/fixed/unit", hashlib.sha256(path.read_bytes()).hexdigest())]
            try:
                with mock.patch.object(coordinator, "held_root_file", side_effect=lambda *a: os.open(path, os.O_RDONLY)):
                    coordinator._passive_removal_recheck_held(held, payload)
                    replacement = Path(temporary) / "replacement"
                    replacement.write_bytes(path.read_bytes()); replacement.replace(path)
                    with self.assertRaises(coordinator.Refused):
                        coordinator._passive_removal_recheck_held(held, payload)
            finally:
                os.close(fd)

    def test_purge_remove_hook_keeps_the_journal_and_remove_archives_it(self):
        # dpkg --purge calls postrm with action remove, then action purge.
        # Archiving on that first call drops the journal before the sweep.
        with tempfile.TemporaryDirectory() as temporary:
            journal_dir = Path(temporary)
            os.chmod(journal_dir, 0o700)
            fd = os.open(journal_dir, os.O_RDONLY | os.O_DIRECTORY)
            try:
                self.assertTrue(coordinator._passive_postrm_archives_journal(
                    "remove", "deinstall ok half-installed", fd))
                self.assertTrue(coordinator._passive_postrm_archives_journal(
                    "purge", "purge ok config-files", fd))
                self.assertFalse(coordinator._passive_postrm_archives_journal(
                    "remove", "purge ok half-installed", fd))
                marker = journal_dir / "purge-residue-intent.json"
                marker.write_text("{}\n")
                os.chmod(marker, 0o600)
                self.assertFalse(coordinator._passive_postrm_archives_journal(
                    "purge", "purge ok config-files", fd))
                self.assertFalse(coordinator._passive_postrm_archives_journal(
                    "remove", "deinstall ok half-installed", fd))
            finally:
                os.close(fd)

    def test_plain_purge_archives_barrier_so_next_preinst_can_proceed(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            live = root / "aegis-auto-uninstall"
            live.mkdir(mode=0o700)
            payload = {"files": {}, "install_sha256": "d" * 64, "package_version": "0.3.50-100"}
            intent = self.intent()
            def mapped(path):
                return root / Path(path).name
            def rename(fd, old, new):
                os.rename(old, new, src_dir_fd=fd, dst_dir_fd=fd)
            with mock.patch.object(coordinator.sys, "platform", "linux"), \
                 mock.patch.object(coordinator.os, "geteuid", return_value=0), \
                 mock.patch.object(coordinator, "Path", side_effect=mapped), \
                 mock.patch.object(coordinator, "uninstall_journal", journal), \
                 mock.patch.object(coordinator, "_passive_removal_payload", return_value="a" * 64), \
                 mock.patch.object(coordinator, "_passive_removal_journal_kind", return_value="passive"), \
                 mock.patch.object(coordinator, "_open_original_lock", side_effect=lambda *a, **k: os.open(root, os.O_RDONLY)), \
                 mock.patch.object(coordinator, "directory", side_effect=lambda *a: os.open(root, os.O_RDONLY)), \
                 mock.patch.object(journal, "directory", side_effect=lambda: os.open(live, os.O_RDONLY)), \
                 mock.patch.object(journal, "passive_intent", return_value=intent), \
                 mock.patch.object(journal, "leaf", return_value=journal.canonical(payload)), \
                 mock.patch.object(journal, "verify_generic_backup"), \
                 mock.patch.object(journal, "publish"), \
                 mock.patch.object(journal, "rename_noreplace", side_effect=rename), \
                 mock.patch.object(coordinator, "_passive_removal_no_owner"), \
                 mock.patch.object(coordinator, "_passive_removed_payload"), \
                 mock.patch.object(coordinator, "_passive_removal_actors"), \
                 mock.patch.object(coordinator, "_scrub_completed_secret_copies"), \
                 mock.patch.object(coordinator, "call_output", side_effect=lambda argv, **k:
                                   b"purge ok config-files\n0.3.50-100\n" if "dpkg-query" in argv[0] else b""):
                result = coordinator.passive_package_postrm(payload, "purge")
            self.assertEqual(result["state"], "passive-package-removed")
            self.assertFalse(live.exists())
            self.assertTrue((root / result["retained"]).is_dir())


class PackageRemovalPrepare(unittest.TestCase):
    """dpkg remove must run the closed-first teardown, and a refusal must not open the network."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.calls = []
        self.recovered = False
        state = self.root / "var/lib/aegis-install/client/device-guard.conf"
        state.parent.mkdir(parents=True)
        state.write_text("armed=1\n")
        helper = self.root / "usr/local/lib/aegis/helpers/aegis-device-egress-guard.sh"
        helper.parent.mkdir(parents=True)
        helper.write_text("#!/bin/sh\n")
        helper.chmod(0o755)
        handoff = helper.with_name("aegis-ubuntu-uninstall.sh")
        handoff.write_text("#!/bin/sh\n")
        handoff.chmod(0o755)
        key = self.root / "var/lib/aegis-identity/client/device.key"
        key.parent.mkdir(parents=True)
        key.write_bytes(b"secret-key")

    def tearDown(self):
        self.temporary.cleanup()

    def mapped(self, path):
        text = str(path)
        if text.startswith(str(self.root) + "/"):
            return Path(text)
        return self.root / text.lstrip("/") if text.startswith("/") else self.root / text

    def output(self, argv, **_kwargs):
        self.calls.append(tuple(argv))
        if argv[:3] == ["/usr/sbin/nft", "delete", "table"]:
            raise AssertionError("nft delete before a successful guard recovery")
        if argv[:3] == ["/usr/bin/systemctl", "stop", "aegis-client.service"] or (
                argv[:3] == ["/usr/bin/systemctl", "disable", "--now"] and
                "aegis-client.service" in argv):
            raise AssertionError("client stopped outside the guard helper")
        if argv[:4] == ["/usr/sbin/nft", "list", "tables"]:
            if self.recovered:
                return b""
            return b"table inet aegis_device_guard\n"
        if argv[:5] == ["/usr/bin/systemctl", "show",
                        "aegis-foreign-policy-monitor.service", "-p", "ActiveState"]:
            return b"inactive\n"
        if argv[-1] == "package-handoff-preflight":
            return b"preflight ok\n"
        if list(argv[-2:]) == ["recover", "removal"]:
            self.recovered = True
            state = self.mapped("/var/lib/aegis-install/client/device-guard.conf")
            state.write_text("armed=0\n")
            return b"device guard: explicit recovery restored native egress\n"
        if argv[-1] == "package-handoff":
            if not self.recovered:
                raise AssertionError("package handoff before guard recovery")
            return b"handoff=passive-package\n"
        if argv[-1] == "block":
            return b"device guard: block installed\n"
        raise AssertionError(argv)

    def run_prepare(self, output=None, **extra):
        patches = [
            mock.patch.object(coordinator.sys, "platform", "linux"),
            mock.patch.object(coordinator.os, "geteuid", return_value=0),
            mock.patch.object(coordinator, "_passive_removal_journal_kind", return_value=None),
            mock.patch.object(coordinator, "Path", side_effect=self.mapped),
            mock.patch.object(coordinator, "call_output", side_effect=output or self.output),
            mock.patch.object(coordinator, "_root_owned_dir", return_value=None),
            mock.patch.object(coordinator, "bounded_root_bytes", side_effect=lambda p, *a:
                              self.mapped(p).read_bytes()),
        ]
        if hasattr(coordinator, "_FAIL_CLOSED_MOUNT_TABLE"):
            # CHG-2026-11-14-32: the install-state retirement reads a mount
            # table; this fixture root has no mounts.
            table = self.root / "mountinfo"
            table.write_text("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
            patches.append(mock.patch.object(coordinator, "_FAIL_CLOSED_MOUNT_TABLE", str(table)))
            # The fixture belongs to the test user: run the real removal with
            # the real euid, not the harness's root euid.
            real_remove, real_geteuid = coordinator._fail_closed_remove, os.geteuid

            def remove(root, relative, table=None):
                with mock.patch.object(coordinator.os, "geteuid", real_geteuid):
                    return real_remove(root, relative, table)
            patches.append(mock.patch.object(coordinator, "_fail_closed_remove", remove))
        if hasattr(coordinator, "_save_explicit_guard_ownership"):
            patches.extend((mock.patch.object(coordinator, "_save_explicit_guard_ownership",
                                              side_effect=lambda: (self._guard().read_bytes(), {})),
                            mock.patch.object(coordinator, "_restore_explicit_guard_ownership", return_value=False)))
        for key, value in extra.items():
            patches.append(mock.patch.object(coordinator, key, value))
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        return coordinator.prepare_package_removal()

    def test_prerm_prepares_before_passive_admission(self):
        source = (ROOT / "scripts/build-split-deb-packages.sh").read_text()
        body = source[source.index("<<'PY_REMOVAL'"):source.index("\nPY_REMOVAL\n")]
        self.assertLess(body.index("prepare_package_removal(final_step="),
                        body.index("passive_package_prerm(EXPECTED)"))
        self.assertIn("AEGIS removal refused:", body)

    def test_automatic_owner_refuses_before_any_command(self):
        control = self.root / "var/lib/aegis-auto/control"
        control.parent.mkdir(parents=True)
        control.write_text("owner")
        with self.assertRaisesRegex(coordinator.Refused, "network was not opened"):
            self.run_prepare()
        self.assertEqual(self.calls, [])
        self.assertTrue((self.root / "var/lib/aegis-identity/client/device.key").is_file())
        self.assertEqual((self.root / "var/lib/aegis-install/client/device-guard.conf").read_text(),
                         "armed=1\n")

    def test_guard_recovery_failure_does_not_open_the_network(self):
        def output(argv, **_kwargs):
            self.calls.append(tuple(argv))
            if argv[-1] == "package-handoff-preflight":
                return b"preflight ok\n"
            if list(argv[-2:]) == ["recover", "removal"]:
                raise coordinator.Refused()
            if argv[:4] == ["/usr/sbin/nft", "list", "tables"]:
                return b"table inet aegis_device_guard\n"
            if argv[:2] == ["/usr/bin/systemctl", "show"]:
                return b"inactive\n"
            raise AssertionError(argv)
        with self.assertRaisesRegex(coordinator.Refused, "network was not opened"):
            self.run_prepare(output=output)
        self.assertTrue(any(list(item[-2:]) == ["recover", "removal"] for item in self.calls))
        self.assertFalse(any(item[:3] == ("/usr/sbin/nft", "delete", "table") for item in self.calls))
        self.assertFalse(any("aegis-client.service" in item for item in self.calls))
        self.assertEqual((self.root / "var/lib/aegis-install/client/device-guard.conf").read_text(),
                         "armed=1\n")
        self.assertTrue((self.root / "var/lib/aegis-identity/client/device.key").is_file())

    def test_failsafe_refuses_before_guard_recovery(self):
        def output(argv, **_kwargs):
            self.calls.append(tuple(argv))
            if argv[:4] == ["/usr/sbin/nft", "list", "tables"]:
                return b"table inet aegis_b14_failsafe\n"
            raise AssertionError(argv)
        with self.assertRaisesRegex(coordinator.Refused, "failsafe"):
            self.run_prepare(output=output)
        self.assertFalse(any("recover" in item for item in self.calls))
        self.assertTrue((self.root / "var/lib/aegis-identity/client/device.key").is_file())

    def test_successful_prepare_recovers_the_guard_and_keeps_the_key(self):
        result = self.run_prepare()
        self.assertEqual(result["state"], "package-removal-prepared")
        preflight_at = next(index for index, item in enumerate(self.calls)
                            if item[-1] == "package-handoff-preflight")
        recover_at = next(index for index, item in enumerate(self.calls)
                          if list(item[-2:]) == ["recover", "removal"])
        handoff_at = next(index for index, item in enumerate(self.calls)
                          if item[-1] == "package-handoff")
        self.assertLess(preflight_at, recover_at)
        self.assertGreater(handoff_at, recover_at)
        for item in self.calls[:recover_at]:
            self.assertNotIn("aegis-client.service", item)
            self.assertNotEqual(item[:3], ("/usr/sbin/nft", "delete", "table"))
        self.assertFalse((self.root / "var/lib/aegis-install/client").exists())
        self.assertEqual((self.root / "var/lib/aegis-identity/client/device.key").read_bytes(),
                         b"secret-key")

    def _guard(self):
        return self.root / "var/lib/aegis-install/client/device-guard.conf"

    def _key(self):
        return self.root / "var/lib/aegis-identity/client/device.key"

    def test_preflight_failure_does_not_disarm_the_guard(self):
        def output(argv, **_kwargs):
            self.calls.append(tuple(argv))
            if argv[-1] == "package-handoff-preflight":
                raise coordinator.Refused("no package units")
            if argv[:4] == ["/usr/sbin/nft", "list", "tables"]:
                return b"table inet aegis_device_guard\n"
            raise AssertionError(argv)
        with self.assertRaisesRegex(coordinator.Refused, "network was not opened"):
            self.run_prepare(output=output)
        self.assertFalse(any("recover" in item for item in self.calls))
        self.assertEqual(self._guard().read_text(), "armed=1\n")
        self.assertEqual(self._key().read_bytes(), b"secret-key")

    def _rearm_output(self, *, fail_at, activating=False, drop_state=False, block_fails=False):
        def output(argv, **_kwargs):
            self.calls.append(tuple(argv))
            if argv[-1] == "package-handoff-preflight":
                return b"preflight ok\n"
            if argv[:5] == ["/usr/bin/systemctl", "show",
                            "aegis-foreign-policy-monitor.service", "-p", "ActiveState"]:
                return b"activating\n" if activating else b"inactive\n"
            if argv[:5] == ["/usr/bin/systemctl", "show",
                            "aegis-foreign-policy-monitor.service", "-p", "TimeoutStopUSec"]:
                self.assertEqual(_kwargs["timeout"], 5)
                return b"TimeoutStopUSec=2min 40s\n"
            if argv[:3] == ["/usr/bin/systemctl", "stop", "aegis-foreign-policy-monitor.service"]:
                self.assertEqual(_kwargs["timeout"], 170)
                return b""
            if list(argv[-2:]) == ["recover", "removal"]:
                self.recovered = True
                self._guard().write_text("armed=0\n")
                return b"recovered\n"
            if argv[-1] == "package-handoff":
                if drop_state:
                    self._guard().unlink()
                if fail_at == "handoff":
                    raise coordinator.Refused(
                        "AEGIS removal refused: package handoff failed. "
                        "Native egress was restored and the device key was kept.")
                return b"handoff=passive-package\n"
            if argv[-1] in ("uninstall", "package-remove"):
                raise coordinator.Refused("enrollment teardown failed")
            if argv[-1] == "block":
                if block_fails:
                    raise coordinator.Refused("block failed")
                self.blocked = True
                return b"blocked\n"
            if argv[0] == "/usr/sbin/nft" and argv[1].startswith("add table inet aegis_device_guard {"):
                self.runtime_failsafe = True
                return b""
            if argv[:4] == ["/usr/sbin/nft", "list", "tables"]:
                if getattr(self, "blocked", False):
                    return b"table inet aegis_device_guard\n"
                if fail_at == "retire" and any(item[-1] == "package-handoff" for item in self.calls):
                    return b"table inet aegis_b14_gateway\n"
                if self.recovered:
                    return b""
                return b"table inet aegis_device_guard\n"
            raise AssertionError(argv)
        return output

    def test_handoff_failure_arms_the_guard_again(self):
        with self.assertRaisesRegex(coordinator.Refused, "armed again") as caught:
            self.run_prepare(output=self._rearm_output(fail_at="handoff", drop_state=True))
        self.assertNotIn("network was not opened", str(caught.exception))
        self.assertIn("for this boot only", str(caught.exception))
        self.assertEqual(self._guard().read_text(), "armed=1\n")
        self.assertEqual(self._key().read_bytes(), b"secret-key")
        self.assertTrue(any(item[-1] == "block" for item in self.calls))
        recover_at = next(index for index, item in enumerate(self.calls) if list(item[-2:]) == ["recover", "removal"])
        block_at = next(index for index, item in enumerate(self.calls) if item[-1] == "block")
        self.assertLess(recover_at, block_at)

    def test_block_failure_says_rearm_failed_and_leaves_the_guard_disarmed(self):
        with self.assertRaisesRegex(coordinator.Refused, "re-arming the device guard failed") as caught:
            self.run_prepare(output=self._rearm_output(fail_at="handoff", block_fails=True))
        self.assertNotIn("network was not opened", str(caught.exception))
        self.assertEqual(self._guard().read_text(), "armed=0\n")
        self.assertEqual(self._key().read_bytes(), b"secret-key")
        self.assertTrue(self.runtime_failsafe)
        self.assertIn("blocking and boot ownership are unproved", str(caught.exception))

    def test_a_later_table_refuses_and_arms_the_guard_again(self):
        with self.assertRaisesRegex(coordinator.Refused, "armed again"):
            self.run_prepare(output=self._rearm_output(fail_at="retire"))
        self.assertEqual(self._guard().read_text(), "armed=1\n")
        self.assertTrue((self.root / "var/lib/aegis-install/client").is_dir())

    def test_enrollment_failure_after_recovery_arms_the_guard_again(self):
        journal = self.root / "var/lib/aegis-install/client/gateway-enrollment.json"
        journal.write_text("{}\n")
        helper = self.root / "usr/local/lib/aegis/helpers/lib/aegis_gateway_enroll.py"
        helper.parent.mkdir(parents=True)
        helper.write_text("# helper\n")
        with self.assertRaisesRegex(coordinator.Refused, "armed again") as caught:
            self.run_prepare(output=self._rearm_output(fail_at="enroll"))
        self.assertNotIn("network was not opened", str(caught.exception))
        self.assertIn("enrollment teardown failed", str(caught.exception))
        self.assertEqual(self._guard().read_text(), "armed=1\n")
        self.assertEqual(self._key().read_bytes(), b"secret-key")

    def test_activating_monitor_is_stopped_before_recovery(self):
        self.run_prepare(output=self._rearm_output(fail_at=None, activating=True))
        stop_at = next(index for index, item in enumerate(self.calls)
                       if item[:3] == ("/usr/bin/systemctl", "stop",
                                       "aegis-foreign-policy-monitor.service"))
        recover_at = next(index for index, item in enumerate(self.calls) if list(item[-2:]) == ["recover", "removal"])
        timer_at = next(index for index, item in enumerate(self.calls)
                        if "TimeoutStopUSec" in item)
        self.assertLess(timer_at, stop_at)
        self.assertLess(stop_at, recover_at)

    def test_a_missing_live_key_is_restored_from_the_single_archive(self):
        live = self._key().parent
        archive = (self.root / "var/lib/aegis-gateway-recovery" /
                   ("gateway-enrollment.failed." + "ab" * 12) / "client")
        archive.parent.mkdir(parents=True)
        (archive.parent / "package-remove-identity.json").write_text(json.dumps({
            "schema": "aegis_package_remove_identity_v1", "nonce": "ab" * 12}))
        live.rename(archive)
        result = self.run_prepare()
        self.assertEqual(result["state"], "package-removal-prepared")
        self.assertEqual(self._key().read_bytes(), b"secret-key")
        self.assertFalse(archive.exists())

    def test_two_archives_refuse_before_the_guard_disarms(self):
        live = self._key().parent
        for nonce in ("ab" * 12, "cd" * 12):
            archive = (self.root / "var/lib/aegis-gateway-recovery" /
                       ("gateway-enrollment.failed." + nonce) / "client")
            archive.parent.mkdir(parents=True)
            (archive.parent / "package-remove-identity.json").write_text(json.dumps({
                "schema": "aegis_package_remove_identity_v1", "nonce": nonce}))
            if nonce.startswith("ab"):
                live.rename(archive)
            else:
                archive.mkdir()
                (archive / "device.key").write_bytes(b"other-key")
        with self.assertRaisesRegex(coordinator.Refused, "more than one enrollment archive"):
            self.run_prepare()
        self.assertEqual(self.calls, [])
        self.assertEqual(self._guard().read_text(), "armed=1\n")
        self.assertFalse(self._key().exists())

    def test_aborted_enrollment_archive_is_never_restored(self):
        archive = (self.root / "var/lib/aegis-gateway-recovery" /
                   ("gateway-enrollment.failed." + "ab" * 12) / "client")
        archive.parent.mkdir(parents=True)
        self._key().parent.rename(archive)
        self.run_prepare()
        self.assertFalse(self._key().exists())
        self.assertEqual((archive / "device.key").read_bytes(), b"secret-key")

    def test_unsafe_archived_identity_refuses_without_moving_key(self):
        archive = (self.root / "var/lib/aegis-gateway-recovery" /
                   ("gateway-enrollment.failed." + "ab" * 12) / "client")
        archive.parent.mkdir(parents=True)
        self._key().parent.rename(archive)
        marker = archive.parent / "package-remove-identity.json"
        marker.write_text(json.dumps({"schema": "aegis_package_remove_identity_v1", "nonce": "ab" * 12}))
        real_lstat = Path.lstat
        for mode, uid in ((0o777, 0), (0o700, 1000)):
            archive.chmod(mode)
            def simulated_root(path):
                info = list(real_lstat(path)); info[4] = info[5] = 0
                if path == archive:
                    info[4] = uid
                return os.stat_result(info)
            with self.subTest(mode=mode, uid=uid), \
                 mock.patch.object(coordinator, "Path", side_effect=self.mapped), \
                 mock.patch.object(Path, "lstat", autospec=True, side_effect=simulated_root), \
                 mock.patch.object(coordinator, "bounded_root_bytes", return_value=marker.read_bytes()):
                with self.assertRaisesRegex(coordinator.Refused, "root-owned directory"):
                    coordinator._restore_archived_identity()
            self.assertFalse(self._key().exists())
            self.assertEqual((archive / "device.key").read_bytes(), b"secret-key")

    def test_failed_remove_restores_boot_ownership_before_simulated_reboot(self):
        self.check_restored_boot_ownership("handoff")

    def test_archive_failure_restores_all_dropins_after_successful_handoff(self):
        self.check_restored_boot_ownership("enroll")

    def test_retire_failure_restores_all_dropins_after_successful_handoff(self):
        self.check_restored_boot_ownership("retire")

    def check_restored_boot_ownership(self, fail_at):
        state = self._guard()
        state.write_text("armed=1\nmanager=systemd-networkd.service\n")
        names = ["aegis-device-egress-guard.service", "aegis-foreign-policy-monitor.service",
                 "aegis-auto-clean-shutdown.service", "aegis-device-dhcp-refresh.service",
                 "aegis-device-dhcp-refresh.timer", "aegis-client.service",
                 "aegis-client.service.d/30-device-egress-guard.conf",
                 "aegis-wide-tun-firewall.service",
                 "aegis-wide-tun-firewall.service.d/20-ipv6.conf",
                 "aegis-client.service.d/unused.service",
                 "systemd-networkd.service.d/30-aegis-device-guard.conf"]
        names += ["aegis-client.service.d/" + name + ".conf" for name in (
            "10-dedicated-uid", "20-ipv6-tun", "25-relay-geneva-profile",
            "28-wide-cgroup-rebind", "29-legacy-tun-guard", "40-gateway-slice",
            "41-gateway-config", "99-local-policy")]
        if fail_at == "enroll":
            self._guard().with_name("gateway-enrollment.json").write_text("{}\n")
            helper = self.mapped(coordinator.ENROLL_HELPER)
            helper.parent.mkdir(parents=True, exist_ok=True)
            helper.write_text("# helper\n")
        expected = {}
        for name in names:
            path = self.mapped("/etc/systemd/system/" + name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(("ownership " + name).encode())
            path.chmod(0o644)
            expected[path] = path.read_bytes()
        enabled = set()
        base_output = self._rearm_output(fail_at=fail_at)
        def output(argv, **kwargs):
            if argv[-1] == "package-handoff":
                for path in expected:
                    path.unlink()
            if argv[:2] == ["/usr/bin/systemctl", "daemon-reload"]:
                self.assertTrue(self.blocked, "kernel block must precede unit restoration")
                return b""
            if argv[:2] == ["/usr/bin/systemctl", "enable"]:
                enabled.update(argv[2:])
                return b""
            if argv[:2] == ["/usr/bin/systemctl", "is-enabled"]:
                return b"enabled\n" if argv[2] in enabled else b"disabled\n"
            return base_output(argv, **kwargs)
        real_fstat = os.fstat
        def root_fstat(fd):
            info = list(real_fstat(fd)); info[4] = info[5] = 0
            return os.stat_result(info)
        ownership_hooks = {}
        if hasattr(coordinator, "_save_explicit_guard_ownership"):
            ownership_hooks = {"_save_explicit_guard_ownership": coordinator._save_explicit_guard_ownership,
                               "_restore_explicit_guard_ownership": coordinator._restore_explicit_guard_ownership}
        with mock.patch.object(coordinator, "directory", side_effect=lambda p:
                               os.open(p, os.O_RDONLY | os.O_DIRECTORY)), \
             mock.patch.object(coordinator.os, "fstat", side_effect=root_fstat):
            with self.assertRaises(coordinator.Refused) as caught:
                self.run_prepare(output=output, **ownership_hooks)
        for path, data in expected.items():
            self.assertTrue(path.exists(), str(path))
            self.assertEqual(path.read_bytes(), data)
        self.assertIn("including boot ownership", str(caught.exception))
        self.assertIn("aegis-wide-tun-firewall.service", enabled)
        self.assertNotIn("unused.service", enabled)
        # Volatile nft state is lost at reboot; the restored enabled boot guard
        # sees armed=1 and reinstalls the block before the network manager.
        self.blocked = False
        if ("aegis-device-egress-guard.service" in enabled and
                "armed=1" in state.read_text().splitlines()):
            output(["/bin/bash", str(self.mapped(coordinator.GUARD_HELPER)), "block"])
        self.assertTrue(self.blocked)



class LegacyWidePackageRemoval(unittest.TestCase):
    """F20 stage 3 (D3): an installer-activated legacy full-wide-tun client
    (root or --client-privsep) on the DEB had no supported removal. Stage 2:
    apt remove deleted /var/lib/aegis-install/client, including the armed
    legacy TUN guard's state, then refused in passive_owner; the uninstaller
    and purge-installed refused the same way; the guard could no longer be
    released."""

    GUARD = "var/lib/aegis-install/client/legacy-tun-guard.conf"
    ARMED = "schema=aegis_legacy_tun_guard_v1\narmed=1\nservice=aegis-client.service\n"
    RELEASED = "schema=aegis_legacy_tun_guard_v1\narmed=0\nservice=aegis-client.service\n"
    ACTIVATION = ("etc/systemd/system/aegis-legacy-tun-guard.service",
                  "etc/systemd/system/aegis-client-capture.service",
                  "etc/systemd/system/aegis-client.service.d/15-capture-privsep.conf",
                  "etc/systemd/system/aegis-client.service.d/29-legacy-tun-guard.conf",
                  "etc/systemd/system/aegis-client.service")

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.calls = []
        self.disconnected = False
        self.disconnect_fails = False
        for name in ("usr/local/lib/aegis/helpers/aegis-device-egress-guard.sh",
                     "usr/local/lib/aegis/helpers/aegis-ubuntu-uninstall.sh",
                     "usr/local/lib/aegis/helpers/aegis-wide-disable.sh"):
            helper = self.root / name
            helper.parent.mkdir(parents=True, exist_ok=True)
            helper.write_text("#!/bin/sh\n")
            helper.chmod(0o755)
        self.install(armed=True)

    def tearDown(self):
        self.temporary.cleanup()

    def install(self, armed):
        guard = self.root / self.GUARD
        guard.parent.mkdir(parents=True, exist_ok=True)
        guard.write_text(self.ARMED if armed else self.RELEASED)
        for name in self.ACTIVATION:
            if not armed and name != "etc/systemd/system/aegis-client.service":
                continue
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("installed\n")
        self.disconnected = not armed

    def mapped(self, path):
        text = str(path)
        if text.startswith(str(self.root) + "/"):
            return Path(text)
        return self.root / text.lstrip("/") if text.startswith("/") else self.root / text

    def output(self, argv, **_kwargs):
        self.calls.append(tuple(argv))
        if argv[:4] == ["/usr/sbin/nft", "list", "tables"]:
            return b"" if self.disconnected else b"table inet aegis_legacy_tun_guard\n"
        if argv[-1] == "package-handoff-preflight":
            return b"preflight ok\n"
        if argv[-1].endswith("/aegis-wide-disable.sh"):
            if self.disconnect_fails:
                raise coordinator.Refused()
            # Capture and the F20 owner first, the guard release last.
            for name in self.ACTIVATION[:4]:
                (self.root / name).unlink(missing_ok=True)
            (self.root / self.GUARD).write_text(self.RELEASED)
            self.disconnected = True
            return b"AEGIS wide mode DISABLED\n"
        if argv[-1] == "package-handoff":
            if not self.disconnected:
                raise AssertionError("package handoff before the legacy disconnect")
            shutil.rmtree(self.root / "var/lib/aegis-install/client")
            shutil.rmtree(self.root / "etc/systemd/system/aegis-client.service.d", ignore_errors=True)
            (self.root / "etc/systemd/system/aegis-client.service").unlink()
            return b"handoff=passive-package\n"
        raise AssertionError(argv)

    def run_prepare(self):
        patches = [
            mock.patch.object(coordinator.sys, "platform", "linux"),
            mock.patch.object(coordinator.os, "geteuid", return_value=0),
            mock.patch.object(coordinator, "_passive_removal_journal_kind", return_value=None),
            mock.patch.object(coordinator, "Path", side_effect=self.mapped),
            mock.patch.object(coordinator, "call_output", side_effect=self.output),
            mock.patch.object(coordinator, "_root_owned_dir", return_value=None),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        return coordinator.prepare_package_removal()

    def index(self, predicate):
        return next(index for index, item in enumerate(self.calls) if predicate(item))

    def test_installed_legacy_role_disconnects_then_returns_the_package(self):
        result = self.run_prepare()
        self.assertEqual(result["state"], "package-removal-prepared")
        preflight = self.index(lambda item: item[-1] == "package-handoff-preflight")
        disconnect = self.index(lambda item: item[-1].endswith("/aegis-wide-disable.sh"))
        handoff = self.index(lambda item: item[-1] == "package-handoff")
        self.assertLess(preflight, disconnect)
        self.assertLess(disconnect, handoff)
        self.assertFalse((self.root / "var/lib/aegis-install/client").exists())
        for name in self.ACTIVATION:
            self.assertFalse((self.root / name).exists(), name)

    def test_failed_disconnect_keeps_the_guard_and_its_state(self):
        self.disconnect_fails = True
        with self.assertRaisesRegex(coordinator.Refused, "network was not opened"):
            self.run_prepare()
        self.assertEqual((self.root / self.GUARD).read_text(), self.ARMED)
        self.assertFalse(any(item[-1] == "package-handoff" for item in self.calls))

    def test_an_already_released_guard_is_not_disconnected_twice(self):
        # aegis-wide-disable.sh already ran (the documented disconnect): its
        # disarmed record remains, the guard unit and table are gone.
        for name in self.ACTIVATION[:4]:
            (self.root / name).unlink()
        self.install(armed=False)
        result = self.run_prepare()
        self.assertEqual(result["state"], "package-removal-prepared")
        self.assertFalse(any(item[-1].endswith("/aegis-wide-disable.sh") for item in self.calls))
        self.assertTrue(any(item[-1] == "package-handoff" for item in self.calls))
        self.assertFalse((self.root / "var/lib/aegis-install/client").exists())

    def test_install_state_is_never_retired_under_an_armed_legacy_guard(self):
        with mock.patch.object(coordinator, "Path", side_effect=self.mapped), \
             mock.patch.object(coordinator, "call_output", side_effect=self.output), \
             mock.patch.object(coordinator, "_root_owned_dir", return_value=None):
            with self.assertRaisesRegex(coordinator.Refused, "legacy TUN guard"):
                coordinator._retire_disarmed_install_dir()
        self.assertEqual((self.root / self.GUARD).read_text(), self.ARMED)

    def test_wrapper_uninstall_prepares_before_passive_admission(self):
        # aegis-ubuntu-uninstall.sh purge and purge-installed-aegis.sh client
        # --force reach the DEB through the coordinator's passive uninstall.
        body = inspect.getsource(coordinator.passive_package_uninstall)
        self.assertLess(body.index("prepare_package_removal()"),
                        body.index("passive_package_prerm(payload)"))



class WrapperPurgeErasesCompletedCopy(unittest.TestCase):
    """F20 stage 3 guest (DEB 0.3.50-20111403): aegis-ubuntu-uninstall.sh purge
    of a privsep client took the coordinator route, reported result=PASS and
    left /var/lib/aegis-auto-passive-uninstall-completed-<nonce> (copies of the
    config, CA and event log); verify failed with that leftover. Plain apt
    purge erases the same copy in postrm. The wrapper route is a purge too."""

    NAME = "aegis-auto-passive-uninstall-completed-" + "ab" * 16

    def test_wrapper_route_erases_the_copy_it_archived(self):
        body = inspect.getsource(coordinator.passive_package_uninstall)
        archive = body.index("_passive_removal_archive(fd, intent)")
        erase = body.find("_erase_completed_passive_copy(")
        self.assertGreater(erase, archive)
        self.assertLess(erase, body.index('return {"state": "completed", "method": "passive-package"'))

    def run_erase(self, name, make, foreign=None):
        """foreign: a directory name inside the copy that reports another
        filesystem (as a mount point does); every other stat is real."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lib = root / "var/lib"
            lib.mkdir(parents=True)
            make(lib)
            real_fstat, real_lstat, real_scandir = os.fstat, os.lstat, os.scandir

            def shifted(info):
                info = list(info); info[2] = info[2] + 1
                return os.stat_result(info)

            class Entry:
                def __init__(self, entry):
                    self._entry, self.name, self.path = entry, entry.name, entry.path
                def is_dir(self, follow_symlinks=True):
                    return self._entry.is_dir(follow_symlinks=follow_symlinks)
                def is_file(self, follow_symlinks=True):
                    return self._entry.is_file(follow_symlinks=follow_symlinks)
                def is_symlink(self):
                    return self._entry.is_symlink()
                def inode(self):
                    return self._entry.inode()
                def stat(self, follow_symlinks=True):
                    info = self._entry.stat(follow_symlinks=follow_symlinks)
                    return shifted(info) if self.name == foreign else info

            class Listing:
                def __init__(self, inner):
                    self.inner = inner
                def __enter__(self):
                    return self
                def __exit__(self, *exc):
                    self.inner.close()
                def __iter__(self):
                    return (Entry(entry) for entry in self.inner)
                def close(self):
                    self.inner.close()

            def scandir(path="."):
                return Listing(real_scandir(path))

            def root_owned(info):
                info = list(info); info[4] = info[5] = 0
                return os.stat_result(info)

            def fstat(fd):
                info = real_fstat(fd)
                if foreign is not None and any(
                        os.path.samestat(info, real_lstat(path)) for path in lib.rglob(foreign)):
                    info = shifted(info)
                return root_owned(info)

            def mapped(path):
                text = str(path)
                if text.startswith(str(root) + "/"):
                    return Path(text)
                return root / text.lstrip("/")

            with mock.patch.object(coordinator, "Path", side_effect=mapped), \
                 mock.patch.object(coordinator, "directory",
                                   side_effect=lambda path: os.open(mapped(path), os.O_RDONLY | os.O_DIRECTORY)), \
                 mock.patch.object(coordinator.os, "fstat", side_effect=fstat), \
                 mock.patch.object(coordinator.os, "scandir", side_effect=scandir), \
                 mock.patch.object(coordinator, "_root_owned_dir", return_value=None):
                try:
                    coordinator._erase_completed_passive_copy(name)
                    outcome = None
                except (coordinator.Refused, OSError) as error:
                    outcome = str(error) or type(error).__name__
            return outcome, sorted(str(p.relative_to(lib)) for p in lib.rglob("*"))

    def make_copy(self, lib):
        copy = lib / self.NAME
        (copy / "backup/generic/generic-00").mkdir(parents=True)
        (copy / "backup/generic/generic-00/aegis.toml").write_text("copy")
        (copy / "intent.json").write_text("{}")
        (copy / "removed.json").write_text("{}")
        (lib / "aegis-server").mkdir()

    def test_only_the_named_completed_copy_is_erased(self):
        outcome, left = self.run_erase(self.NAME, self.make_copy)
        self.assertIsNone(outcome)
        self.assertEqual(left, ["aegis-server"])
        for name in ("aegis-auto-uninstall", "aegis-auto-passive-uninstall-completed-xyz",
                     "../aegis-server", "aegis-auto-uninstall-completed-" + "ab" * 16):
            with self.subTest(name=name):
                outcome, left = self.run_erase(name, lambda lib: (lib / "aegis-auto-uninstall").mkdir())
                self.assertIsNotNone(outcome)
                self.assertEqual(left, ["aegis-auto-uninstall"])

    def test_a_copy_reaching_another_filesystem_is_refused_before_any_deletion(self):
        # A mount inside the copy (here generic-00) reports another st_dev:
        # nothing on either side may be deleted (reviewer_a review class of
        # erase_client_secrets: rmtree without a device preflight).
        outcome, left = self.run_erase(self.NAME, self.make_copy, foreign="generic-00")
        self.assertIsNotNone(outcome)
        for path in ("intent.json", "removed.json", "backup/generic/generic-00/aegis.toml"):
            self.assertIn(self.NAME + "/" + path, left)


class WrapperPurgeResumesUnsealedHandoff(unittest.TestCase):
    """Guest rows (DEB 0.3.50-16236, uninstall purge, SIGKILL 92 to 96): a kill
    between the intent and the recovery script made every later wrapper purge
    refuse behind the removal barrier."""

    PAYLOAD = {"schema": "x"}

    def resume(self, *names):
        calls = []
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "intent.json").write_text("{}")
            for name in names:
                (root / name).parent.mkdir(exist_ok=True)
                (root / name).write_bytes(journal.canonical(self.PAYLOAD))
            with mock.patch.object(coordinator, "uninstall_journal", journal), \
                 mock.patch.object(journal, "directory", side_effect=lambda: os.open(root, os.O_RDONLY)), \
                 mock.patch.object(journal, "leaf", side_effect=lambda fd, name, **kw: (root / name).read_bytes()), \
                 mock.patch.object(coordinator, "_passive_removal_journal_kind", return_value="passive"), \
                 mock.patch.object(coordinator, "installed_client_prerm_payload", return_value=self.PAYLOAD), \
                 mock.patch.object(coordinator, "prepare_package_removal"), \
                 mock.patch.object(coordinator, "passive_package_prerm",
                                   side_effect=lambda payload: calls.append(("seal", payload))), \
                 mock.patch.object(coordinator, "_passive_removal_payload",
                                   side_effect=KeyboardInterrupt), \
                 self.assertRaises(KeyboardInterrupt):
                coordinator.passive_package_uninstall()
        return calls

    def test_an_unsealed_handoff_is_completed_by_the_installed_payload(self):
        for names in ((), ("passive-payload.json",), ("recovery/purge-installed-aegis.sh",)):
            with self.subTest(names=names):
                self.assertEqual(self.resume(*names), [("seal", self.PAYLOAD)])

    def test_a_sealed_handoff_does_not_need_the_installed_package(self):
        self.assertEqual(self.resume("passive-payload.json", "recovery/purge-installed-aegis.sh"), [])


if __name__ == "__main__":
    unittest.main()
