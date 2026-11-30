"""Crash-cut storage controls; no Linux services, real keys or network changes."""
import contextlib
import errno
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

LIB = Path(__file__).resolve().parents[1] / "lib"
sys.path.insert(0, str(LIB))


def load(name):
    spec = importlib.util.spec_from_file_location(name, LIB / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


journal = load("aegis_auto_uninstall_journal")
guardian = load("aegis_auto_guardian")
register = load("aegis_auto_terminal_register")
watchdog = load("aegis_auto_guardian_watchdog")
foreign = load("aegis_auto_foreign_policy")
monitor = load("aegis_auto_foreign_monitor")
installer = load("aegis_installer_auto_v2")
rotation = load("rotate-auth-token-remote")


@contextlib.contextmanager
def root_fixture_metadata(*, ancestry=()):
    """Simulate root ownership, optionally trusted ancestors outside the fixture.

    Linux /tmp is 1777. Only explicitly listed external ancestors lose write
    bits; fixture modes, links, bytes and all storage operations remain real.
    """
    fstat, path_stat, named_stat, lstat = os.fstat, Path.stat, os.stat, os.lstat

    def root(info, path=None):
        fields = {key: getattr(info, key) for key in dir(info) if key.startswith("st_")}
        if isinstance(path, (str, Path)) and Path(path) in ancestry:
            fields["st_mode"] &= ~0o022
        return SimpleNamespace(**{**fields, "st_uid": 0, "st_gid": 0})

    with mock.patch.object(os, "fstat", side_effect=lambda fd: root(fstat(fd))), \
         mock.patch.object(os, "stat", side_effect=lambda p, **kw: root(named_stat(p, **kw), p)), \
         mock.patch.object(os, "lstat", side_effect=lambda p, **kw: root(lstat(p, **kw), p)), \
         mock.patch.object(Path, "stat", lambda p, **kw: root(path_stat(p, **kw), p)):
        yield


class AtomicStateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-atomic-state-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.root.chmod(0o700)
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        self.options = {"owner": os.getuid(), "group": os.getgid()}
        self.raw = b'{"state":"complete"}\n'

    def put(self, name, raw=None):
        path = self.root / name
        path.write_bytes(self.raw if raw is None else raw)
        path.chmod(0o600)
        return path

    def test_pending_replay_syncs_file_before_rename(self):
        self.put("pending-intent.json")  # killed after write, before fsync
        events = []
        sync, rename = os.fsync, journal.rename_noreplace

        def tracked(fd):
            events.append("dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file")
            sync(fd)

        def moving(*args, **kwargs):
            self.assertIn("file", events, "complete pending bytes are not a durability proof")
            events.append("rename")
            return rename(*args, **kwargs)

        with mock.patch.object(os, "fsync", side_effect=tracked), \
             mock.patch.object(journal, "rename_noreplace", side_effect=moving):
            journal.publish(self.fd, "intent.json", self.raw, **self.options)
        self.assertEqual(events[-1], "dir")

    def test_pending_replay_fsync_error_does_not_publish(self):
        self.put("pending-intent.json")
        with mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "injected")):
            with self.assertRaises(OSError):
                journal.publish(self.fd, "intent.json", self.raw, **self.options)
        self.assertFalse((self.root / "intent.json").exists())

    def test_final_replay_does_not_hide_failed_sync(self):
        self.put("intent.json")
        with mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "injected")):
            with self.assertRaises(OSError):
                journal.publish(self.fd, "intent.json", self.raw, **self.options)

    def test_public_journal_replay_apis_must_sync(self):
        value = {"schema": journal.SCHEMA, "boot_id": "11111111-2222-3333-4444-555555555555",
                 "stage": "/run/aegis-installer-config-snapshots/fixture",
                 "pointer_sha256": "a" * 64, "candidate_sha256": "a" * 64,
                 "owner_manifest_sha256": "a" * 64, "guard_config_sha256": "a" * 64,
                 "package": "aegis-client", "version": "1.2.3", "nonce": "a" * 32,
                 "backup_root": "/var/lib/aegis-auto-uninstall/backup"}
        begin = lambda: journal.begin(self.fd, value, **self.options)
        begin()
        for index, phase in enumerate(journal.STATES):
            journal.advance(self.fd, phase, "a" * 64,
                backup_manifest_sha256="a" * 64 if index >= 5 else None,
                guard_split_sha256="a" * 64 if index in (2, 3) else None, **self.options)
        seal = lambda: journal.seal_package_handoff(self.fd, **self.options)
        seal()
        effect = lambda: journal.record_effect(self.fd, "generic-purged", "a" * 64, **self.options)
        effect()
        advance = lambda: journal.advance(self.fd, "admitted", "a" * 64, **self.options)
        for operation in (begin, advance, seal, effect):
            with self.subTest(operation=operation), \
                 mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "injected")):
                with self.assertRaises(OSError):
                    operation()

    def test_partial_pending_is_quarantined_not_admitted(self):
        for raw in (b"", self.raw[:8]):
            with self.subTest(raw=raw):
                self.put("pending-intent.json", raw)
                journal.publish(self.fd, "intent.json", self.raw, **self.options)
                self.assertEqual((self.root / "intent.json").read_bytes(), self.raw)
                (self.root / "intent.json").unlink()
        self.assertEqual(len(list(self.root.glob("failed-*.json"))), 2)

    def test_zero_write_refuses_instead_of_spinning(self):
        # Bound even a broken implementation: a second call fails the test,
        # rather than leaving the baseline reproduction spinning forever.
        with mock.patch.object(os, "write", side_effect=[0, OSError(errno.EIO, "second write")]):
            with self.assertRaises(journal.Refused):
                journal.publish(self.fd, "intent.json", self.raw, **self.options)
        self.assertFalse((self.root / "intent.json").exists())

    def test_partial_final_and_symlink_remain_refused(self):
        path = self.put("intent.json", b"")
        with self.assertRaises(journal.Refused):
            journal.publish(self.fd, path.name, self.raw, **self.options)
        path.unlink()
        path.symlink_to(self.put("victim.json"))
        with self.assertRaises((journal.Refused, OSError)):
            journal.publish(self.fd, path.name, self.raw, **self.options)
        self.assertEqual((self.root / "victim.json").read_bytes(), self.raw)

    def test_guardian_rotation_replay_retries_file_and_directory_sync(self):
        path = self.root / "rotation.json"
        value = {"schema": "fixture"}
        with root_fixture_metadata():
            guardian._rotation_write_once(path, value)
            for directory_failure in (False, True):
                def failed(fd):
                    if stat.S_ISDIR(os.fstat(fd).st_mode) == directory_failure:
                        raise OSError(errno.EIO, "injected")
                with self.subTest(directory=directory_failure), \
                     mock.patch.object(os, "fsync", side_effect=failed):
                    with self.assertRaises(OSError):
                        guardian._rotation_write_once(path, value)

    def test_guardian_archive_replay_must_sync(self):
        path = self.put("source.json")
        with root_fixture_metadata(), mock.patch.object(guardian, "INSTALL", self.root / "install.json"):
            archive = guardian._rotation_archive(path, self.raw, "fixture")
            with mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "injected")):
                with self.assertRaises(OSError):
                    guardian._rotation_archive(path, self.raw, "fixture")
            self.assertEqual(archive.read_bytes(), self.raw)

    def test_terminal_existing_publication_must_sync(self):
        path = self.put("terminal.json")
        with root_fixture_metadata(ancestry=self.root.parents), \
             mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "injected")):
            with self.assertRaises(OSError):
                register.publish(path, self.raw, 0o600)

    def test_sticky_stop_replay_must_sync(self):
        request = {"boot_id": "fixture", "invocation_id": "a" * 32, "unit": "fixture.service"}
        path = self.root / "stop.json"
        with root_fixture_metadata(), mock.patch.object(guardian, "STOP_INTENT", path):
            self.assertEqual(guardian._private_stop_intent(request), "pending_deny")
            with mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "injected")):
                with self.assertRaises(OSError):
                    guardian._private_stop_intent(request)

    def test_watchdog_existing_recovery_marker_must_sync(self):
        info = os.fstat(self.fd)
        row = {"stage_dev": info.st_dev, "stage_ino": info.st_ino,
               "private_unit": "fixture.service", "boot_id": "fixture"}
        with root_fixture_metadata(), \
             mock.patch.object(Path, "read_text", return_value="fixture fdinfo"), \
             mock.patch.object(watchdog, "_exclusive_flock_fdinfo", return_value=True):
            watchdog._mark_stage_recovery(row, self.fd)
            with mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "injected")):
                with self.assertRaises(OSError):
                    watchdog._mark_stage_recovery(row, self.fd)

    def test_armed_update_short_write_preserves_old_state(self):
        old = b"schema=aegis_device_guard_v2\nmanager=systemd-networkd.service\narmed=0\n"
        path = self.put("guard.conf", old)
        write = os.write

        def interrupted(fd, raw):
            write(fd, raw[:5])
            raise OSError(errno.EIO, "interrupted")

        with root_fixture_metadata(), mock.patch.object(os, "write", side_effect=interrupted):
            self.assertFalse(installer._rewrite_armed(path, True))
        self.assertEqual(path.read_bytes(), old)

    def test_foreign_snapshot_replay_must_sync(self):
        value = {"schema": "aegis_ufw_reverse_snapshot_v1", "ufw_conf_sha256": None,
                 "filter_projection_sha256": "a" * 64, "unit_state": "fixture"}
        path = self.put("snapshot.json", json.dumps(value).encode())
        with root_fixture_metadata(ancestry=self.root.parents), \
             mock.patch.object(foreign, "ufw_snapshot", return_value=value), \
             mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "injected")):
            with self.assertRaises(OSError):
                foreign.retain_ufw_snapshot(path)

    def test_sticky_drift_replay_must_sync(self):
        path = self.put("drift.json", json.dumps({"schema": "aegis_foreign_policy_drift_v1",
            "reason": "foreign_policy_drift", "leak_possible": True}).encode())
        with root_fixture_metadata(ancestry=self.root.parents), mock.patch.object(monitor, "DRIFT", path), \
             mock.patch.object(Path, "read_text", return_value="fixture-boot"), \
             mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "injected")):
            with self.assertRaises(OSError):
                monitor.publish_drift(True)

    def test_rearm_new_state_file_sync_failure_keeps_name_absent(self):
        path = self.root / "guard.conf"
        with root_fixture_metadata(), mock.patch.object(installer, "GUARD_STATE", str(path)), \
             mock.patch.object(installer, "call_output", return_value=b"") as block, \
             mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "injected")):
            self.assertFalse(installer._rearm_explicit_guard(b"armed=1\n"))
        self.assertEqual(block.call_args.args[0][0], "/usr/sbin/nft")
        self.assertFalse(path.exists())

    def test_rearm_missing_state_restores_complete_bytes_before_block(self):
        path = self.root / "guard.conf"
        helper = self.put("guard-helper.sh", b"# synthetic helper\n")

        def block(*args, **kwargs):
            self.assertEqual(path.read_bytes(), b"armed=1\n")
            self.assertEqual(path.stat().st_nlink, 1)
            return b"blocked\n"

        with mock.patch.object(installer, "GUARD_STATE", str(path)), \
             mock.patch.object(installer, "GUARD_HELPER", str(helper)), \
             mock.patch.object(installer, "call_output", side_effect=block), \
             mock.patch.object(installer, "_nft_tables", return_value={"aegis_device_guard"}):
            self.assertTrue(installer._rearm_explicit_guard(b"armed=1\n"))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_guard_recovery_keeps_prior_acceptance_contract(self):
        # Preflight/saved-state custody occurs before recover. A recovery helper
        # must not introduce new first-arm admission gates after egress opens.
        path = self.put("guard.conf", b"armed=0\n")
        path.chmod(0o644)
        self.assertTrue(installer._rewrite_armed(path, True))
        self.assertEqual(path.read_bytes(), b"armed=1\n")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_guard_create_never_replaces_a_concurrent_name(self):
        path = self.put("guard.conf", b"existing state\n")
        with self.assertRaises(FileExistsError):
            installer._guard_state_bytes(self.fd, path.name, b"armed=1\n", replace=False)
        self.assertEqual(path.read_bytes(), b"existing state\n")
        self.assertEqual(list(self.root.glob(".aegis-rearm-*")), [])

    def test_guard_create_publication_failure_leaves_no_public_name(self):
        with mock.patch.object(installer, "_guard_rename_noreplace", side_effect=OSError(errno.EIO, "injected")):
            with self.assertRaises(OSError):
                installer._guard_state_bytes(self.fd, "guard.conf", b"armed=1\n", replace=False)
        self.assertFalse((self.root / "guard.conf").exists())
        self.assertEqual(list(self.root.glob(".aegis-rearm-*")), [])

    def test_rearm_retries_crash_between_link_and_unlink(self):
        path = self.root / "guard.conf"
        helper = self.put("guard-helper.sh", b"# synthetic helper\n")
        # Reproduce the legacy publication syscall cut with the real writer's
        # complete bytes/file fsync. No finally cleanup may run after the link.
        result = subprocess.run([sys.executable, "-c", """
import os, sys
sys.path.insert(0, sys.argv[1])
import aegis_installer_auto_v2 as installer
fd = os.open(sys.argv[2], os.O_RDONLY | os.O_DIRECTORY)
def interrupted_link(parent, temporary, leaf):
    os.link(temporary, leaf, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
    os._exit(88)
installer._guard_rename_noreplace = interrupted_link
installer._guard_state_bytes(fd, 'guard.conf', b'armed=1\\n', replace=False)
""", str(LIB), str(self.root)], capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 88, result.stderr)
        temporary, = self.root.glob(".aegis-rearm-*")
        self.assertEqual(path.stat().st_nlink, 2)

        def blocked(*args, **kwargs):
            self.assertEqual(path.read_bytes(), b"armed=1\n")
            self.assertEqual(path.stat().st_nlink, 1)
            self.assertFalse(temporary.exists())
            return b""

        with mock.patch.object(installer, "GUARD_STATE", str(path)), \
             mock.patch.object(installer, "GUARD_HELPER", str(helper)), \
             mock.patch.object(installer, "call_output", side_effect=blocked) as block, \
             mock.patch.object(installer, "_nft_tables", return_value={"aegis_device_guard"}):
            self.assertTrue(installer._rearm_explicit_guard(b"armed=1\n"))
        self.assertEqual(block.call_args.args[0][-1], "block")
        self.assertEqual(path.stat().st_nlink, 1)
        self.assertFalse(temporary.exists())

    def test_guard_create_uses_atomic_noreplace_without_hardlinks(self):
        path = self.root / "guard.conf"
        with mock.patch.object(os, "link", side_effect=AssertionError("no hardlink fallback")):
            installer._guard_state_bytes(self.fd, path.name, b"armed=1\n", replace=False)
        self.assertEqual(path.read_bytes(), b"armed=1\n")
        self.assertEqual(path.stat().st_nlink, 1)
        self.assertEqual(list(self.root.glob(".aegis-rearm-*")), [])

    def test_missing_atomic_rename_primitive_refuses_into_runtime_block(self):
        path = self.root / "guard.conf"
        with mock.patch.object(installer, "GUARD_STATE", str(path)), \
             mock.patch.object(installer.ctypes, "CDLL", return_value=SimpleNamespace()), \
             mock.patch.object(installer, "call_output", return_value=b"") as block:
            self.assertFalse(installer._rearm_explicit_guard(b"armed=1\n"))
        self.assertFalse(path.exists())
        self.assertEqual(block.call_args.args[0][0], "/usr/sbin/nft")

    def test_rearm_replay_requires_saved_bytes_and_exact_temporary_prefix(self):
        for name, saved in ((".aegis-rearm-not-ours", b"armed=1\n"),
                            (".aegis-rearm-" + "b" * 24, b"armed=0\n")):
            with self.subTest(name=name):
                path = self.put("guard.conf", b"armed=1\n")
                alias = self.root / name
                os.link(path, alias)
                with mock.patch.object(installer, "GUARD_STATE", str(path)), \
                     mock.patch.object(installer, "call_output", return_value=b"") as block:
                    self.assertFalse(installer._rearm_explicit_guard(saved))
                self.assertEqual(block.call_args.args[0][0], "/usr/sbin/nft")
                self.assertEqual(path.stat().st_nlink, 2)
                alias.unlink()
                path.unlink()

    def test_call_output_accepts_only_the_expected_recovery_status(self):
        command = [sys.executable, "-c", "print('synthetic recovery'); raise SystemExit(4)"]
        self.assertEqual(installer.call_output(command, expected_status=4), b"synthetic recovery\n")
        with self.assertRaises(installer.Refused):
            installer.call_output(command)
        with self.assertRaises(installer.Refused):
            installer.call_output([sys.executable, "-c", "pass"], expected_status=4)

    def test_unknown_rearm_hardlink_attempts_failsafe_without_replacing_evidence(self):
        path = self.put("guard.conf", b"armed=1\n")
        foreign = self.root / "foreign"
        os.link(path, foreign)
        with mock.patch.object(installer, "GUARD_STATE", str(path)), \
             mock.patch.object(installer, "call_output", return_value=b"") as block:
            self.assertFalse(installer._rearm_explicit_guard(b"armed=1\n"))
        self.assertTrue(block.called, "refusal after egress restoration must attempt a block")
        command = block.call_args.args[0]
        self.assertEqual(command[0], "/usr/sbin/nft")
        self.assertIn("hook output priority -310; policy drop", command[1])
        self.assertIn("hook forward priority -310; policy drop", command[1])
        self.assertNotIn("flush", command[1])
        self.assertNotIn("delete", command[1])
        self.assertEqual(path.stat().st_ino, foreign.stat().st_ino)

    def test_guard_zero_write_refuses_without_erasing_state(self):
        path = self.put("guard.conf", b"armed=0\n")
        with mock.patch.object(os, "write", return_value=0):
            self.assertFalse(installer._rewrite_armed(path, True))
        self.assertEqual(path.read_bytes(), b"armed=0\n")

    def test_guard_directory_sync_failure_never_reports_success(self):
        path = self.put("guard.conf", b"armed=0\n")
        sync = os.fsync

        def failed(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.EIO, "injected")
            sync(fd)

        with mock.patch.object(os, "fsync", side_effect=failed):
            self.assertFalse(installer._rewrite_armed(path, True))
        self.assertEqual(path.read_bytes(), b"armed=1\n")

    def test_trusted_ancestry_fixture_does_not_hide_unsafe_leaf_mode(self):
        path = self.put("unsafe.json")
        path.chmod(0o622)
        with root_fixture_metadata(ancestry=self.root.parents):
            with self.assertRaises(foreign.ForeignPolicyRefused):
                foreign.trusted_read(path, sync=True)
            with self.assertRaises(register.Refused):
                register.held(path, 4096, 0o600)

    def test_replay_readers_under_world_writable_external_ancestor(self):
        external = self.root / "tmp-like"
        external.mkdir()
        external.chmod(0o1777)
        private = external / "fixture"
        private.mkdir(mode=0o700)
        path = private / "record.json"
        path.write_bytes(self.raw)
        path.chmod(0o600)
        with root_fixture_metadata(ancestry=private.parents):
            self.assertEqual(foreign.trusted_read(path, sync=True), self.raw)
            self.assertEqual(register.held(path, 4096, 0o600), self.raw)

    def test_armed_update_sync_failure_preserves_old_state(self):
        path = self.put("guard.conf", b"armed=0\n")
        with root_fixture_metadata(), \
             mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "injected")):
            self.assertFalse(installer._rewrite_armed(path, True))
        self.assertEqual(path.read_bytes(), b"armed=0\n")

    def test_armed_update_never_follows_symlink_or_hardlink(self):
        victim = self.put("victim.conf", b"armed=0\n")
        symlink = self.root / "guard.conf"
        symlink.symlink_to(victim)
        with root_fixture_metadata():
            self.assertFalse(installer._rewrite_armed(symlink, True))
        symlink.unlink()
        os.link(victim, symlink)
        with root_fixture_metadata():
            self.assertFalse(installer._rewrite_armed(symlink, True))
        self.assertEqual(victim.read_bytes(), b"armed=0\n")

    def test_cold_phase_replay_does_not_hide_directory_sync_failure(self):
        value = {"phase": "fixture"}
        self.put("phase-00.json", (json.dumps(value, sort_keys=True,
            separators=(",", ":")) + "\n").encode("ascii"))
        with root_fixture_metadata(), \
             mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "injected")):
            with self.assertRaises(OSError):
                installer._cold_phase(self.fd, 0, value)

    def test_installer_rotation_assessment_replay_must_sync(self):
        source = (LIB.parents[1] / "install.sh").read_text()
        body = source.split("<<'PY_AUTO_ROTATION_ASSESSMENT'\n", 1)[1].split(
            "\nPY_AUTO_ROTATION_ASSESSMENT\n", 1)[0]
        old_target = "/var/lib/aegis-install/client/auto-guard-rotation-assessment.conf"
        assessment = self.put("assessment.conf", b"fixture assessment\n")
        target = self.put("rotation-assessment.conf", assessment.read_bytes())
        body = body.replace(repr(old_target), repr(str(target)))
        with root_fixture_metadata(), mock.patch.object(sys, "argv", ["fixture", str(assessment)]), \
             mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "injected")):
            with self.assertRaises(OSError):
                exec(compile(body, "<installer rotation assessment>", "exec"), {})

    def test_armed_update_rename_failure_preserves_old_state(self):
        path = self.put("guard.conf", b"armed=0\n")
        with root_fixture_metadata(), \
             mock.patch.object(os, "replace", side_effect=OSError(errno.EIO, "injected")):
            self.assertFalse(installer._rewrite_armed(path, True))
        self.assertEqual(path.read_bytes(), b"armed=0\n")

    def test_armed_update_success_is_file_then_directory_durable(self):
        path = self.put("guard.conf", b"armed=0\n")
        events, sync = [], os.fsync

        def tracked(fd):
            events.append("dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file")
            sync(fd)

        with root_fixture_metadata(), mock.patch.object(os, "fsync", side_effect=tracked):
            self.assertTrue(installer._rewrite_armed(path, True))
        self.assertEqual(path.read_bytes(), b"armed=1\n")
        self.assertEqual(events[-2:], ["file", "dir"])
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_wide_disable_config_syncs_parent_after_replace(self):
        source = (LIB.parent / "aegis-wide-disable.sh").read_text()
        body = source.split('<<\'PY\' || config_disable_failed=1\n', 1)[1].split('\nPY\n', 1)[0]
        path = self.put("client.toml", b'[ingress]\nprimary = "wide"\n')
        events, sync = [], os.fsync

        def tracked(fd):
            events.append("dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file")
            sync(fd)

        with mock.patch.object(sys, "argv", ["fixture", str(path)]), \
             mock.patch.object(os, "fchown"), \
             mock.patch.object(os, "fsync", side_effect=tracked):
            exec(compile(body, "<wide-disable installed writer>", "exec"), {})
        self.assertEqual(events[-2:], ["file", "dir"])

    def test_credential_recovery_copy_is_durable_before_config_replace(self):
        # Only synthetic non-secret text; never invoke the remote CLIs.
        for helper in ("rotate-auth-token-remote.py", "stage-legacy-auth-token-remote.py"):
            with self.subTest(helper=helper):
                path = self.put(helper + ".conf", b"fixture original\n")
                path.chmod(0o644)
                events, sync, replace = [], os.fsync, os.replace
                chmod = os.fchmod

                def permissions(fd, mode):
                    if mode == 0o644:
                        self.assertEqual(os.fstat(fd).st_size, len(b"fixture replacement\n"),
                                         "credential bytes must be complete before becoming public")
                    return chmod(fd, mode)

                def tracked(fd):
                    events.append("dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file")
                    sync(fd)

                def publish(*args, **kwargs):
                    self.assertEqual(events[-3:], ["file", "dir", "file"],
                                     "backup name must be durable before active config changes")
                    return replace(*args, **kwargs)

                with mock.patch.object(os, "fchmod", side_effect=permissions), \
                     mock.patch.object(os, "fsync", side_effect=tracked), \
                     mock.patch.object(os, "replace", side_effect=publish):
                    if helper.startswith("rotate"):
                        rotation.atomic_write(str(path), "fixture replacement\n", "fixture original\n",
                                              path.stat(), "fixture-backup")
                    else:
                        source = (LIB / helper).read_text()
                        body = source.split("    original_stat = config_stat\n", 1)[1].split("\n    print(", 1)[0]
                        import textwrap
                        exec(compile(textwrap.dedent(body), "<legacy credential writer>", "exec"), {
                            "config_path": str(path), "original_stat": path.stat(), "now": 123,
                            "source": "fixture original\n", "rewritten": "fixture replacement\n",
                             "os": os, "tempfile": tempfile, "stat": stat,
                             "assert_unchanged": rotation.assert_unchanged})
                self.assertEqual(path.read_bytes(), b"fixture replacement\n")
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)


if __name__ == "__main__":
    unittest.main()
