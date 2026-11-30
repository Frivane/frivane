"""Package removal after a helper-generation upgrade.

The old apply published four helper copies and recorded their digests. The
new package carries different helper bytes. Removal has to run the recorded
generation, and has to refuse a byte that is neither that record nor, when
the manifest has no helper digests, the package roster. Dracut publishes
those copies at 0644 and classic at 0755. Any other mode is not that publisher.
"""

import hashlib
import json
import os
import shutil
import stat
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import test_split_deb_upgrade_hooks as hooks

PUBLISHED = "/usr/lib/aegis/initrd-policy/"
PACKAGE = "usr/local/lib/aegis/helpers/lib/"
DROP_IN = "etc/dracut.conf.d/99-aegis-no-initrd-network.conf"


def load_removal_hook(root, hook, *, bind_fixture=True):
    """The generated client removal module, with the generation fragment spliced.

    bind_fixture rebases the production paths under root the way the upgrade
    hook tests do. The fail-closed fixture binds only the purge root and the
    identity directory, then replaces subprocess itself.
    """
    source = hooks.BUILDER.read_text()
    program = source.split("<<'PY_REMOVAL'\n", 1)[1].split("\nPY_REMOVAL\n", 1)[0]
    fragment = (hooks.ROOT / "scripts/lib/boot-removal-generation.inc").read_text()
    marker = "AEGIS_BOOT_REMOVAL_GENERATION = None\n"
    if program.count(marker) != 1:
        raise AssertionError("removal generation marker is missing")
    digest = hashlib.sha256(fragment.encode()).hexdigest()
    if "FRAGMENT_SHA256 = '%s'" % digest not in source:
        raise AssertionError("removal generation fragment is not the pinned bytes")
    program = program.replace(marker, fragment, 1)
    payload = ["usr/local/bin/aegis-client", "usr/local/bin/aegis-debian13",
               *hooks.roster(source, "CLIENT_PROTECTED_HELPER_PATHS"),
               *hooks.roster(source, "CLIENT_AUTO_UNIT_PATHS")]
    expected = {"files": {name: {"sha256": "0" * 64, "mode": 0o644, "retained_mode": 0o444}
                          for name in payload},
                "install_sha256": "0" * 64, "package_version": "0.3.50-1180"}
    program = program.replace("AEGIS_REMOVAL_HOOK", hook).replace(
        "AEGIS_INCOMING_ROSTER_JSON", repr(json.dumps(expected, sort_keys=True))).replace(
        "AEGIS_SHARED_PARENTS_JSON", repr(json.dumps(list(hooks.CLIENT_SHARED_PARENTS))))
    head, reporter = program.rsplit("\nif __name__ == '__main__':\n", 1)
    namespace = {"__name__": "aegis_generated_" + hook}
    exec(compile(head, "<generated client %s>" % hook, "exec"), namespace)
    if bind_fixture:
        namespace.update(
            IDENTITY=root / "var/lib/aegis-identity/client",
            GATEWAY_RECOVERY=root / "var/lib/aegis-gateway-recovery",
            GATEWAY_EMPTY_DIRS=tuple(str(root) + name for name in namespace["GATEWAY_EMPTY_DIRS"]),
            OWNER_UID=os.getuid(),
            PURGE_ROOT=root,
            subprocess=mock.MagicMock())
    else:
        namespace.update(PURGE_ROOT=root, OWNER_UID=os.getuid(),
                         IDENTITY=root / "var/lib/aegis-identity/client")
    return namespace, reporter


class RemovalAfterHelperUpdate(unittest.TestCase):
    """Old apply, new package helpers, then removal. No root."""

    put = hooks.BootPolicyPurge.put

    def setUp(self):
        hooks.BootPolicyPurge.setUp(self)
        self.applied = {name: ("applied %s generation\n" % name).encode()
                        for name in hooks.BOOT_HELPER_FILES}
        self.package_helpers = {name: ("package %s generation\n" % name).encode()
                                for name in hooks.BOOT_HELPER_FILES}
        shutil.rmtree(self.root / hooks.BOOT_BACKUP / "purge-helper")
        owned = {}
        for name, raw in self.applied.items():
            self.put(hooks.BOOT_HELPER_DIR + "/" + name, raw, 0o644)
            owned[PUBLISHED + name] = hashlib.sha256(raw).hexdigest()
        self._write_manifest({"schema": "aegis_initrd_policy_owner_v1", "phase": "active",
                              "owned": owned})
        for name, raw in self.package_helpers.items():
            self.put(PACKAGE + name, raw, 0o644)
        self.drop = b"drop-in of the applied generation\n"
        self.put(DROP_IN, self.drop, 0o644)
        self._open_directories(hooks.BOOT_HELPER_DIR + "/aegis_initrd_policy.py")
        self.helper = dict(self.package_helpers)
        self.accepted = self.applied["aegis_initrd_policy.py"]

    def _write_manifest(self, payload):
        path = self.root / hooks.BOOT_BACKUP / "manifest.json"
        path.write_text(json.dumps(payload))
        path.chmod(0o600)
        (self.root / hooks.BOOT_BACKUP).chmod(0o700)

    def _open_directories(self, relative):
        current = self.root
        for part in Path(relative).parts[:-1]:
            current = current / part
            if current != self.root and current.is_dir():
                current.chmod(0o755)

    def uninstall_calls(self):
        return hooks.BootPolicyPurge.uninstall_calls(self)

    def hook(self, **kwargs):
        hook = hooks.BootPolicyPurge.hook(self, **kwargs)

        def source_bytes(path, mode, expected):
            raw = Path(path).read_bytes()
            if (hashlib.sha256(raw).hexdigest() != expected or
                    stat.S_IMODE(Path(path).stat().st_mode) != mode):
                raise ValueError("package helper digest mismatch")
            return raw

        real = hook["subprocess"].run

        def run(argv, **_kwargs):
            if list(argv[-1:]) == ["uninstall"]:
                helper = Path(argv[-2]).read_bytes()
                leaf = self.root / DROP_IN
                if helper != self.accepted:
                    return subprocess.CompletedProcess(
                        argv, 1, b"", b"initrd ownership manifest differs from source\n")
                if not leaf.is_file() or leaf.read_bytes() != self.drop:
                    return subprocess.CompletedProcess(
                        argv, 1, b"", b"initrd policy ownership mismatch\n")
            result = real(argv, **_kwargs)
            if list(argv[-1:]) == ["uninstall"] and result.returncode == 0:
                published = self.root / hooks.BOOT_HELPER_DIR
                if published.is_dir():
                    shutil.rmtree(published)
            return result

        hook["source_bytes"] = source_bytes
        hook["subprocess"].run = run
        return hook

    def retained(self, name):
        return self.root / hooks.BOOT_BACKUP / "purge-helper" / name

    def remove_policy(self, hook):
        hook["retain_boot_policy_helper"]()
        hook["end_boot_policy"](hook["preflight_boot_policy"]())

    def publish(self, mode):
        for name in hooks.BOOT_HELPER_FILES:
            (self.root / hooks.BOOT_HELPER_DIR / name).chmod(mode)

    def assert_refused(self):
        hook = self.hook()
        with self.assertRaisesRegex(ValueError, "retained helper is missing or changed"):
            hook["retain_boot_policy_helper"]()
        self.assertEqual(self.uninstall_calls(), [])
        for name in hooks.BOOT_POLICY_FILES:
            self.assertTrue((self.root / name).exists(), name)
        self.assertFalse((self.root / hooks.BOOT_BACKUP / "purge-helper").exists())

    def test_remove_after_upgrade_uses_the_recorded_generation(self):
        hook = self.hook()
        self.remove_policy(hook)
        for name, raw in self.applied.items():
            self.assertEqual(self.retained(name).read_bytes(), raw)
            self.assertEqual(stat.S_IMODE(self.retained(name).stat().st_mode), 0o600)
        for name in hooks.BOOT_POLICY_FILES:
            self.assertFalse((self.root / name).exists(), name)
        self.assertEqual(len(self.uninstall_calls()), 1)
        self.assertTrue(self.uninstall_calls()[0][-2].endswith(
            "purge-helper/aegis_initrd_policy.py"))

    def test_changed_published_helper_refuses_before_deletion(self):
        path = self.root / hooks.BOOT_HELPER_DIR / "aegis_initrd_classic.py"
        path.write_bytes(path.read_bytes() + b"\n")
        hook = self.hook()
        with self.assertRaisesRegex(ValueError, "retained helper is missing or changed"):
            hook["retain_boot_policy_helper"]()
        self.assertEqual(self.uninstall_calls(), [])
        for name in hooks.BOOT_POLICY_FILES:
            self.assertTrue((self.root / name).exists(), name)
        self.assertFalse((self.root / hooks.BOOT_BACKUP / "purge-helper").exists())

    def test_foreign_policy_file_is_not_deleted(self):
        leaf = self.root / DROP_IN
        leaf.write_bytes(b"foreign drop-in\n")
        hook = self.hook()
        hook["retain_boot_policy_helper"]()
        with self.assertRaisesRegex(ValueError, "the boot policy uninstall refused"):
            hook["end_boot_policy"](hook["preflight_boot_policy"]())
        self.assertEqual(leaf.read_bytes(), b"foreign drop-in\n")
        for name in hooks.BOOT_POLICY_FILES:
            self.assertTrue((self.root / name).exists(), name)
        self.assertEqual(self.retained("aegis_initrd_policy.py").read_bytes(), self.accepted)

    def test_saved_copy_is_used_when_published_copies_are_gone(self):
        shutil.rmtree(self.root / hooks.BOOT_HELPER_DIR)
        saved = self.root / hooks.BOOT_BACKUP / "purge-helper"
        saved.mkdir(mode=0o700)
        for name, raw in self.applied.items():
            (saved / name).write_bytes(raw)
            (saved / name).chmod(0o600)
        saved.chmod(0o700)
        hook = self.hook()
        self.remove_policy(hook)
        for name in hooks.BOOT_POLICY_FILES:
            self.assertFalse((self.root / name).exists(), name)
        self.assertEqual(self.retained("aegis_initrd_policy.py").read_bytes(), self.accepted)

    def test_same_generation_uses_the_package_bytes(self):
        owned = {}
        for name, raw in self.package_helpers.items():
            self.put(hooks.BOOT_HELPER_DIR + "/" + name, raw, 0o644)
            owned[PUBLISHED + name] = hashlib.sha256(raw).hexdigest()
        self._write_manifest({"schema": "aegis_initrd_policy_owner_v1", "phase": "active",
                              "owned": owned})
        self._open_directories(hooks.BOOT_HELPER_DIR + "/aegis_initrd_policy.py")
        self.accepted = self.package_helpers["aegis_initrd_policy.py"]
        hook = self.hook()
        self.remove_policy(hook)
        self.assertEqual(self.retained("aegis_initrd_policy.py").read_bytes(), self.accepted)
        for name in hooks.BOOT_POLICY_FILES:
            self.assertFalse((self.root / name).exists(), name)

    def test_classic_0755_publication_uses_the_recorded_generation(self):
        self.publish(0o755)
        hook = self.hook()
        self.remove_policy(hook)
        for name, raw in self.applied.items():
            self.assertEqual(self.retained(name).read_bytes(), raw)
            self.assertEqual(stat.S_IMODE(self.retained(name).stat().st_mode), 0o600)
        for name in hooks.BOOT_POLICY_FILES:
            self.assertFalse((self.root / name).exists(), name)
        self.assertEqual(len(self.uninstall_calls()), 1)
        self.assertTrue(self.uninstall_calls()[0][-2].endswith(
            "purge-helper/aegis_initrd_policy.py"))

    def test_classic_0755_changed_byte_refuses_before_deletion(self):
        self.publish(0o755)
        path = self.root / hooks.BOOT_HELPER_DIR / "aegis_initrd_classic.py"
        path.write_bytes(path.read_bytes() + b"\n")
        path.chmod(0o755)
        self.assert_refused()

    def test_saved_copy_is_used_when_classic_publication_differs(self):
        for name in hooks.BOOT_HELPER_FILES:
            path = self.root / hooks.BOOT_HELPER_DIR / name
            path.write_bytes(b"not the record\n")
            path.chmod(0o755)
        saved = self.root / hooks.BOOT_BACKUP / "purge-helper"
        saved.mkdir(mode=0o700)
        for name, raw in self.applied.items():
            (saved / name).write_bytes(raw)
            (saved / name).chmod(0o600)
        saved.chmod(0o700)
        hook = self.hook()
        self.remove_policy(hook)
        self.assertEqual(self.retained("aegis_initrd_policy.py").read_bytes(), self.accepted)
        for name in hooks.BOOT_POLICY_FILES:
            self.assertFalse((self.root / name).exists(), name)

    def test_mode_outside_the_publisher_refuses_before_deletion(self):
        for mode in (0o666, 0o700, 0o640, 0o754):
            with self.subTest(mode=oct(mode)):
                self.publish(mode)
                self.assert_refused()

    def test_mixed_publication_modes_refuse_before_deletion(self):
        names = hooks.BOOT_HELPER_FILES
        for name in names[:-1]:
            (self.root / hooks.BOOT_HELPER_DIR / name).chmod(0o644)
        (self.root / hooks.BOOT_HELPER_DIR / names[-1]).chmod(0o755)
        self.assert_refused()

    def test_published_symlink_refuses_before_deletion(self):
        leaf = self.root / hooks.BOOT_HELPER_DIR / "aegis_initrd_policy.py"
        target = leaf.with_name("aegis_initrd_policy.py.real")
        leaf.rename(target)
        leaf.symlink_to(target.name)
        self.assert_refused()

    def test_published_second_link_refuses_before_deletion(self):
        leaf = self.root / hooks.BOOT_HELPER_DIR / "aegis_initrd_policy.py"
        os.link(leaf, leaf.with_name("aegis_initrd_policy.py.alias"))
        self.assert_refused()

    def test_group_writable_publication_directory_refuses(self):
        (self.root / hooks.BOOT_HELPER_DIR).chmod(0o777)
        self.assert_refused()

    def test_incomplete_record_keeps_the_package_roster_and_refuses(self):
        self._write_manifest({"schema": "aegis_initrd_policy_owner_v1", "phase": "active",
                              "owned": {DROP_IN: "ab" * 32}})
        hook = self.hook()
        hook["retain_boot_policy_helper"]()
        self.assertEqual(self.retained("aegis_initrd_policy.py").read_bytes(),
                         self.package_helpers["aegis_initrd_policy.py"])
        with self.assertRaisesRegex(ValueError, "the boot policy uninstall refused"):
            hook["end_boot_policy"](hook["preflight_boot_policy"]())
        for name in hooks.BOOT_POLICY_FILES:
            self.assertTrue((self.root / name).exists(), name)


if __name__ == "__main__":
    unittest.main()
