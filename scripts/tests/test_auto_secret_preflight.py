"""Synthetic-only AUTO removal admission; never access installed host state."""
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

SOURCE = Path(__file__).resolve().parents[1] / "lib/aegis_installer_auto_v2.py"
sys.path.insert(0, str(Path(__file__).resolve().parent))
from module_scoped_fakes import scoped_mock
SPEC = importlib.util.spec_from_file_location("auto_secret_preflight", SOURCE)
AUTO = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUTO)


class AdmissionOrder(unittest.TestCase):
    def test_real_secret_hazards_refuse_before_first_host_effect(self):
        helper = SOURCE.parents[1] / "purge-installed-aegis.sh"
        for hazard in ("symlink", "writable-directory", "same-device-mount"):
            with self.subTest(hazard=hazard), tempfile.TemporaryDirectory() as raw:
                work = Path(raw).resolve()
                root = work / "root"
                identity = root / "var/lib/aegis-identity/client"
                identity.mkdir(parents=True, mode=0o700)
                key = identity / "device.key"
                key.write_bytes(b"synthetic-private-key\n")
                key.chmod(0o600)
                sentinel = work / "host-effect"
                table = work / "mountinfo"
                point = str(identity) if hazard == "same-device-mount" else "/"
                table.write_text("1 0 1:1 / " + point + " rw - fixture fixture rw\n")
                if hazard == "symlink":
                    key.rename(identity / "original")
                    key.symlink_to("original")
                elif hazard == "writable-directory":
                    identity.chmod(0o777)

                def preflight():
                    result = subprocess.run(
                        ["bash", str(helper), "client", "--preflight-only"],
                        env={**os.environ, "AEGIS_PURGE_ROOT": str(root),
                             "AEGIS_PURGE_MOUNTINFO": str(table),
                             "AEGIS_UNINSTALL_SKIP_ROOT_CHECK": "1"},
                        capture_output=True, timeout=20)
                    AUTO.need(result.returncode == 0)

                def first_effect():
                    sentinel.write_text("gateway opt-out / actor stop")
                    raise AUTO.Refused()

                with mock.patch.object(AUTO, "recover_retained_identity_before_uninstall", return_value=False), \
                     mock.patch.object(AUTO, "_uninstall_preflight", create=True, side_effect=preflight), \
                     mock.patch.object(AUTO, "_uninstall_gateway_preflight", side_effect=first_effect):
                    self.assertEqual(AUTO.main(["uninstall"]), 1)
                self.assertFalse(sentinel.exists(), "host changed before secret refusal")
                self.assertEqual(key.read_bytes(), b"synthetic-private-key\n")
                self.assertFalse((root / "var/lib/aegis-retain-identity").exists())

    def test_cli_refuses_before_gateway_mutation(self):
        for hazard in ("symlink", "foreign-owner", "mount"):
            with self.subTest(hazard=hazard), \
                 mock.patch.object(AUTO, "recover_retained_identity_before_uninstall", return_value=False), \
                 mock.patch.object(AUTO, "_uninstall_preflight", create=True,
                                   side_effect=AUTO.Refused(hazard)) as preflight, \
                 mock.patch.object(AUTO, "_uninstall_gateway_preflight",
                                   side_effect=AUTO.Refused("already changed host")) as gateway:
                self.assertEqual(AUTO.main(["uninstall"]), 1)
                gateway.assert_not_called()
                preflight.assert_called_once_with()

    def test_direct_route_refuses_before_passive_mutation(self):
        with mock.patch.object(AUTO.sys, "platform", "linux"), \
             mock.patch.object(AUTO.os, "geteuid", return_value=0), \
             mock.patch.object(AUTO, "_uninstall_preflight", create=True,
                               side_effect=AUTO.Refused("unsafe secret")) as preflight, \
             mock.patch.object(AUTO, "_passive_removal_journal_kind", return_value="passive"), \
             mock.patch.object(AUTO, "passive_package_uninstall", return_value={}) as mutate:
            with self.assertRaises(AUTO.Refused):
                AUTO.uninstall_all()
            mutate.assert_not_called()
            preflight.assert_called_once_with()


class MetadataPreflight(unittest.TestCase):
    def test_recovery_manifest_authenticates_both_retained_checkers(self):
        journal = AUTO.uninstall_journal
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            recovery = root / "recovery"
            recovery.mkdir(mode=0o700)
            rows = {name: b"synthetic source\n" for name in (
                "aegis_installer_auto_v2.py", "aegis_auto_uninstall_journal.py",
                "purge-installed-aegis.sh", "aegis-ubuntu-uninstall.sh")}
            rows["resume-command.txt"] = (b"ssh HOST 'sudo bash -s -- purge' < "
                                           b"scripts/aegis-ubuntu-uninstall.sh\n")
            manifest = {name: hashlib.sha256(value).hexdigest() for name, value in rows.items()}
            rows["recovery-manifest.json"] = journal.canonical(manifest)
            for name, value in rows.items():
                (recovery / name).write_bytes(value)
                (recovery / name).chmod(0o600)
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                self.assertEqual(journal.verify_recovery_sources(
                    fd, owner=os.geteuid(), group=os.getegid()), manifest)
                for name in ("purge-installed-aegis.sh", "aegis-ubuntu-uninstall.sh"):
                    original = (recovery / name).read_bytes()
                    (recovery / name).write_bytes(b"changed")
                    with self.assertRaises(journal.Refused):
                        journal.verify_recovery_sources(fd, owner=os.geteuid(), group=os.getegid())
                    (recovery / name).write_bytes(original)
            finally:
                os.close(fd)

    def test_live_copy_mount_link_owner_and_permissions_refuse_without_reads(self):
        for hazard in ("valid", "symlink", "owner", "permissions", "mount", "partial-mountinfo"):
            with self.subTest(hazard=hazard), tempfile.TemporaryDirectory() as raw:
                root = Path(raw).resolve()
                copy = root / "var/lib/aegis-auto-uninstall/backup"
                copy.mkdir(parents=True, mode=0o700)
                key = copy / "device.key"
                key.write_bytes(b"fake-key\n")
                key.chmod(0o600)
                table = root / "mountinfo"
                point = str(copy) if hazard == "mount" else "/"
                table.write_text("1 0 1:1 / " + point + " rw - fixture fixture rw\n")
                if hazard == "partial-mountinfo":
                    table.write_text("1 0 1:1 / / rw - fixture fixture rw")
                elif hazard == "symlink":
                    key.rename(copy / "original")
                    key.symlink_to("original")
                elif hazard == "permissions":
                    copy.chmod(0o777)
                original_stat = os.stat

                def metadata(path, **kwargs):
                    row = original_stat(path, **kwargs)
                    if hazard == "owner" and str(path) == "backup":
                        fields = {name: getattr(row, name) for name in dir(row)
                                  if name.startswith("st_")}
                        return SimpleNamespace(**{**fields, "st_uid": os.geteuid() + 1})
                    return row

                with mock.patch.object(os, "stat", side_effect=metadata), \
                     mock.patch.object(os, "read", side_effect=AssertionError("secret read")):
                    if hazard == "valid":
                        AUTO._uninstall_preflight_auto_roots(str(root), str(table))
                    else:
                        with self.assertRaises(AUTO.Refused):
                            AUTO._uninstall_preflight_auto_roots(str(root), str(table))
                self.assertEqual(key.read_bytes(), b"fake-key\n")

    def test_retained_checkers_are_held_and_fixture_overrides_are_stripped(self):
        calls = []
        with mock.patch.object(AUTO, "_uninstall_preflight_auto_roots"), \
             mock.patch.object(Path, "exists", side_effect=lambda: True), \
             mock.patch.object(AUTO, "held_root_file", return_value=91), \
             scoped_mock(AUTO, "os", "close") as close, \
             mock.patch.dict(os.environ, {"AEGIS_PURGE_ROOT": "/forged", "BASH_ENV": "/forged"}), \
             mock.patch.object(AUTO, "call_output", side_effect=lambda argv, **kw: calls.append((argv, kw))):
            AUTO._uninstall_preflight()
        self.assertEqual([row[0][2:] for row in calls],
                         [["client", "--preflight-only"], ["purge-preflight"]])
        for argv, options in calls:
            self.assertEqual(argv[1], "/proc/self/fd/91")
            self.assertEqual(options["pass_fds"], (91,))
            self.assertNotIn("AEGIS_PURGE_ROOT", options["env"])
            self.assertNotIn("BASH_ENV", options["env"])
        self.assertEqual(close.call_count, 2)


class ShellDelegationStructure(unittest.TestCase):
    def test_bash_parse_preflight_and_bracketed_delegations(self):
        helper = SOURCE.parents[1] / "purge-installed-aegis.sh"
        source = helper.read_text()
        expected = '''run_packaged_client_uninstall() {
  local rc=0
  bash "${BASH_SOURCE[0]}" client --preflight-only || return $?
  retained_identity_journal run "${RETAIN_DEVICE_IDENTITY}" \\
    /usr/bin/python3 -I -B \\
    /usr/local/lib/aegis/helpers/lib/aegis_installer_auto_v2.py uninstall || rc=$?
  if [[ "${rc}" -eq 0 ]]; then
    echo "removal_scope=selected-installation role=${ROLE} full_erasure=not-claimed"
  fi
  return "${rc}"
}
'''
        canon = '''nl=$'\\n'
src=$(<"$1") || exit 3
eval "__aegis_purge_canon() {${nl}${src}${nl}}" || exit 4
declare -f __aegis_purge_canon
'''
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "source.sh"

            def parsed(text):
                path.write_text(text)
                # The syntax gate makes the wrapper definition non-executable:
                # a source that could escape its braces must first fail -n.
                env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
                subprocess.run(["bash", "-n", str(path)], check=True,
                               capture_output=True, timeout=10, env=env)
                return subprocess.run(["bash", "--noprofile", "--norc", "-c", canon,
                                       "canon", str(path)], check=True, capture_output=True,
                                      text=True, timeout=10, env=env).stdout

            body = "\n".join(parsed(expected).splitlines()[2:-1])

            def admitted(text):
                tree = parsed(text)
                # Exact indentation binds the one function to the top level;
                # comments, :, dead copies, nested definitions do not match.
                if tree.count(body) != 1 or len(re.findall(r"\brun_packaged_client_uninstall\b", tree)) != 3:
                    return False
                package = '''                    if [[ "$package_state" != not-installed ]]; then
                        run_packaged_client_uninstall;
                        exit $?;
                    fi;'''
                owner = '''                    if [[ "$PURGE_ROOT" == / && "$FORCE" == 1 && "$ROLE" == client ]]; then
                        run_packaged_client_uninstall;
                        exit $?;
                    fi;'''
                gate = '''    V2_TERMINAL_HANDOFF=0;
    if [[ "${PREFLIGHT_ONLY}" == 0 ]]; then
        if [[ "$ROLE" == client || "$ROLE" == all ]]; then
            if [[ "$PURGE_ROOT" == / && "$FORCE" == 1 && "$ROLE" == client && -x /usr/bin/dpkg-query && ! -e /var/lib/aegis-auto-uninstall && ! -L /var/lib/aegis-auto-uninstall ]]; then
'''
                return package in tree and owner in tree and gate.rstrip() in tree

            self.assertTrue(admitted(source))
            preflight = '  bash "${BASH_SOURCE[0]}" client --preflight-only || return $?\n'
            mutants = [source.replace(preflight, substitute, 1) for substitute in (
                '  # ' + preflight.lstrip(), '  : ' + preflight.lstrip(),
                '  if false; then\n' + preflight + '  fi\n', '')]
            invocation = '    /usr/local/lib/aegis/helpers/lib/aegis_installer_auto_v2.py uninstall || rc=$?\n'
            mutants.append(source.replace(preflight, '', 1).replace(invocation, invocation + preflight, 1))
            mutants.append(source.replace('        run_packaged_client_uninstall\n',
                                          '        true || run_packaged_client_uninstall\n', 1))
            mutants.append(source.replace('"$FORCE" == 1 && "$ROLE" == client && -x',
                                          '"$FORCE" == 1 && -x', 1))
            for index, mutant in enumerate(mutants):
                with self.subTest(mutant=index):
                    self.assertFalse(admitted(mutant))


if __name__ == "__main__":
    unittest.main()
