"""Generated client package hooks bind the incoming protected file roster."""

import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from private_uninstall_fixture import private_uninstall


ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / "scripts/build-split-deb-packages.sh"
# Shared system directories the client payload sits in. No AEGIS package may
# list one (r1203/r1205 amd64+arm64: apt purge removed a stock /usr/local/bin).
CLIENT_SHARED_PARENTS = ("/etc", "/etc/default", "/etc/systemd", "/etc/systemd/system",
                         "/usr", "/usr/lib", "/usr/lib/systemd", "/usr/lib/systemd/system",
                         "/usr/lib/systemd/system-preset", "/usr/lib/tmpfiles.d",
                         "/usr/local", "/usr/local/bin", "/usr/local/lib",
                         "/usr/share", "/usr/share/doc")
SERVER_SHARED_PARENTS = ("/etc", "/etc/default", "/usr", "/usr/lib", "/usr/lib/systemd",
                         "/usr/lib/systemd/system", "/usr/lib/systemd/system-preset",
                         "/usr/lib/sysusers.d", "/usr/lib/tmpfiles.d", "/usr/local",
                         "/usr/local/bin", "/usr/share", "/usr/share/doc")
CREATED_PARENTS = "var/lib/aegis-package/aegis-client.created-dirs"
PASSIVE_RECEIPT = "aegis-auto-passive-uninstall-completed-"
ACTIVE_RECEIPT = "aegis-auto-uninstall-completed-"
# r1203/r1205: apt remove left a 68-file and apt purge a 71-file copy, root 0700.
RECEIPT_FILES = ("aegis.toml", "aegis.toml.bak", "ca.pem", "inner-ca.pem",
                 "device-bundle/device.pem", "device-bundle/ca.pem", "runtime-events.jsonl",
                 "intent.json", "passive-payload.json", "removed.json",
                 "recovery/helpers/lib/aegis_installer_auto_v2.py",
                 "recovery/purge-installed-aegis.sh", "backup/generic/generic-00/aegis.toml")


def function(source, name):
    start = re.search(r"^" + re.escape(name) + r"\(\) \{\n", source, re.MULTILINE)
    assert start is not None, name
    successor = {"write_client_removal_hook": "write_client_upgrade_roster",
                 "write_client_upgrade_roster": "write_client_preinst",
                 "write_client_preinst": "write_postinst",
                 "write_postinst": "write_prerm", "write_prerm": "write_postrm",
                 "write_postrm": "write_md5sums"}[name]
    finish = re.search(r"^" + re.escape(successor) + r"\(\) \{\n",
                       source[start.end():], re.MULTILINE)
    assert finish is not None, name
    body = source[start.start():start.end() + finish.start()]
    # Explanatory comments before the next shell function are not executable
    # generator source, including the removal hook's custody explanation.
    body = body[:body.rfind("\n}") + 2]
    assert body.rstrip().endswith("}")
    return body


def roster(source, name):
    match = re.search(r"^" + re.escape(name) + r"=\(\n(.*?)^\)", source,
                      re.MULTILINE | re.DOTALL)
    assert match is not None, name
    return re.findall(r'^\s+"([A-Za-z0-9_./@-]+)"$', match.group(1), re.MULTILINE)


def installer_retained_mode(name, source_mode):
    """Evaluate the installed retainer's actual closed mode assignments."""
    installer = (ROOT / 'install.sh').read_text()
    program = installer.split("<<'PY_AUTO_RETAIN_PAYLOAD'\n", 1)[1].split('\nPY_AUTO_RETAIN_PAYLOAD', 1)[0]
    nodes = list(ast.walk(ast.parse(program)))
    policy = [n for n in nodes if isinstance(n, ast.Assign) and any(
        isinstance(t, ast.Name) and t.id == 'policy_data' for t in n.targets)]
    mode = [n for n in nodes if isinstance(n, ast.Assign) and isinstance(n.value, ast.IfExp)
            and isinstance(n.value.test, ast.Name) and n.value.test.id == 'policy_data'
            and any(isinstance(t, ast.Name) and t.id == 'mode' for t in n.targets)]
    assert len(policy) == len(mode) == 1
    namespace = {'name': name, 'before': SimpleNamespace(st_mode=source_mode)}
    exec(compile(ast.Module(body=[policy[0], mode[0]], type_ignores=[]),
                 '<actual installer retention modes>', 'exec'), namespace)
    return namespace['mode']


class SplitDebUpgradeHooks(unittest.TestCase):
    def test_preinst_successor_anchors_are_closed_and_generation_checked(self):
        generated = function(BUILDER.read_text(), 'write_client_preinst')
        program = re.search(r"<<'PY'\n(.*?)\nPY", generated, re.DOTALL).group(1)
        tree = ast.parse(program)
        main = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                    and node.name == 'main')
        keysets = [set(value.value for value in node.elts)
                   for node in ast.walk(main) if isinstance(node, ast.Set)
                   and all(isinstance(value, ast.Constant) and
                           isinstance(value.value, str) for value in node.elts)]
        successor = [keys for keys in keysets if 'prior_successor_intent_sha256' in keys]
        self.assertEqual(len(successor), 1)
        self.assertIn('next_bundle_manifest_sha256', successor[0])
        self.assertIn('next_sums_sha256', successor[0])
        calls = [node for node in ast.walk(main) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Name) and node.func.id == 'anchored_digest']
        self.assertEqual(len(calls), 2)
        self.assertEqual({ast.unparse(call.args[0]) for call in calls},
                         {"root + '/bundle.manifest.json'", "root + '/SHA256SUMS'"})

    def test_preinst_held_anchor_refuses_replacement_during_read(self):
        generated = function(BUILDER.read_text(), 'write_client_preinst')
        program = re.search(r"<<'PY'\n(.*?)\nPY", generated, re.DOTALL).group(1)
        tree = ast.parse(program)
        selected = ast.Module(body=[node for node in tree.body
                                    if isinstance(node, ast.FunctionDef)
                                    and node.name in ('need','digest','anchored_digest')],
                              type_ignores=[])
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'SHA256SUMS'
            path.write_bytes(b'pinned\n')
            namespace = {'os': os, 'hashlib': hashlib, 'stat': stat,
                         'held': lambda name, mode: os.open(name, os.O_RDONLY)}
            exec(compile(selected, '<actual generated client preinst>', 'exec'), namespace)
            self.assertEqual(namespace['anchored_digest'](str(path)),
                             hashlib.sha256(b'pinned\n').hexdigest())
            original = namespace['digest']
            def replace(fd):
                result = original(fd)
                replacement = path.with_name('replacement')
                replacement.write_bytes(b'other\n')
                os.replace(replacement, path)
                return result
            namespace['digest'] = replace
            with self.assertRaises(ValueError):
                namespace['anchored_digest'](str(path))
            namespace['digest'] = original
            with path.open('wb') as large:
                large.truncate(4 * 1024 * 1024 + 1)
            with self.assertRaises(ValueError):
                namespace['anchored_digest'](str(path))

    def test_archive_exec_bits_follow_the_actual_installer_retention_rule(self):
        generated = function(BUILDER.read_text(), 'write_client_upgrade_roster')
        program = re.search(r"<<'PY'\n(.*?)\nPY", generated, re.DOTALL).group(1)
        nodes = list(ast.walk(ast.parse(program)))
        policy = [n for n in nodes if isinstance(n, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == 'policy_data' for t in n.targets)]
        record = [n for n in nodes if isinstance(n, ast.Assign) and any(
            isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name)
            and t.value.id == 'manifest' for t in n.targets)]
        self.assertLessEqual(len(policy), 1); self.assertEqual(len(record), 1)
        body = ast.Module(body=policy + record, type_ignores=[])
        for name in ('scripts/lib/aegis_installer_auto_v2.py',
                     'scripts/lib/aegis_initrd_policy.py',
                     'scripts/lib/aegis_auto_ufw_pins.json', 'scripts/lib/root-state.sh'):
            relative = 'usr/local/lib/aegis/helpers/' + name.removeprefix('scripts/')
            for source_mode in (0o755, 0o555, 0o644):
                with self.subTest(name=name, source_mode=oct(source_mode)):
                    namespace = {'relative': relative, 'manifest': {}, 'hashlib': hashlib, 'stat': stat,
                        'file': SimpleNamespace(read_bytes=lambda: b'pinned bytes',
                            stat=lambda: SimpleNamespace(st_mode=stat.S_IFREG | 0o500)),
                        'original': SimpleNamespace(stat=lambda: SimpleNamespace(
                            st_mode=stat.S_IFREG | source_mode))}
                    exec(compile(body, '<actual generated roster expressions>', 'exec'), namespace)
                    self.assertEqual(namespace['manifest'][relative]['retained_mode'],
                                     installer_retained_mode(name, stat.S_IFREG | source_mode))

    def test_abort_journal_blocks_preinst_even_after_control_is_archived(self):
        generated = function(BUILDER.read_text(), "write_client_preinst")
        body = re.search(r"<<'PY'\n(.*?)\nPY", generated, re.DOTALL).group(1)
        tree = ast.parse(body)
        selected = ast.Module(body=[node for node in tree.body
                                    if isinstance(node, ast.FunctionDef)
                                    and node.name in ("need", "main")], type_ignores=[])
        with tempfile.TemporaryDirectory() as temporary:
            pending = Path(temporary) / "pending"
            uninstall = Path(temporary) / "uninstall"
            def exists(path):
                if path in (
                    "/var/lib/aegis-install/client/terminal-migrations/cold-recovery/intent.json",
                    "/var/lib/aegis-install/client/terminal-migrations/cold-recovery/transition-ready.json",
                    # A host without a B-14 gateway enrollment.
                    "/var/lib/aegis-install/client/gateway-enrollment.json",
                    "/var/lib/aegis-install/client/gateway-upgrade-ready.json",
                    "/var/lib/aegis-install/client/gateway-b14.json",
                    "/etc/aegis/gateway-capability.json",
                    "/etc/aegis/gateway-bundle",
                    "/etc/aegis/client-gateway.toml",
                ):
                    return False
                self.assertIn(path, (
                    "/var/lib/aegis-auto/fresh-passive-abort-current.json",
                    "/var/lib/aegis-auto-uninstall"))
                return os.path.lexists(pending if path.endswith(".json") else uninstall)
            # Execute the actual generated main; an absent CONTROL must never
            # bypass a pending journal, including a broken link or wrong type.
            control = mock.Mock(return_value=False)
            namespace = {"os": SimpleNamespace(geteuid=lambda: 0,
                                               path=SimpleNamespace(lexists=exists)),
                         "sys": SimpleNamespace(platform="linux"),
                         "control_present": control,
                         "cold_current_head": lambda: None}
            exec(compile(selected, "<generated client preinst>", "exec"), namespace)
            namespace["main"]()
            control.assert_called_once_with()
            control.reset_mock()
            for kind in ("regular", "broken-link", "directory"):
                if kind == "regular":
                    pending.write_bytes(b"unsealed journal")
                elif kind == "broken-link":
                    pending.symlink_to(Path(temporary) / "missing")
                else:
                    pending.mkdir()
                with self.subTest(kind=kind), self.assertRaises(ValueError):
                    namespace["main"]()
                control.assert_not_called()
                pending.rmdir() if pending.is_dir() else pending.unlink()
            uninstall.mkdir()
            with self.assertRaises(ValueError):
                namespace["main"]()
            control.assert_not_called()

    def test_abort_cli_rejects_source_checkout_before_cargo_or_effects(self):
        for role, arguments in (("client", []), ("server", []),
                                ("client", ["--force"])):
            result = subprocess.run(["bash", str(ROOT / "install.sh"), role,
                                     "--abort-fresh-passive", *arguments],
                                    cwd=ROOT, capture_output=True, timeout=5,
                                    env={"PATH": "/usr/bin:/bin", "AEGIS_NO_BANNER": "1"})
            self.assertEqual(result.returncode, 2, result.stderr.decode()[:1000])
            self.assertIn(b"requires Linux root and an administrative release bundle", result.stderr)

    def test_release_inventory_accepts_revisioned_split_pair_and_rejects_mismatch(self):
        source = ROOT / "scripts/verify-release-deb-inventory.py"
        spec = importlib.util.spec_from_file_location("release_deb_revision_test", source)
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        digest = lambda data: hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source_sha, upstream, split_version = "a" * 40, "0.3.50", "0.3.50-2"
            manifests = {}
            for arch, deb_arch, suffix in (("x86_64", "amd64", ""),
                                           ("aarch64", "arm64", "-aarch64")):
                marker = f"split-deb-packages{suffix}.manifest.json"
                marker_bytes = b"{}\n"
                (base / marker).write_bytes(marker_bytes)
                records = {}
                for role in ("server", "client", "combined"):
                    package = "aegis" if role == "combined" else f"aegis-{role}"
                    package_version = upstream if role == "combined" else split_version
                    name = f"{package}_{package_version}_{deb_arch}.deb"
                    body = f"isolated {name}".encode()
                    (base / name).write_bytes(body)
                    (base / f"{name}.sha256").write_text(f"{digest(body)}  {name}\n")
                    records[role] = {"path": name, "sha256_path": f"{name}.sha256",
                                     "sha256": digest(body)}
                manifest_name = f"release.manifest{suffix}.json"
                manifests[manifest_name] = {"schema": "aegis_linux_release_manifest_v1",
                                            "git_sha": source_sha, "arch": arch,
                                            "version": upstream,
                                            "artifacts": {"deb": {
                                                "status": "ready", "split_version": split_version,
                                                "manifest_path": marker,
                                                "manifest_sha256": digest(marker_bytes),
                                                "split": {key: records[key] for key in ("server", "client")},
                                                "combined": records["combined"]}}}
            indexed = {path.name: digest(path.read_bytes()) for path in base.iterdir()}
            index_bytes = (json.dumps({"schema": "aegis_operator_payload_index_v1",
                                       "source_sha": source_sha, "version": upstream,
                                       "files": indexed}, sort_keys=True, indent=2) + "\n").encode()
            (base / verifier.INDEX_NAME).write_bytes(index_bytes)
            for name, manifest in manifests.items():
                manifest["artifacts"]["delivery_inventory"] = {
                    "path": verifier.INDEX_NAME, "sha256": digest(index_bytes)}
                (base / name).write_text(json.dumps(manifest))
            with mock.patch.object(verifier.subprocess, "run",
                                   return_value=mock.Mock(returncode=0, stderr="")) as runner:
                verifier.verify(base, source_sha, base / "split-checker", base / "owner-checker",
                                time.monotonic() + 30)
                split_calls = [call.args[0] for call in runner.call_args_list
                               if "--release-manifest" in call.args[0]]
                self.assertEqual(len(split_calls), 2)
                self.assertTrue(all(call[call.index("--version") + 1] == split_version
                                    for call in split_calls))
                mismatched = manifests["release.manifest-aarch64.json"]
                mismatched["artifacts"]["deb"]["split_version"] = "0.3.50-3"
                (base / "release.manifest-aarch64.json").write_text(json.dumps(mismatched))
                with self.assertRaises(verifier.Refused):
                    verifier.verify(base, source_sha, base / "split-checker", base / "owner-checker",
                                    time.monotonic() + 30)

    def test_revisioned_pair_is_bound_to_upstream_release_manifest(self):
        source = ROOT / "scripts/verify-split-deb-package-set.py"
        spec = importlib.util.spec_from_file_location("split_deb_revision_test", source)
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            version, arch = "0.3.50-2", "arm64"
            packages, release_pair = {}, {}
            for role in ("server", "client"):
                name = f"aegis-{role}_{version}_{arch}.deb"
                body = f"isolated {role} archive boundary".encode()
                digest = hashlib.sha256(body).hexdigest()
                (base / name).write_bytes(body)
                (base / f"{name}.sha256").write_text(f"{digest}  {name}\n")
                packages[f"aegis-{role}"] = {"deb_file": name}
                release_pair[role] = {"path": name, "sha256_path": f"{name}.sha256",
                                      "sha256": digest}
            (base / "split-deb-packages.manifest.json").write_text(json.dumps({
                "version": version, "deb_arch": arch, "packages": packages}))
            manifest = base / "release.manifest.json"
            release = {"schema": "aegis_linux_release_manifest_v1",
                       "version": "0.3.50", "arch": "aarch64", "git_sha": "a" * 40,
                       "artifacts": {"deb": {"status": "ready",
                                               "split_version": version,
                                               "manifest_path": "split-deb-packages.manifest.json",
                                               "split": release_pair}}}
            manifest.write_text(json.dumps(release))
            with mock.patch.object(verifier.subprocess, "run",
                                   return_value=mock.Mock(returncode=0, stderr="")):
                verifier.verify(base, arch, version, manifest, "a" * 40)
                release["artifacts"]["deb"]["split_version"] = "0.3.50-3"
                manifest.write_text(json.dumps(release))
                with self.assertRaises(verifier.Refused):
                    verifier.verify(base, arch, version, manifest, "a" * 40)

    def test_auto_units_upgrade_as_protected_payload_while_admin_env_stays_conffile(self):
        source = BUILDER.read_text()
        match = re.search(r'cat > "\$\{debian_dir\}/conffiles" <<\'EOF\'\n'
                          r'(/etc/default/aegis-client\n.*?)EOF', source, re.DOTALL)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1).splitlines(), ["/etc/default/aegis-client"])
        units = roster(source, "CLIENT_AUTO_UNIT_PATHS")
        # 16 release-line units plus ten B-14 assets, including the owned timer.
        self.assertEqual(len(units), 26)
        for name in ("aegis-auto-gateway-authority.service",
                     "aegis-auto-gateway-apply.service",
                     "aegis-auto-gateway-optout.service",
                     "aegis-auto-gateway-recover.service",
                     "aegis-auto-gateway-boot-recover.service",
                     "aegis-auto-gateway-boot-fence.service",
                     "aegis-auto-gateway-sockets.service",
                      "aegis-auto-gateway-identity.service",
                      "aegis-auto-gateway-identity.timer",
                     "aegisgateway.slice"):
            self.assertIn("etc/systemd/system/" + name, units)
        self.assertIn("etc/systemd/system/aegis-auto-terminal-a@.service", units)
        self.assertIn("etc/systemd/system/aegis-auto-terminal-b@.service", units)
        self.assertIn("etc/systemd/system/aegis-auto-clean-shutdown.service", units)
        self.assertIn("etc/systemd/system/aegis-device-dhcp-refresh.service", units)
        self.assertIn("etc/systemd/system/aegis-device-dhcp-refresh.timer", units)
        self.assertIn("old_root + '/packaging/systemd/' + name", source)
        self.assertIn("need(digest(prior) == digest(installed))", source)
        coordinator = (ROOT / "scripts/lib/aegis_installer_auto_v2.py").read_text()
        self.assertIn('"/usr/bin/dpkg", "--force-confold", "--install"', coordinator)

    def test_delivery_seals_the_built_client_deb_and_boot_unit(self):
        delivery = (ROOT / "scripts/build-release-delivery.sh").read_text()
        bundle = (ROOT / "scripts/build-release-bundle.sh").read_text()
        self.assertLess(delivery.index('"${ROOT}/scripts/build-split-deb-packages.sh"'),
                        delivery.index('"${ROOT}/scripts/build-release-bundle.sh"'))
        self.assertIn('--client-deb "${OUTPUT_DIR}/aegis-client_', delivery)
        self.assertIn('--split-deb-manifest "${OUTPUT_DIR}/split-deb-packages.manifest.json"',
                      delivery)
        self.assertIn('for original in (deb,sidecar,marker):', bundle)
        self.assertIn('"etc/systemd/system/aegis-auto-config.service"', BUILDER.read_text())

    def test_generated_hooks_bind_all_exact_incoming_assets(self):
        source = BUILDER.read_text()
        helpers = roster(source, "CLIENT_PROTECTED_HELPER_PATHS")
        units = roster(source, "CLIENT_AUTO_UNIT_PATHS")
        expected = ["usr/local/bin/aegis-client", "usr/local/bin/aegis-debian13", *helpers, *units]
        self.assertEqual(len(expected), len(set(expected)))
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            staged, debian = base / "stage", base / "DEBIAN"
            staged.mkdir()
            debian.mkdir()
            for relative in expected:
                if relative in ("usr/local/bin/aegis-client", "usr/local/bin/aegis-debian13"):
                    # Only the generated hook contract is under test; a real
                    # package build later binds its actual ELF bytes.
                    content, mode = b"actual incoming ELF fixture", 0o555
                elif relative.startswith("usr/local/lib/aegis/helpers/"):
                    name = relative.removeprefix("usr/local/lib/aegis/helpers/")
                    if name == "lib/aegis-auto-terminal-hook":
                        content = (ROOT / "packaging/systemd/system-shutdown/aegis-auto-terminal-hook").read_bytes()
                    elif name == "lib/aegis-client-gateway-slice.conf":
                        content = (ROOT / "packaging/systemd/aegis-client-gateway-slice.conf").read_bytes()
                    else:
                        content = (ROOT / "scripts" / name).read_bytes()
                    # build-package-root.sh modes, including B-14's root-only
                    # gateway/TOML helpers and the 0555 non-root client sandbox.
                    if name == "lib/aegis_gateway_client_sandbox.py":
                        mode = 0o555
                    elif (name.startswith(("lib/aegis_auto_", "lib/aegis_gateway_tomli/")) or
                          re.fullmatch(r"lib/aegis_gateway_[a-z_]+\.py", name) or
                          name in ("lib/aegis_installer_auto_v2.py", "lib/aegis_initrd_policy.py",
                                   "lib/aegis_initrd_classic.py", "lib/aegis-auto-terminal-hook",
                                   "lib/aegis_toml_loader.py",
                                   "lib/aegis-client-gateway-slice.conf")):
                        mode = 0o500
                    else:
                        mode = 0o755
                else:
                    name = relative.removeprefix("etc/systemd/system/")
                    content = (ROOT / "packaging/systemd" / name).read_bytes()
                    mode = 0o644
                path = staged / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
                path.chmod(mode)
            script = "\n".join(function(source, name) for name in
                               ("write_client_removal_hook", "write_client_preinst", "write_postinst",
                                "write_prerm", "write_postrm",
                                "write_client_upgrade_roster"))
            command = (script + "\nwrite_client_preinst " + shlex.quote(str(debian / "preinst")) +
                       "\nwrite_postinst " + shlex.quote(str(debian / "postinst")) +
                       " aegis-client\nwrite_prerm " + shlex.quote(str(debian / "prerm")) +
                       " aegis-client\nwrite_postrm " + shlex.quote(str(debian / "postrm")) +
                       " aegis-client\nwrite_client_upgrade_roster " +
                       shlex.quote(str(staged)) + " " + shlex.quote(str(debian)) + "\n")
            generated = bash_script(command, cwd=ROOT,
                                       capture_output=True, timeout=10,
                                       env={"PATH": "/usr/bin:/bin", "ROOT": str(ROOT), "VERSION": "0.3.50-100"})
            self.assertEqual(generated.returncode, 0, generated.stderr.decode()[:1000])
            preinst = (debian / "preinst").read_text()
            postinst = (debian / "postinst").read_text()
            compile(preinst, str(debian / "preinst"), "exec")
            subprocess.run(["bash", "-n", str(debian / "postinst")],
                           check=True, capture_output=True, timeout=5)
            self.assertEqual(stat.S_IMODE((debian / "preinst").stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE((debian / "postinst").stat().st_mode), 0o755)
            embedded = []
            for body in (preinst, postinst):
                encoded = re.search(r"json\.loads\((['\"].*['\"])\)", body)
                self.assertIsNotNone(encoded)
                embedded.append(json.loads(ast.literal_eval(encoded.group(1))))
            self.assertEqual(embedded[0], embedded[1])
            for hook in ("prerm", "postrm"):
                body = (debian / hook).read_text()
                compile(body, str(debian / hook), "exec")
                encoded = re.search(r"json\.loads\((['\"].*['\"])\)", body)
                removal = json.loads(ast.literal_eval(encoded.group(1)))
                self.assertEqual(removal, {**embedded[0], "package_version": "0.3.50-100"})
                self.assertIn("source_bytes", body)
            self.assertEqual(set(embedded[0]["files"]), set(expected))
            self.assertEqual(embedded[0]["install_sha256"],
                             hashlib.sha256((ROOT / "install.sh").read_bytes()).hexdigest())
            for relative, record in embedded[0]["files"].items():
                path = staged / relative
                if relative in ("usr/local/bin/aegis-client", "usr/local/bin/aegis-debian13"):
                    original = path
                elif relative == "usr/local/lib/aegis/helpers/lib/aegis-auto-terminal-hook":
                    original = ROOT / "packaging/systemd/system-shutdown/aegis-auto-terminal-hook"
                elif relative == "usr/local/lib/aegis/helpers/lib/aegis-client-gateway-slice.conf":
                    original = ROOT / "packaging/systemd/aegis-client-gateway-slice.conf"
                elif relative.startswith("usr/local/lib/aegis/helpers/"):
                    original = ROOT / "scripts" / relative.removeprefix("usr/local/lib/aegis/helpers/")
                else:
                    original = ROOT / "packaging/systemd" / relative.removeprefix("etc/systemd/system/")
                self.assertEqual(record, {
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    "mode": stat.S_IMODE(path.stat().st_mode),
                    "retained_mode": installer_retained_mode(
                        'bin/' + relative.removeprefix('usr/local/') if relative.startswith('usr/local/bin/') else str(original.relative_to(ROOT)), original.stat().st_mode)})
            self.assertIn("verify-retired-successor", preinst)
            self.assertIn("verify-retired-passive-successor", preinst)
            self.assertIn("b'passive-package-preinst.json', 1", preinst)
            self.assertIn("rename = libc.renameat2", preinst)
            self.assertIn("pass_fds=(9, 10)", preinst)
            self.assertIn("/run/aegis-auto-install.lock", preinst)
            self.assertIn("/var/lib/aegis-install/client/device-guard.conf.lock", preinst)
            self.assertIn("PY_AUTO_PACKAGE_READBACK", postinst)


# The same bytes from a private copy: the module loader refuses a checkout
# another user owns (see private_uninstall_fixture).
UNINSTALL = private_uninstall()
# Stand c (11 Nov, DEB r1180, Ubuntu 24.04): the package, then its own
# install.sh (explicit device role, FORCE=1), then `apt purge aegis-client`.
# `aegis-ubuntu-uninstall.sh verify` failed with these 30 leftovers; the
# slice copy was also created but verify's aegis-* glob did not see it.
STAND_C_TREES = ("etc/aegis/client", "var/lib/aegis-client", "var/log/aegis-client",
                 "usr/local/lib/aegis")
STAND_C_BACKUPS = (
    "usr/local/bin/aegis-client.bak.20261111023413",
    "usr/local/bin/aegis-debian13.bak.20261111023413",
    "etc/default/aegis-client.bak.20261111023417",
    *("etc/systemd/system/%s.bak.20261111023414" % unit for unit in (
        "aegis-auto-gateway-apply.service", "aegis-auto-gateway-authority.service",
        "aegis-auto-gateway-boot-fence.service", "aegis-auto-gateway-boot-recover.service",
        "aegis-auto-gateway-identity.service", "aegis-auto-gateway-optout.service",
        "aegis-auto-gateway-recover.service", "aegis-auto-gateway-sockets.service",
        "aegisgateway.slice")),
    *("etc/systemd/system/%s.bak.20261111023416" % unit for unit in (
        "aegis-auto-capture-topology.service", "aegis-auto-clean-shutdown.service",
        "aegis-auto-config.service", "aegis-auto-guardian-watchdog.service",
        "aegis-auto-guardian.service", "aegis-auto-terminal-a@.service",
        "aegis-auto-terminal-b@.service", "aegis-auto-terminal-observer.service",
        "aegis-auto-terminal-transition.service", "aegis-auto-trace-rollback-actor.service",
        "aegis-auto-trace-rollback.service", "aegis-auto-trace-rollback.timer",
        "aegis-auto-witness-topology.service", "aegis-device-dhcp-refresh.service",
        "aegis-device-dhcp-refresh.timer", "aegis-foreign-policy-monitor.service")),
    # Stand c' (r1181: remove, reinstall with the postinst resume, purge) left
    # a second series of the binary, /etc/default and gateway unit copies.
    "usr/local/bin/aegis-client.bak.20261111031502",
    "etc/default/aegis-client.bak.20261111031504",
    "etc/systemd/system/aegis-auto-gateway-apply.service.bak.20261111031503",
    # A later forced reapply also keeps the rendered client unit.
    "etc/systemd/system/aegis-client.service.bak.20261111030000",
)
STAND_C_FILES = (
    "etc/aegis/client/aegis.toml", "etc/aegis/client/ca.pem", "etc/aegis/client/inner-ca.pem",
    "etc/aegis/client/aegis.toml.aegis-wide-bak", "var/lib/aegis-client/state.json",
    "var/log/aegis-client/runtime-events.jsonl",
    "usr/local/lib/aegis/helpers/wide-state.json",
    "usr/local/lib/aegis/helpers/lib/root-state.sh.bak.20261111023413",
    "usr/local/lib/aegis/helpers/aegis-device-egress-guard.sh.bak.20261111023415",
    "usr/local/lib/aegis/helpers/lib/aegis_gateway_tomli/__init__.py.bak.20261111023414",
)
IDENTITY_FILES = ("device.key", "device.pem", "enrolled-residue.json", "residue-install.sh",
                  "residue-bundle.json")
# Never client residue: other names, other roles, other formats, the floor.
KEPT = (
    "var/lib/aegis-install/releases/floor.json",
    "etc/systemd/system/other.service.bak.20261111023416",
    "etc/systemd/system/aegis-auto-config.service.bak.20261111023416.orig",
    "etc/default/aegis-client.bak.2026111102341",
    "usr/local/bin/aegis-client-other.bak.20261111023413",
    "usr/local/bin/aegis-debian13-other.bak.20261111023413",
    "usr/local/bin/aegis-server",
    "etc/aegis/server/aegis-server.toml",
    "opt/unrelated/sentinel",
)


def generated_postrm(root):
    """Execute the actual generated client postrm with host paths under root."""
    from test_removal_after_update import load_removal_hook
    namespace, _reporter = load_removal_hook(root, "postrm")
    return namespace


def run_verify(root):
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C",
           "AEGIS_UNINSTALL_FAKE_ROOT": str(root)}
    done = subprocess.run(["bash", str(UNINSTALL), "verify"], env=env, capture_output=True,
                          text=True, timeout=60)
    return done.returncode, done.stdout + done.stderr


class ClientPurgeLeavesNoInstallationResidue(unittest.TestCase):
    """apt purge (postrm purge) ends with the product's own verify PASS.

    remove keeps the client files: resume after remove needs the sealed config
    beside the retained identity. purge erases the key (owner decision, 8 Nov),
    keeps the release floor and touches only exact AEGIS client names.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="aegis-purge-clean-")
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name).resolve()
        self.root = base / "root"
        self.outside = base / "outside"
        self.root.mkdir(mode=0o700)
        self.root.chmod(0o700)
        self.outside.mkdir()
        (self.outside / "sentinel").write_text("outside the client tree\n")
        for name in (*STAND_C_FILES, *STAND_C_BACKUPS, *KEPT):
            self.put(name)
        identity = self.root / "var/lib/aegis-identity/client"
        for name in IDENTITY_FILES:
            self.put("var/lib/aegis-identity/client/" + name, mode=0o600)
        identity.chmod(0o700)
        (self.root / "var/lib/aegis-client/escape").symlink_to(self.outside)

    def put(self, name, data=b"synthetic\n", mode=0o644):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(mode)
        return path

    def assert_kept(self):
        for name in KEPT:
            self.assertTrue((self.root / name).is_file(), name)
        self.assertTrue((self.outside / "sentinel").is_file())

    def identity_snapshot(self):
        result = {}
        for name in IDENTITY_FILES:
            path = self.root / "var/lib/aegis-identity/client" / name
            info = path.stat()
            result[name] = (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
                            info.st_size, path.read_bytes())
        return result

    def set_service_tree_custody(self, hook, uid, gid):
        """Model service metadata by inode; keep real fd-relative IO without root."""
        custody = {}
        config = (self.root / "etc/aegis/client").stat()
        custody[config.st_dev, config.st_ino] = (os.getuid(), gid)
        for name in ("var/lib/aegis-client", "var/log/aegis-client"):
            self.put(name + "/private/runtime.json")
            for directory, _dirs, _files in os.walk(self.root / name):
                info = Path(directory).stat()
                custody[info.st_dev, info.st_ino] = (uid, gid)

        if os.geteuid() == 0:
            # CI still exercises real chown, including service-owned children.
            os.chown(self.root / "etc/aegis/client", 0, gid)
            for name in ("var/lib/aegis-client", "var/log/aegis-client"):
                for directory, _dirs, _files in os.walk(self.root / name):
                    os.chown(directory, uid, gid)
            return

        def metadata(info):
            pair = custody.get((info.st_dev, info.st_ino))
            if pair is None:
                return info
            values = {key: getattr(info, key) for key in dir(info) if key.startswith("st_")}
            values.update(st_uid=pair[0], st_gid=pair[1])
            return SimpleNamespace(**values)

        view = SimpleNamespace(**vars(os))
        view.stat = lambda *args, **kwargs: metadata(os.stat(*args, **kwargs))
        view.fstat = lambda *args, **kwargs: metadata(os.fstat(*args, **kwargs))
        hook["os"] = hook["FS"]["os"] = view

    def set_service_identity(self, hook, name, uid, gid):
        """One synthetic NSS snapshot for both independent admission layers."""
        account = SimpleNamespace(pw_name=name, pw_uid=uid, pw_gid=gid,
                                  pw_dir="/var/lib/aegis-client",
                                  pw_shell="/usr/sbin/nologin")
        group = SimpleNamespace(gr_name=name, gr_gid=gid, gr_mem=[])

        def lookup(expected, row):
            def get(key):
                if key != expected:
                    raise KeyError(key)
                return row
            return get

        passwd = SimpleNamespace(getpwnam=lookup(name, account),
                                 getpwuid=lookup(uid, account), getpwall=lambda: [account])
        hook["pwd"] = hook["FS"]["pwd"] = passwd
        hook["grp"] = SimpleNamespace(getgrnam=lookup(name, group),
                                     getgrgid=lookup(gid, group), getgrall=lambda: [group])
        view = SimpleNamespace(**vars(hook["os"]))
        view.getgrouplist = lambda user, primary: [gid] if (user, primary) == (name, gid) else []
        hook["os"] = hook["FS"]["os"] = view
        self.assertEqual(hook["_client_service_ids"](), {(uid, gid)})
        self.assertEqual(hook["FS"]["owners_for"]("var/lib/aegis-client"),
                         frozenset({os.geteuid(), uid}))

    def test_plain_purge_passes_the_products_verify(self):
        rc, out = run_verify(self.root)
        self.assertEqual(rc, 1, out)
        for name in (*STAND_C_TREES, *STAND_C_BACKUPS):
            self.assertIn("verify=leftover path=/" + name + "\n", out)
        generated_postrm(self.root)["postrm_cleanup"]("purge")
        rc, out = run_verify(self.root)
        self.assertEqual(rc, 0, out)
        self.assertIn("verify=PASS leftovers=0 scope=client-installation", out)
        for name in (*STAND_C_TREES, *STAND_C_BACKUPS, *STAND_C_FILES):
            self.assertFalse(os.path.lexists(self.root / name), name)
        self.assertFalse(os.path.lexists(self.root / "var/lib/aegis-identity/client"))
        self.assert_kept()
        self.assertIn("retained_state=release-floor path=/var/lib/aegis-install/releases "
                      "status=present", out)

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0,
                         "requires root for service-owned Linux purge fixtures")
    def test_service_owned_aegis_trees_require_the_exact_admitted_identity(self):
        identity = self.identity_snapshot()
        hook = generated_postrm(self.root)
        self.set_service_tree_custody(hook, 37, 37)
        hook["pwd"] = SimpleNamespace(getpwall=lambda: [], getpwnam=mock.Mock(side_effect=KeyError))
        hook["grp"] = SimpleNamespace(getgrall=lambda: [])
        with self.assertRaisesRegex(ValueError, "^AEGIS removal refused:"):
            hook["postrm_cleanup"]("purge")
        self.assertEqual(self.identity_snapshot(), identity)
        for name in (*STAND_C_FILES, *STAND_C_BACKUPS, *STAND_C_TREES):
            self.assertTrue(os.path.lexists(self.root / name), name)
        self.set_service_identity(hook, "aegis", 37, 37)
        hook["postrm_cleanup"]("purge")
        self.assertEqual(run_verify(self.root)[0], 0)
        self.assert_kept()

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0,
                         "requires root for service-owned Linux purge fixtures")
    def test_service_owned_aegis_svc_trees_are_fully_purged(self):
        hook = generated_postrm(self.root)
        self.set_service_tree_custody(hook, 38, 38)
        self.set_service_identity(hook, "aegis-svc", 38, 38)
        hook["postrm_cleanup"]("purge")
        self.assertEqual(run_verify(self.root)[0], 0)
        self.assert_kept()

    def test_foreign_runtime_uid_refuses_even_with_the_service_group(self):
        identity = self.identity_snapshot()
        hook = generated_postrm(self.root)
        self.set_service_tree_custody(hook, 39, 37)
        self.set_service_identity(hook, "aegis", 37, 37)
        with self.assertRaisesRegex(ValueError, "/var/lib/aegis-client has unsafe ownership"):
            hook["postrm_cleanup"]("purge")
        self.assertEqual(self.identity_snapshot(), identity)
        for name in (*STAND_C_FILES, *STAND_C_BACKUPS, *STAND_C_TREES):
            self.assertTrue(os.path.lexists(self.root / name), name)
        self.assert_kept()

    def test_service_owner_missing_from_eraser_nss_refuses_before_any_deletion(self):
        identity = self.identity_snapshot()
        hook = generated_postrm(self.root)
        self.set_service_tree_custody(hook, 37, 37)
        self.set_service_identity(hook, "aegis", 37, 37)
        hook["FS"]["pwd"] = SimpleNamespace(getpwnam=mock.Mock(side_effect=KeyError))
        with self.assertRaisesRegex(ValueError, "documented service account"):
            hook["postrm_cleanup"]("purge")
        self.assertEqual(self.identity_snapshot(), identity)
        for name in (*STAND_C_FILES, *STAND_C_BACKUPS, *STAND_C_TREES):
            self.assertTrue(os.path.lexists(self.root / name), name)
        self.assert_kept()

    def test_service_identity_discovery_refuses_a_uid_alias_after_canonical_row(self):
        hook = generated_postrm(self.root)
        account = SimpleNamespace(pw_name="aegis", pw_uid=37, pw_gid=37,
                                  pw_dir="/var/lib/aegis-client",
                                  pw_shell="/usr/sbin/nologin")
        alias = SimpleNamespace(pw_name="foreign-login", pw_uid=37, pw_gid=37,
                                pw_dir="/srv/foreign-login", pw_shell="/bin/bash")
        group = SimpleNamespace(gr_name="aegis", gr_gid=37, gr_mem=[])

        def getpwnam(name):
            if name != "aegis":
                raise KeyError(name)
            return account

        def getgrnam(name):
            if name != "aegis":
                raise KeyError(name)
            return group

        hook["pwd"] = SimpleNamespace(getpwnam=getpwnam, getpwuid=lambda _uid: account,
                                      getpwall=lambda: [account, alias])
        hook["grp"] = SimpleNamespace(getgrnam=getgrnam, getgrgid=lambda _gid: group,
                                      getgrall=lambda: [group])
        with mock.patch.object(os, "getgrouplist", return_value=[37]):
            self.assertEqual(hook["_client_service_ids"](), set())
            hook["pwd"].getpwall = lambda: [account]
            self.assertEqual(hook["_client_service_ids"](), {(37, 37)})

    def test_remove_keeps_what_resume_after_remove_needs(self):
        generated_postrm(self.root)["postrm_cleanup"]("remove")
        for name in (*STAND_C_FILES, *STAND_C_BACKUPS):
            self.assertTrue((self.root / name).is_file(), name)
        for name in IDENTITY_FILES:
            self.assertTrue((self.root / "var/lib/aegis-identity/client" / name).is_file(), name)
        self.assert_kept()

    def test_purge_after_remove_completes_the_cleanup(self):
        hook = generated_postrm(self.root)
        hook["postrm_cleanup"]("remove")
        hook["postrm_cleanup"]("purge")
        rc, out = run_verify(self.root)
        self.assertEqual(rc, 0, out)
        self.assert_kept()

    def test_backups_match_only_exact_client_names_and_owner(self):
        server = self.put("etc/systemd/system/aegis-server.service.bak.20261111023416")
        legacy = self.put("usr/lib/systemd/system/aegis-client.service.bak.20261111023416")
        generated_postrm(self.root)["postrm_cleanup"]("purge")
        self.assertTrue(server.is_file())
        self.assertFalse(os.path.lexists(legacy))
        self.assertTrue((self.outside / "sentinel").is_file())
        self.assert_kept()

    def test_malformed_exact_backup_refuses_before_any_deletion(self):
        identity = self.identity_snapshot()
        directory = self.root / "etc/systemd/system/aegis-auto-config.service.bak.20261111023417"
        directory.mkdir()
        with self.assertRaisesRegex(ValueError, "^AEGIS removal refused:"):
            generated_postrm(self.root)["postrm_cleanup"]("purge")
        self.assertEqual(self.identity_snapshot(), identity)
        for name in (*STAND_C_FILES, *STAND_C_BACKUPS):
            self.assertTrue(os.path.lexists(self.root / name), name)

    def test_foreign_helper_sibling_refuses_before_any_deletion(self):
        identity = self.identity_snapshot()
        foreign = self.put("usr/local/lib/aegis/manual-extension")
        with self.assertRaisesRegex(ValueError, "^AEGIS removal refused:"):
            generated_postrm(self.root)["postrm_cleanup"]("purge")
        self.assertEqual(self.identity_snapshot(), identity)
        self.assertTrue(foreign.is_file())
        for name in (*STAND_C_FILES, *STAND_C_BACKUPS):
            self.assertTrue(os.path.lexists(self.root / name), name)

    def test_exclusively_client_owned_helper_tree_is_fully_purged(self):
        runtime_leaf = self.put("usr/local/lib/aegis/helpers/private-runtime-extension")
        generated_postrm(self.root)["postrm_cleanup"]("purge")
        self.assertFalse(os.path.lexists(runtime_leaf))
        self.assertFalse(os.path.lexists(self.root / "usr/local/lib/aegis"))

    def test_ubuntu_group_writable_var_log_is_an_accepted_ancestor(self):
        # Ubuntu 24.04 ships /var/log as 0775 root:syslog (observed on a clean install).
        (self.root / "var/log").chmod(0o775)
        generated_postrm(self.root)["postrm_cleanup"]("purge")
        rc, out = run_verify(self.root)
        self.assertEqual(rc, 0, out)
        self.assertFalse(os.path.lexists(self.root / "var/log/aegis-client"))
        self.assertEqual(list((self.root / "var").glob(".aegis-purge-*")), [])
        self.assert_kept()

    def test_group_writable_var_log_swap_after_preflight_refuses_foreign_tree(self):
        log = self.root / "var/log"
        log.chmod(0o775)
        foreign = log / "foreign-owned"
        foreign.mkdir()
        sentinel = foreign / "sentinel"
        sentinel.write_text("foreign log must survive\n")
        identity = self.identity_snapshot()
        hook = generated_postrm(self.root)
        original_preflight = hook["preflight_purge"]

        def swap_after_preflight():
            plan = original_preflight()
            (log / "aegis-client").rename(log / "aegis-client-saved")
            foreign.rename(log / "aegis-client")
            return plan

        hook["preflight_purge"] = swap_after_preflight
        with self.assertRaises(ValueError):
            hook["postrm_cleanup"]("purge")
        self.assertTrue((log / "aegis-client/sentinel").is_file())
        self.assertEqual(self.identity_snapshot(), identity)
        self.assertTrue((log / "aegis-client-saved").is_dir())

    def test_group_writable_var_log_never_finalizes_by_mutable_name(self):
        log = self.root / "var/log"
        log.chmod(0o775)
        foreign = log / "foreign-empty"
        foreign.mkdir()
        hook = generated_postrm(self.root)
        original_rmdir = os.rmdir
        intercepted = []

        def swap_at_final_rmdir(path, *, dir_fd=None):
            if path == "aegis-client" and dir_fd is not None and (
                    os.fstat(dir_fd).st_ino == log.stat().st_ino):
                intercepted.append(True)
                (log / "aegis-client").rename(log / "aegis-client-saved")
                foreign.rename(log / "aegis-client")
            return original_rmdir(path, dir_fd=dir_fd)

        with mock.patch.object(hook["os"], "rmdir", side_effect=swap_at_final_rmdir):
            hook["postrm_cleanup"]("purge")
        self.assertFalse(intercepted, "purge must not rmdir under mutable /var/log")
        self.assertTrue(foreign.is_dir(), "foreign empty directory must survive")

    def test_group_writable_var_log_swap_during_staging_preserves_foreign_tree(self):
        log = self.root / "var/log"
        log.chmod(0o775)
        foreign = log / "foreign-owned"
        foreign.mkdir()
        (foreign / "sentinel").write_text("foreign log must survive\n")
        identity = self.identity_snapshot()
        hook = generated_postrm(self.root)
        original_rename = os.rename
        swapped = []

        def swap_before_stage(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
            if (src == dst == "aegis-client" and src_dir_fd is not None and
                    dst_dir_fd is not None and
                    os.fstat(src_dir_fd).st_ino == log.stat().st_ino):
                swapped.append(True)
                original_rename(log / "aegis-client", log / "aegis-client-saved")
                original_rename(foreign, log / "aegis-client")
            return original_rename(src, dst, src_dir_fd=src_dir_fd,
                                   dst_dir_fd=dst_dir_fd)

        with mock.patch.object(hook["os"], "rename", side_effect=swap_before_stage):
            with self.assertRaisesRegex(ValueError, "unexpected tree preserved"):
                hook["postrm_cleanup"]("purge")
        self.assertTrue(swapped)
        quarantined = list((self.root / "var").glob(
            ".aegis-purge-*/aegis-client/sentinel"))
        self.assertEqual(len(quarantined), 1)
        self.assertEqual(quarantined[0].read_text(), "foreign log must survive\n")
        self.assertEqual(self.identity_snapshot(), identity)

    def test_failure_after_log_staging_reports_retained_path(self):
        (self.root / "var/log").chmod(0o775)
        identity = self.identity_snapshot()
        hook = generated_postrm(self.root)

        def fail_after_stage(_fd, *_args, **_kwargs):
            raise OSError("synthetic purge interruption")

        hook["_purge_open_tree"] = fail_after_stage
        with self.assertRaises(ValueError) as caught:
            hook["postrm_cleanup"]("purge")
        stages = list((self.root / "var").glob(".aegis-purge-*"))
        self.assertEqual(len(stages), 1)
        retained = stages[0] / "aegis-client/runtime-events.jsonl"
        self.assertTrue(retained.is_file())
        self.assertIn("/var/" + stages[0].name, str(caught.exception))
        self.assertEqual(self.identity_snapshot(), identity)

    def test_failure_verifying_staged_log_reports_retained_path(self):
        (self.root / "var/log").chmod(0o775)
        identity = self.identity_snapshot()
        hook = generated_postrm(self.root)
        original_rename = os.rename
        original_stat = os.stat
        moved = []

        def record_stage(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
            result = original_rename(src, dst, src_dir_fd=src_dir_fd,
                                     dst_dir_fd=dst_dir_fd)
            if src == dst == "aegis-client" and src_dir_fd is not None:
                moved.append(True)
            return result

        def fail_stage_check(path, *, dir_fd=None, follow_symlinks=True):
            if moved and path == "aegis-client" and dir_fd is not None:
                raise OSError("synthetic stage verification failure")
            return original_stat(path, dir_fd=dir_fd,
                                 follow_symlinks=follow_symlinks)

        with mock.patch.object(hook["os"], "rename", side_effect=record_stage), \
                mock.patch.object(hook["os"], "stat", side_effect=fail_stage_check):
            with self.assertRaises(ValueError) as caught:
                hook["postrm_cleanup"]("purge")
        self.assertTrue(moved)
        stages = list((self.root / "var").glob(".aegis-purge-*"))
        self.assertEqual(len(stages), 1)
        self.assertTrue((stages[0] / "aegis-client/runtime-events.jsonl").is_file())
        self.assertIn("/var/" + stages[0].name, str(caught.exception))
        self.assertEqual(self.identity_snapshot(), identity)

    def test_log_name_reappearing_after_staging_refuses_and_keeps_identity(self):
        log = self.root / "var/log"
        log.chmod(0o775)
        identity = self.identity_snapshot()
        hook = generated_postrm(self.root)
        original_purge_tree = hook["_purge_open_tree"]
        created = []

        def create_foreign_name(fd, *args, **kwargs):
            if not created:
                foreign = log / "aegis-client"
                foreign.mkdir()
                (foreign / "sentinel").write_text("foreign log must survive\n")
                created.append(True)
            return original_purge_tree(fd, *args, **kwargs)

        hook["_purge_open_tree"] = create_foreign_name
        with self.assertRaisesRegex(ValueError, "protected staging retained") as caught:
            hook["postrm_cleanup"]("purge")
        self.assertTrue(created)
        self.assertIn("log name reappeared", str(caught.exception))
        self.assertIn("/var/log/aegis-client", str(caught.exception))
        self.assertIn("log name reappeared", str(caught.exception.__cause__))
        self.assertEqual((log / "aegis-client/sentinel").read_text(),
                         "foreign log must survive\n")
        self.assertEqual(self.identity_snapshot(), identity)

    def test_world_writable_var_log_and_other_group_writable_ancestors_refuse(self):
        identity = self.identity_snapshot()
        for ancestor, mode in (("var/log", 0o777), ("etc", 0o775), ("var/lib", 0o775)):
            with self.subTest(ancestor=ancestor, mode=oct(mode)):
                path = self.root / ancestor
                original = stat.S_IMODE(path.stat().st_mode)
                path.chmod(mode)
                try:
                    with self.assertRaises(ValueError):
                        generated_postrm(self.root)["postrm_cleanup"]("purge")
                finally:
                    path.chmod(original)
                self.assertEqual(self.identity_snapshot(), identity)
                self.assertTrue((self.root / "etc/aegis/client").is_dir())

    def test_linked_config_ancestor_refuses_without_following_outside(self):
        identity = self.identity_snapshot()
        original = self.root / "etc/aegis"
        moved = self.outside / "aegis-config-parent"
        original.rename(moved)
        original.symlink_to(moved, target_is_directory=True)
        with self.assertRaises(ValueError):
            generated_postrm(self.root)["postrm_cleanup"]("purge")
        self.assertEqual(self.identity_snapshot(), identity)
        self.assertTrue((moved / "client/aegis.toml").is_file())
        self.assertTrue((self.outside / "sentinel").is_file())

    def test_linked_identity_ancestor_refuses_without_erasing_the_key(self):
        original = self.root / "var/lib/aegis-identity"
        moved = self.outside / "aegis-identity"
        original.rename(moved)
        original.symlink_to(moved, target_is_directory=True)
        key = moved / "client/device.key"
        before = (key.stat().st_ino, key.read_bytes())
        with self.assertRaises(ValueError):
            generated_postrm(self.root)["postrm_cleanup"]("purge")
        self.assertEqual((key.stat().st_ino, key.read_bytes()), before)
        for name in (*STAND_C_FILES, *STAND_C_BACKUPS):
            self.assertTrue(os.path.lexists(self.root / name), name)

    def test_linked_backup_ancestor_refuses_without_deleting_outside(self):
        identity = self.identity_snapshot()
        original = self.root / "etc/systemd"
        moved = self.outside / "systemd"
        original.rename(moved)
        original.symlink_to(moved, target_is_directory=True)
        backup = moved / "system/aegis-auto-config.service.bak.20261111023416"
        self.assertTrue(backup.is_file())
        with self.assertRaises(ValueError):
            generated_postrm(self.root)["postrm_cleanup"]("purge")
        self.assertEqual(self.identity_snapshot(), identity)
        self.assertTrue(backup.is_file())
        self.assertTrue((self.outside / "sentinel").is_file())

    def test_every_packaged_unit_and_rendered_client_unit_has_an_exact_backup_name(self):
        source = BUILDER.read_text()
        units = [name.rsplit("/", 1)[1] for name in roster(source, "CLIENT_AUTO_UNIT_PATHS")]
        self.assertIn("aegisgateway.slice", units)
        for unit in (*units, "aegis-client.service", "aegis-device-egress-guard.service",
                     "aegis-wide.service", "aegis-wide-tun-firewall.service",
                     "aegis-legacy-tun-guard.service"):
            self.put("etc/systemd/system/%s.bak.20261111040000" % unit)
        generated_postrm(self.root)["postrm_cleanup"]("purge")
        left = sorted(path.name for path in (self.root / "etc/systemd/system").iterdir()
                      if re.fullmatch(r".+\.bak\.[0-9]{14}", path.name))
        self.assertEqual(left, ["other.service.bak.20261111023416"])

    def test_installer_state_guard_record_or_selected_relay_refuses_before_any_deletion(self):
        # The passive removal fence requires these absent before dpkg runs, so
        # a legitimate purge never meets them; a later installer activation does.
        for blocker in ("var/lib/aegis-install/client/device-guard.conf",
                        "var/lib/aegis-install/client/legacy-tun-guard.conf",
                        "var/lib/aegis-install/client/relay-geneva-profile.json",
                        "var/lib/aegis-install/client/install-manifest.json",
                        "var/lib/aegis-install/client/",
                        "etc/systemd/system/aegis-client.service",
                        "usr/local/lib/aegis/aegis-relay-geneva-profile.sh",
                        "etc/systemd/system/aegis-client.service.d/25-relay-geneva-profile.conf",
                        "run/aegis-relay-geneva/state"):
            with self.subTest(blocker=blocker):
                identity = self.identity_snapshot()
                if blocker.endswith("/"):
                    (self.root / blocker).mkdir(parents=True)
                else:
                    self.put(blocker)
                hook = generated_postrm(self.root)
                with self.assertRaisesRegex(ValueError, "^AEGIS removal refused:"):
                    hook["postrm_cleanup"]("purge")
                for name in (*STAND_C_FILES, *STAND_C_BACKUPS):
                    self.assertTrue((self.root / name).is_file(), name)
                self.assertEqual(self.identity_snapshot(), identity)
                for name in (blocker, "var/lib/aegis-install/client",
                             "etc/systemd/system/aegis-client.service.d", "run/aegis-relay-geneva"):
                    path = self.root / name
                    if path.is_dir():
                        shutil.rmtree(path)
                    elif os.path.lexists(path):
                        path.unlink()
        generated_postrm(self.root)["postrm_cleanup"]("purge")
        self.assertEqual(run_verify(self.root)[0], 0)

    def test_a_linked_client_tree_refuses_and_keeps_its_target(self):
        config = self.root / "etc/aegis/client"
        moved = self.outside / "client-config"
        config.rename(moved)
        config.symlink_to(moved)
        identity = self.identity_snapshot()
        hook = generated_postrm(self.root)
        with self.assertRaisesRegex(ValueError, "^AEGIS removal refused:"):
            hook["postrm_cleanup"]("purge")
        self.assertEqual(self.identity_snapshot(), identity)
        self.assertTrue((moved / "aegis.toml").is_file())
        self.assertTrue(config.is_symlink())
        for name in STAND_C_BACKUPS:
            self.assertTrue((self.root / name).is_file(), name)

    def test_malformed_gateway_archive_refuses_before_any_deletion(self):
        identity = self.identity_snapshot()
        recovery = self.root / "var/lib/aegis-gateway-recovery"
        recovery.mkdir(mode=0o700)
        archive = recovery / ("gateway-enrollment.failed." + "a" * 24)
        archive.mkdir(mode=0o755)
        with self.assertRaises(ValueError):
            generated_postrm(self.root)["postrm_cleanup"]("purge")
        self.assertEqual(self.identity_snapshot(), identity)
        for name in (*STAND_C_FILES, *STAND_C_BACKUPS):
            self.assertTrue(os.path.lexists(self.root / name), name)

    def test_purge_hook_order_and_the_production_root(self):
        source = BUILDER.read_text()
        program = source.split("<<'PY_REMOVAL'\n", 1)[1].split("\nPY_REMOVAL\n", 1)[0]
        tree = ast.parse(program)
        constants = {node.targets[0].id: ast.unparse(node.value) for node in tree.body
                     if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
        self.assertEqual(constants.get("PURGE_ROOT"), "Path('/')")
        cleanup = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                       and node.name == "postrm_cleanup")
        purge = next(node for node in cleanup.body if isinstance(node, ast.If)
                     and ast.unparse(node.test) == "action == 'purge'")
        # The identity goes before the gateway's empty-directory pass, so its
        # parent /var/lib/aegis-identity is empty there (r1203/r1205 kept it).
        # CHG-2026-11-14-21: the boot policy uninstall is the first mutation
        # after the global preflight; its private backups go before the empty
        # /var/lib/aegis-install pass.
        self.assertEqual([ast.unparse(statement) for statement in purge.body],
                         ["plans = preflight_purge()", "uninstall_boot_policy(plans[5])",
                          "purge_client_installation(plans[1])",
                          "erase_device_identity(plans[0])", "purge_completed_receipts(plans[3])",
                          "purge_boot_policy(plans[5])",
                          "purge_gateway_retained(plans[2])", "remove_created_parents(plans[4])"])

    def put_receipt(self, prefix, nonce):
        top = Path("var/lib") / (prefix + nonce)
        for name in RECEIPT_FILES:
            self.put(str(top / name), mode=0o600)
        for current, _dirnames, _filenames in os.walk(self.root / top):
            os.chmod(current, 0o700)
        return self.root / top

    def receipts(self):
        return sorted(entry.name for entry in (self.root / "var/lib").iterdir()
                      if re.fullmatch(r"aegis-auto-(?:passive-)?uninstall-completed-[0-9a-f]{32}",
                                      entry.name))

    def test_purge_erases_completed_receipts_and_the_empty_identity_parent(self):
        """r1203/r1205 amd64+arm64, apt remove then apt purge: two passive
        receipts (config, CA and bundle certificates, event log, recovery
        scripts) and an empty 0700 /var/lib/aegis-identity remained."""
        self.put_receipt(PASSIVE_RECEIPT, "ab" * 16)
        self.put_receipt(PASSIVE_RECEIPT, "cd" * 16)
        self.put_receipt(ACTIVE_RECEIPT, "ef" * 16)
        (self.root / "var/lib/aegis-identity").chmod(0o700)
        generated_postrm(self.root)["postrm_cleanup"]("purge")
        self.assertEqual(self.receipts(), [])
        self.assertFalse(os.path.lexists(self.root / "var/lib/aegis-identity"))
        self.assertTrue((self.root / "var/lib").is_dir())
        rc, out = run_verify(self.root)
        self.assertEqual(rc, 0, out)
        self.assert_kept()

    def test_remove_keeps_the_key_the_receipts_and_the_data(self):
        receipt = self.put_receipt(PASSIVE_RECEIPT, "ab" * 16)
        before = sorted(path.relative_to(receipt) for path in receipt.rglob("*"))
        generated_postrm(self.root)["postrm_cleanup"]("remove")
        self.assertEqual(sorted(path.relative_to(receipt) for path in receipt.rglob("*")), before)
        for name in (*STAND_C_FILES, *STAND_C_BACKUPS):
            self.assertTrue((self.root / name).is_file(), name)
        for name in IDENTITY_FILES:
            self.assertTrue((self.root / "var/lib/aegis-identity/client" / name).is_file(), name)
        self.assert_kept()

    def test_hard_linked_receipt_secret_refuses_before_any_deletion(self):
        identity = self.identity_snapshot()
        receipt = self.put_receipt(PASSIVE_RECEIPT, "ab" * 16)
        secret = receipt / "backup/generic/generic-00/device.key"
        secret.write_bytes(b"synthetic key\n")
        secret.chmod(0o600)
        os.link(secret, self.outside / "device.key.alias")
        with self.assertRaises(ValueError):
            generated_postrm(self.root)["postrm_cleanup"]("purge")
        self.assertEqual(self.identity_snapshot(), identity)
        self.assertTrue(secret.is_file())
        self.assertTrue((receipt / "aegis.toml").is_file())
        for name in (*STAND_C_FILES, *STAND_C_BACKUPS):
            self.assertTrue(os.path.lexists(self.root / name), name)

    def test_purge_erases_the_journal_it_archives(self):
        """Plain purge archives the passive journal (the barrier clears by one
        rename), then erases that archive; remove keeps it."""
        source = BUILDER.read_text()
        program = source.split("<<'PY_REMOVAL'\n", 1)[1].split("\nPY_REMOVAL\n", 1)[0]
        main = next(node for node in ast.parse(program).body
                    if isinstance(node, ast.FunctionDef) and node.name == "main")
        text = ast.unparse(main)
        archive = text.index("coordinator.passive_package_postrm(EXPECTED, action)")
        self.assertIn("purge_completed_receipts()", text[archive:])
        branch = text[archive:]
        self.assertRegex(branch, r"if action != 'purge':\n\s+postrm_cleanup\(action\)\n"
                                 r"\s+else:\n\s+purge_completed_receipts\(\)")

    def empty_usr_local_bin(self):
        for name in ("usr/local/bin/aegis-server",
                     "usr/local/bin/aegis-client-other.bak.20261111023413", "usr/local/bin/aegis-debian13-other.bak.20261111023413"):
            (self.root / name).unlink()

    def test_debian13_backup_is_client_residue_and_a_renamed_copy_is_not(self):
        generated_postrm(self.root)["postrm_cleanup"]("purge")
        self.assertFalse((self.root / "usr/local/bin/aegis-debian13.bak.20261111023413").exists())
        self.assertTrue((self.root / "usr/local/bin/aegis-debian13-other.bak.20261111023413").is_file())
    def test_purge_keeps_shared_parents_it_did_not_create(self):
        self.empty_usr_local_bin()
        generated_postrm(self.root)["postrm_cleanup"]("purge")
        self.assertTrue((self.root / "usr/local/bin").is_dir())
        self.assertEqual(list((self.root / "usr/local/bin").iterdir()), [])
        self.assertTrue((self.root / "usr/local/lib").is_dir())

    def test_purge_removes_an_empty_parent_only_if_the_preinst_created_it(self):
        self.empty_usr_local_bin()
        (self.root / "srv").mkdir()
        self.put(CREATED_PARENTS, b"/usr/local/bin\n/usr/local/lib\n/etc\n/srv\n", 0o600)
        (self.root / CREATED_PARENTS).parent.chmod(0o700)
        generated_postrm(self.root)["postrm_cleanup"]("purge")
        self.assertFalse(os.path.lexists(self.root / "usr/local/bin"))
        self.assertFalse(os.path.lexists(self.root / "usr/local/lib"))
        # Not recorded, not empty, or not a shared parent of this package.
        self.assertTrue((self.root / "usr/local").is_dir())
        self.assertTrue((self.root / "etc").is_dir())
        self.assertTrue((self.root / "srv").is_dir())
        self.assertFalse(os.path.lexists((self.root / CREATED_PARENTS).parent))

    def test_a_broken_created_parent_record_refuses_before_any_deletion(self):
        """Review int2 finding 3: a record that is a hard link, larger than
        64 KiB or not ASCII refused only after the client, its key and its
        receipts were gone, and a second purge failed the same way."""
        identity = self.identity_snapshot()
        receipt = self.put_receipt(PASSIVE_RECEIPT, "ab" * 16)
        record = self.root / CREATED_PARENTS
        for case in ("hard-link", "oversized", "not-ascii"):
            with self.subTest(case=case):
                if os.path.lexists(record):
                    record.unlink()
                for stray in self.outside.glob("record-alias*"):
                    stray.unlink()
                if case == "hard-link":
                    self.put(CREATED_PARENTS, b"/usr/local/bin\n", 0o600)
                    os.link(record, self.outside / "record-alias")
                elif case == "oversized":
                    self.put(CREATED_PARENTS, b"/usr/local/bin\n" * 5000, 0o600)
                else:
                    self.put(CREATED_PARENTS, "/usr/local/bin\n/\u00fcsr\n".encode(), 0o600)
                record.parent.chmod(0o700)
                with self.assertRaisesRegex(ValueError, "created-directory record"):
                    generated_postrm(self.root)["postrm_cleanup"]("purge")
                self.assertEqual(self.identity_snapshot(), identity)
                self.assertTrue((receipt / "aegis.toml").is_file())
                for name in (*STAND_C_FILES, *STAND_C_BACKUPS, *STAND_C_TREES):
                    self.assertTrue(os.path.lexists(self.root / name), name)
                self.assertTrue(record.is_file())

    def put_dpkg_postrm(self, package):
        info = self.root / "var/lib/dpkg/info"
        info.mkdir(parents=True, exist_ok=True)
        (info / (package + ".postrm")).write_text("#!/bin/sh\nexit 0\n")

    def test_a_parent_another_aegis_package_still_fills_is_handed_to_it(self):
        """Review int2 finding 4: the record survives this purge while
        another AEGIS package dpkg still knows keeps files in the parent."""
        for name in STAND_C_BACKUPS:
            if name.startswith("usr/local/bin/"):
                (self.root / name).unlink()
        for name in ("usr/local/bin/aegis-client-other.bak.20261111023413", "usr/local/bin/aegis-debian13-other.bak.20261111023413"):
            (self.root / name).unlink()
        self.put(CREATED_PARENTS, b"/usr/local/bin\n/usr/local/lib\n", 0o600)
        (self.root / CREATED_PARENTS).parent.chmod(0o700)
        self.put_dpkg_postrm("aegis-server")
        generated_postrm(self.root)["postrm_cleanup"]("purge")
        # The server binary still fills /usr/local/bin: it stays and the
        # server's record now names it. /usr/local/lib was emptied and goes.
        self.assertTrue((self.root / "usr/local/bin/aegis-server").is_file())
        heir = self.root / "var/lib/aegis-package/aegis-server.created-dirs"
        self.assertEqual(heir.read_text(), "/usr/local/bin\n")
        self.assertEqual(stat.S_IMODE(heir.stat().st_mode), 0o600)
        self.assertFalse(os.path.lexists(self.root / CREATED_PARENTS))
        self.assertFalse(os.path.lexists(self.root / "usr/local/lib"))
        self.assertEqual(run_verify(self.root)[0], 0)

    def test_without_another_known_aegis_package_a_filled_parent_is_left_alone(self):
        self.put(CREATED_PARENTS, b"/usr/local/bin\n", 0o600)
        (self.root / CREATED_PARENTS).parent.chmod(0o700)
        generated_postrm(self.root)["postrm_cleanup"]("purge")
        self.assertTrue((self.root / "usr/local/bin/aegis-server").is_file())
        self.assertFalse(os.path.lexists(self.root / "var/lib/aegis-package"))

    def test_abort_install_removes_what_the_preinst_created(self):
        identity = self.identity_snapshot()
        self.empty_usr_local_bin()
        for name in STAND_C_BACKUPS:
            if name.startswith("usr/local/bin/"):
                (self.root / name).unlink()
        self.put(CREATED_PARENTS, b"/usr/local/bin\n", 0o600)
        (self.root / CREATED_PARENTS).parent.chmod(0o700)
        hook = generated_postrm(self.root)
        hook["sys"] = SimpleNamespace(argv=["postrm", "abort-install"], platform=sys.platform)
        hook["main"]()
        self.assertFalse(os.path.lexists(self.root / "usr/local/bin"))
        self.assertFalse(os.path.lexists((self.root / CREATED_PARENTS).parent))
        self.assertEqual(self.identity_snapshot(), identity)
        for name in STAND_C_FILES:
            self.assertTrue((self.root / name).is_file(), name)

    def test_verify_reports_and_the_wrapper_purge_erases_receipts_and_identity_parent(self):
        """The r1203/r1205 leftovers are verify leftovers; the public purge
        erases them as well."""
        for name in IDENTITY_FILES:
            (self.root / "var/lib/aegis-identity/client" / name).unlink()
        (self.root / "var/lib/aegis-identity/client").rmdir()
        (self.root / "var/lib/aegis-identity").chmod(0o700)
        for nonce in ("ab", "cd"):
            self.put_receipt(PASSIVE_RECEIPT, nonce * 16)
        rc, out = run_verify(self.root)
        self.assertEqual(rc, 1, out)
        for nonce in ("ab", "cd"):
            self.assertIn("verify=leftover path=/var/lib/" + PASSIVE_RECEIPT + nonce * 16 + "\n",
                          out)
        self.assertIn("verify=leftover path=/var/lib/aegis-identity\n", out)
        env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C",
               "AEGIS_UNINSTALL_FAKE_ROOT": str(self.root),
               "AEGIS_UNINSTALL_SKIP_ROOT_CHECK": "1"}
        (self.root / "var/lib/aegis-client/escape").unlink()
        done = subprocess.run(["bash", str(UNINSTALL), "purge"], env=env, capture_output=True,
                              text=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.receipts(), [])
        self.assertFalse(os.path.lexists(self.root / "var/lib/aegis-identity"))
        self.assertIn("verify=PASS leftovers=0", done.stdout)

    def test_verify_reports_and_the_wrapper_purge_removes_the_slice_backup(self):
        slice_backup = "etc/systemd/system/aegisgateway.slice.bak.20261111023414"
        rc, out = run_verify(self.root)
        self.assertIn("verify=leftover path=/" + slice_backup + "\n", out)
        env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C",
               "AEGIS_UNINSTALL_FAKE_ROOT": str(self.root),
               "AEGIS_UNINSTALL_SKIP_ROOT_CHECK": "1"}
        (self.root / "var/lib/aegis-client/escape").unlink()
        done = subprocess.run(["bash", str(UNINSTALL), "purge"], env=env, capture_output=True,
                              text=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("cleanup=install-backup path=/" + slice_backup + "\n", done.stdout)
        self.assertFalse(os.path.lexists(self.root / slice_backup))
        self.assertIn("verify=PASS leftovers=0", done.stdout)


def preinst_scope(root):
    """The actual generated client preinst functions with its paths below root."""
    generated = function(BUILDER.read_text(), "write_client_preinst")
    program = re.search(r"<<'PY'\n(.*?)\nPY", generated, re.DOTALL).group(1)
    definitions = [node for node in ast.parse(program).body if isinstance(node, ast.FunctionDef)]
    namespace = {"os": os, "stat": stat, "json": json, "re": re, "sys": sys}
    exec(compile(ast.Module(body=definitions, type_ignores=[]),
                 "<generated client preinst>", "exec"), namespace)
    namespace.update(SHARED_PARENTS=CLIENT_SHARED_PARENTS, PACKAGE_ROOT=str(root),
                     CREATED_PARENTS=CREATED_PARENTS)
    return namespace


def builder_region():
    """Builder functions after the hook writers: the package assembly steps."""
    source = BUILDER.read_text()
    start = source.index("\nwrite_md5sums() {\n") + 1
    return source[start:source.index("\nbuild_package() {\n", start) + 1]


def stock_root(base, absent=(), parents=CLIENT_SHARED_PARENTS):
    """A root with the stock shared directories; only /usr/local/bin is empty."""
    root = base / "root"
    for name in (*parents, "/var/lib", "/usr/local/etc"):
        if name not in absent:
            (root / name.lstrip("/")).mkdir(parents=True, exist_ok=True)
    for name in parents:
        if name not in absent and name != "/usr/local/bin":
            (root / name.lstrip("/") / "stock-sentinel").write_text("stock\n")
    for current, _dirnames, _filenames in os.walk(root):
        os.chmod(current, 0o755)
    return root


DPKG_ROOT_RUN = (sys.platform.startswith("linux") and
                 all(shutil.which(tool) for tool in ("dpkg", "dpkg-deb", "fakeroot")))


class SharedParentsStayOutsideThePackage(unittest.TestCase):
    """r1203/r1205 amd64+arm64: apt purge aegis-client removed /usr/local/bin.

    The DEB listed every parent directory, and dpkg removes a listed directory
    no other package lists once it is empty. Stock Ubuntu creates /usr/local/*
    in base-files postinst, so AEGIS was its only dpkg owner.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="aegis-shared-parents-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.base.chmod(0o700)

    def test_preinst_creates_and_records_only_an_absent_shared_parent(self):
        root = stock_root(self.base, absent=("/usr/local/bin",))
        scope = preinst_scope(root)
        scope["ensure_shared_parents"]()
        created = root / "usr/local/bin"
        self.assertTrue(created.is_dir() and not created.is_symlink())
        self.assertEqual(stat.S_IMODE(created.stat().st_mode), 0o755)
        record = root / CREATED_PARENTS
        self.assertEqual(record.read_text(), "/usr/local/bin\n")
        self.assertEqual(stat.S_IMODE(record.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(record.parent.stat().st_mode), 0o700)
        scope["ensure_shared_parents"]()
        self.assertEqual(record.read_text(), "/usr/local/bin\n")

    def test_preinst_on_a_stock_root_creates_and_records_nothing(self):
        root = stock_root(self.base)
        preinst_scope(root)["ensure_shared_parents"]()
        self.assertFalse(os.path.lexists((root / CREATED_PARENTS).parent))
        self.assertEqual(list((root / "usr/local/bin").iterdir()), [])

    def test_preinst_creates_parents_after_admission_for_install_and_upgrade(self):
        generated = function(BUILDER.read_text(), "write_client_preinst")
        program = re.search(r"<<'PY'\n(.*?)\nPY", generated, re.DOTALL).group(1)
        guarded = next(node for node in ast.parse(program).body if isinstance(node, ast.Try))
        body = [ast.unparse(statement) for statement in guarded.body]
        self.assertIn("main()", body)
        self.assertEqual(body[body.index("main()") + 1:],
                         ["if ACTION in ('install', 'upgrade'):\n    ensure_shared_parents()"])

    def test_server_hooks_create_record_and_remove_only_their_own_parent(self):
        source = BUILDER.read_text()
        hooks = self.base / "DEBIAN"
        hooks.mkdir()
        script = (function(source, "write_postrm") + "\n" + builder_region() +
                  "\nwrite_server_preinst %s\nwrite_postrm %s aegis-server\n"
                  "write_shared_parents %s '[\"/usr\", \"/usr/local\", \"/usr/local/bin\"]'\n"
                  % (shlex.quote(str(hooks / "preinst")), shlex.quote(str(hooks / "postrm")),
                     shlex.quote(str(hooks))))
        generated = bash_script(script, capture_output=True, text=True,
                                   timeout=30, env={"PATH": "/usr/bin:/bin", "ROOT": str(ROOT)})
        self.assertEqual(generated.returncode, 0, generated.stderr)
        for name in ("preinst", "postrm"):
            self.assertNotIn("AEGIS_SHARED_PARENTS", (hooks / name).read_text())
        stub = self.base / "stub"
        stub.mkdir()
        for tool in ("systemctl", "systemd-tmpfiles"):
            (stub / tool).write_text("#!/bin/sh\nexit 0\n")
            (stub / tool).chmod(0o755)

        def hook(name, root, *args):
            env = {"PATH": "%s:/usr/bin:/bin" % stub, "DPKG_ROOT": str(root)}
            done = subprocess.run(["sh", str(hooks / name), *args], capture_output=True,
                                  text=True, timeout=30, env=env)
            self.assertEqual(done.returncode, 0, done.stderr)

        record = "var/lib/aegis-package/aegis-server.created-dirs"
        root = stock_root(self.base, absent=("/usr/local/bin",))
        hook("preinst", root, "install")
        self.assertTrue((root / "usr/local/bin").is_dir())
        self.assertEqual((root / record).read_text(), "/usr/local/bin\n")
        hook("postrm", root, "remove")
        self.assertTrue((root / "usr/local/bin").is_dir())
        hook("postrm", root, "purge")
        self.assertFalse(os.path.lexists(root / "usr/local/bin"))
        self.assertFalse(os.path.lexists((root / record).parent))
        self.assertTrue((root / "usr/local").is_dir())
        shutil.rmtree(root)
        root = stock_root(self.base)
        hook("preinst", root, "install")
        self.assertFalse(os.path.lexists(root / "var/lib/aegis-package"))
        hook("postrm", root, "purge")
        self.assertTrue((root / "usr/local/bin").is_dir())

    def generated_server_hooks(self, package="aegis-server", real_mountinfo=False):
        source = BUILDER.read_text()
        hooks = self.base / ("DEBIAN-" + package)
        hooks.mkdir()
        script = (function(source, "write_postrm") + "\n" + builder_region() +
                  "\nwrite_server_preinst %s %s\nwrite_postrm %s %s\n"
                  "write_shared_parents %s '[\"/usr\", \"/usr/local\", \"/usr/local/bin\"]'\n"
                  % (shlex.quote(str(hooks / "preinst")), package,
                     shlex.quote(str(hooks / "postrm")), package, shlex.quote(str(hooks))))
        generated = bash_script(script, capture_output=True, text=True,
                                   timeout=30, env={"PATH": "/usr/bin:/bin", "ROOT": str(ROOT)})
        self.assertEqual(generated.returncode, 0, generated.stderr)
        stub = self.base / "stub"
        stub.mkdir(exist_ok=True)
        for tool in ("systemctl", "systemd-tmpfiles"):
            (stub / tool).write_text("#!/bin/sh\nexit 0\n")
            (stub / tool).chmod(0o755)
        # The server purge reads the mount table; tests hand it a fixture table
        # (self.mountinfo) unless they ask for this host's real one.
        self.mountinfo = self.base / "mountinfo"
        if not self.mountinfo.exists():
            self.mountinfo.write_text(ROOT_MOUNT)
        postrm = hooks / "postrm"
        if real_mountinfo is False and postrm.exists():
            postrm.write_text(postrm.read_text().replace("/proc/self/mountinfo", str(self.mountinfo)))

        def hook(name, root, *args, rc=0):
            env = {"PATH": "%s:/usr/bin:/bin" % stub, "DPKG_ROOT": str(root)}
            done = subprocess.run(["sh", str(hooks / name), *args], capture_output=True,
                                  text=True, timeout=30, env=env)
            if rc == 0:
                self.assertEqual(done.returncode, 0, done.stderr)
            else:
                self.assertNotEqual(done.returncode, 0, "the hook must refuse: " + done.stderr)
            return done
        return hook

    def put_server_state(self, root, client=False):
        files = {"etc/aegis/server/aegis-server.toml": b"listen = '0.0.0.0:443'\n",
                 "var/lib/aegis-server/registry.json": b"{}\n",
                 "var/lib/aegis-server/nested/receipt.json": b"{}\n",
                 "var/lib/aegis/bundle-tokens.json": b"{}\n"}
        if client:
            files["etc/aegis/client/aegis.toml"] = b"client\n"
        for name, raw in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        (root / "etc/aegis/server").chmod(0o750)
        (root / "var/lib/aegis-server").chmod(0o750)
        outside = self.base / "outside"
        outside.mkdir(exist_ok=True)
        (outside / "sentinel").write_text("outside\n")
        return outside

    def test_server_purge_removes_its_config_state_and_token_store(self):
        """D3 (26.04 rehearsal, CHG-2026-11-14-10/-21): purge kept /etc/aegis,
        /etc/aegis/server and /var/lib/aegis-server (tmpfiles 'd' entries)."""
        hook = self.generated_server_hooks()
        root = stock_root(self.base, parents=SERVER_SHARED_PARENTS)
        outside = self.put_server_state(root)
        hook("postrm", root, "remove")
        self.assertTrue((root / "etc/aegis/server/aegis-server.toml").is_file())
        self.assertTrue((root / "var/lib/aegis-server/registry.json").is_file())
        hook("postrm", root, "purge")
        for name in ("etc/aegis", "var/lib/aegis-server", "var/lib/aegis"):
            self.assertFalse(os.path.lexists(root / name), name)
        self.assertTrue((outside / "sentinel").is_file())
        self.assertTrue((root / "var/lib").is_dir())
        self.assertTrue((root / "etc").is_dir())

    def test_server_purge_keeps_shared_state_while_a_client_remains(self):
        hook = self.generated_server_hooks()
        root = stock_root(self.base, parents=SERVER_SHARED_PARENTS)
        self.put_server_state(root, client=True)
        hook("postrm", root, "purge")
        self.assertFalse(os.path.lexists(root / "etc/aegis/server"))
        self.assertFalse(os.path.lexists(root / "var/lib/aegis-server"))
        self.assertTrue((root / "etc/aegis/client/aegis.toml").is_file())
        self.assertTrue((root / "var/lib/aegis/bundle-tokens.json").is_file())

    SERVER_STATE = ("etc/aegis/server/aegis-server.toml", "var/lib/aegis-server/registry.json",
                    "var/lib/aegis-server/nested/receipt.json", "var/lib/aegis/bundle-tokens.json")

    def server_case(self, hook, name):
        """A fresh stock root with full server state under base/<name>."""
        case = self.base / name
        case.mkdir()
        root = stock_root(case, parents=SERVER_SHARED_PARENTS)
        outside = self.put_server_state(root)
        return root, outside

    def assert_refused_before_any_deletion(self, done, root, *, keep=()):
        """reviewer_a re-review (14 Nov 11:55Z): fail closed, nothing deleted."""
        self.assertIn("AEGIS server purge refused", done.stderr)
        for name in (*self.SERVER_STATE, *keep):
            self.assertTrue(os.path.lexists(root / name), name)
        self.assertTrue((root / "etc/aegis").is_dir())

    def test_server_purge_refuses_a_linked_state_root(self):
        """A linked tree root is never followed and never left behind with exit 0."""
        hook = self.generated_server_hooks()
        for tree in ("etc/aegis/server", "var/lib/aegis-server", "var/lib/aegis"):
            with self.subTest(tree=tree):
                root, outside = self.server_case(hook, tree.replace("/", "-"))
                moved = outside / ("moved-" + tree.replace("/", "-"))
                os.rename(root / tree, moved)
                (root / tree).symlink_to(moved)
                done = hook("postrm", root, "purge", rc=1)
                self.assertIn("/" + tree, done.stderr)
                self.assertTrue((root / tree).is_symlink())
                self.assertTrue(any(moved.iterdir()))
                for name in self.SERVER_STATE:
                    if not name.startswith(tree + "/"):
                        self.assertTrue(os.path.lexists(root / name), name)

    def test_server_purge_refuses_a_link_inside_the_state(self):
        hook = self.generated_server_hooks()
        for tree, link in (("var/lib/aegis-server", "escape"), ("etc/aegis/server", "conf.d"),
                           ("var/lib/aegis", "bundles")):
            with self.subTest(tree=tree):
                root, outside = self.server_case(hook, "inner-" + tree.replace("/", "-"))
                (root / tree / link).symlink_to(outside)
                done = hook("postrm", root, "purge", rc=1)
                self.assert_refused_before_any_deletion(done, root, keep=(tree + "/" + link,))
                self.assertTrue((outside / "sentinel").is_file())

    def test_server_purge_refuses_a_linked_ancestor(self):
        hook = self.generated_server_hooks()
        root, outside = self.server_case(hook, "ancestor")
        moved = outside / "etc-aegis"
        os.rename(root / "etc/aegis", moved)
        (root / "etc/aegis").symlink_to(moved)
        done = hook("postrm", root, "purge", rc=1)
        self.assertIn("AEGIS server purge refused", done.stderr)
        self.assertTrue((moved / "server/aegis-server.toml").is_file())
        self.assertTrue((root / "var/lib/aegis-server/registry.json").is_file())

    def test_server_purge_refuses_a_mount_at_or_under_its_state(self):
        """A bind mount or another filesystem at or below a tree: refuse first."""
        hook = self.generated_server_hooks()
        for mount in ("var/lib/aegis-server", "var/lib/aegis-server/nested",
                      "etc/aegis/server", "var/lib/aegis"):
            with self.subTest(mount=mount):
                root, _outside = self.server_case(hook, "mount-" + mount.replace("/", "-"))
                point = str(root.resolve() / mount).replace(" ", "\\040")
                self.mountinfo.write_text(
                    ROOT_MOUNT +
                    "97 22 8:1 /srv/elsewhere %s rw,relatime shared:1 - ext4 /dev/sda1 rw\n" % point)
                done = hook("postrm", root, "purge", rc=1)
                self.assert_refused_before_any_deletion(done, root)
        self.mountinfo.write_text(ROOT_MOUNT)

    def test_a_mount_line_beyond_16_mib_refuses(self):
        """reviewer_a P1 (14 Nov 12:08Z): the table was read to 16 MiB only, so a
        bind mount listed after that boundary was missed and the purge deleted
        the nested receipt with exit 0."""
        hook = self.generated_server_hooks()
        root, _outside = self.server_case(hook, "beyond-16mib")
        filler = "35 22 0:50 / /run/filler rw,relatime shared:9 - tmpfs tmpfs rw\n"
        lines = [ROOT_MOUNT]
        size = len(ROOT_MOUNT)
        while size <= (16 << 20) + 200:
            lines.append(filler)
            size += len(filler)
        lines.append("97 22 8:1 /srv %s rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
                     % (root.resolve() / "var/lib/aegis-server/nested"))
        self.mountinfo.write_text("".join(lines))
        self.assertGreater(self.mountinfo.stat().st_size, (16 << 20) + 100)
        done = hook("postrm", root, "purge", rc=1)
        self.assert_refused_before_any_deletion(done, root)
        self.mountinfo.write_text(ROOT_MOUNT)

    def test_an_incomplete_or_unparsable_mount_table_refuses(self):
        hook = self.generated_server_hooks()
        tables = {
            "incomplete": ROOT_MOUNT + "98 22 8:2 / /srv/unrelated rw - ext4 /dev/sda2 rw",
            "unparsable": ROOT_MOUNT + "this is not a mount line\n",
            "empty": "",
        }
        for name, table in tables.items():
            with self.subTest(table=name):
                root, _outside = self.server_case(hook, "table-" + name)
                self.mountinfo.write_text(table)
                done = hook("postrm", root, "purge", rc=1)
                self.assert_refused_before_any_deletion(done, root)
        self.mountinfo.write_text(ROOT_MOUNT)

    def test_an_unrelated_mount_does_not_block_the_purge(self):
        hook = self.generated_server_hooks()
        root, _outside = self.server_case(hook, "unrelated")
        self.mountinfo.write_text(
            ROOT_MOUNT +
            "98 22 8:2 / %s rw,relatime shared:2 - ext4 /dev/sda2 rw\n" % (root.resolve() / "var"))
        hook("postrm", root, "purge")
        for name in ("etc/aegis", "var/lib/aegis-server", "var/lib/aegis"):
            self.assertFalse(os.path.lexists(root / name), name)
        self.mountinfo.write_text(ROOT_MOUNT)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux mount table")
    def test_a_missing_mount_table_refuses_on_linux(self):
        hook = self.generated_server_hooks()
        root, _outside = self.server_case(hook, "no-mountinfo")
        self.mountinfo.unlink()
        done = hook("postrm", root, "purge", rc=1)
        self.assert_refused_before_any_deletion(done, root)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux mount table")
    def test_the_real_mount_table_admits_a_plain_purge(self):
        hook = self.generated_server_hooks(real_mountinfo=True)
        root, _outside = self.server_case(hook, "real-mountinfo")
        hook("postrm", root, "purge")
        for name in ("etc/aegis", "var/lib/aegis-server", "var/lib/aegis"):
            self.assertFalse(os.path.lexists(root / name), name)

    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0 and
                         shutil.which("mount"), "root-only: a real tmpfs mount")
    def test_another_filesystem_below_the_state_refuses_by_device(self):
        """st_dev and the real mount table both see a tmpfs under the state."""
        hook = self.generated_server_hooks(real_mountinfo=True)
        root, _outside = self.server_case(hook, "tmpfs")
        point = root / "var/lib/aegis-server/nested"
        subprocess.run(["mount", "-t", "tmpfs", "-o", "size=1m", "aegis-test", str(point)], check=True)
        self.addCleanup(subprocess.run, ["umount", str(point)], check=False)
        (point / "receipt.json").write_text("{}\n")
        done = hook("postrm", root, "purge", rc=1)
        self.assert_refused_before_any_deletion(done, root)

    def test_fail_closed_tree_removal_is_one_routine(self):
        """CHG-2026-11-14-30/-32: every AEGIS purge deletion embeds the same
        fail-closed removal, byte for byte: the aegis-server postrm and the
        client removal hooks (builder), the release purge and its secret erase,
        the uninstall sweep and its secret erase, and the installer's
        install-state retirement."""
        marker = ("# >>> AEGIS fail-closed tree removal", "# <<< AEGIS fail-closed tree removal")
        expected = {BUILDER: 2, ROOT / "scripts/purge-installed-aegis.sh": 2,
                    ROOT / "scripts/aegis-ubuntu-uninstall.sh": 2,
                    ROOT / "scripts/lib/aegis_installer_auto_v2.py": 1}
        blocks = []
        for path, count in expected.items():
            text = path.read_text()
            self.assertEqual(text.count(marker[0]), count, path)
            self.assertEqual(text.count(marker[1]), count, path)
            for part in text.split(marker[0])[1:]:
                blocks.append(part.split(marker[1], 1)[0])
        self.assertTrue(all(block == blocks[0] for block in blocks))
        for needle in ("os.fwalk(", "follow_symlinks=False", "st_dev", "MOUNTINFO = '/proc/self/mountinfo'"):
            self.assertIn(needle, blocks[0])

    def test_server_account_removal_needs_the_live_root_and_no_client(self):
        source = BUILDER.read_text()
        body = function(source, "write_postrm")  # write_server_purge_state follows it
        guard = '[ -z "${aegis_root}" ] && [ -z "${aegis_client_present}" ]'
        self.assertEqual(body.count("userdel aegis"), 1)
        self.assertLess(body.index(guard), body.index("userdel aegis"))
        self.assertIn('"/var/lib/aegis-server:/usr/sbin/nologin"', body)

    def test_server_purge_hands_a_parent_the_client_still_fills_to_the_client(self):
        """Review int2 finding 4 (S1): the server's preinst created
        /usr/local/bin, the client binary is in it. Purging the server first
        must leave the client a record, or the client's purge leaks it."""
        hook = self.generated_server_hooks()
        root = stock_root(self.base / "s1", absent=("/usr/local/bin",))
        hook("preinst", root, "install")
        (root / "usr/local/bin/aegis-client").write_text("client\n")
        info = root / "var/lib/dpkg/info"
        info.mkdir(parents=True)
        (info / "aegis-client.postrm").write_text("#!/bin/sh\nexit 0\n")
        hook("postrm", root, "purge")
        self.assertTrue((root / "usr/local/bin/aegis-client").is_file())
        package_dir = root / "var/lib/aegis-package"
        self.assertEqual(sorted(entry.name for entry in package_dir.iterdir()),
                         ["aegis-client.created-dirs"])
        self.assertEqual((package_dir / "aegis-client.created-dirs").read_text(),
                         "/usr/local/bin\n")
        self.assertEqual(stat.S_IMODE((package_dir / "aegis-client.created-dirs").stat().st_mode),
                         0o600)
        # The client's own purge removes what it inherited once it is empty.
        (root / "usr/local/bin/aegis-client").unlink()
        (info / "aegis-client.postrm").unlink()
        scope = generated_postrm(root)
        scope["remove_created_parents"](scope["preflight_created_parents"]())
        self.assertFalse(os.path.lexists(root / "usr/local/bin"))
        self.assertFalse(os.path.lexists(package_dir))
        self.assertTrue((root / "usr/local/stock-sentinel").is_file())

    def test_server_purge_without_another_aegis_package_leaves_a_filled_parent_alone(self):
        hook = self.generated_server_hooks()
        root = stock_root(self.base / "alone", absent=("/usr/local/bin",))
        hook("preinst", root, "install")
        (root / "usr/local/bin/admin-tool").write_text("admin\n")
        hook("postrm", root, "purge")
        self.assertTrue((root / "usr/local/bin/admin-tool").is_file())
        self.assertFalse(os.path.lexists(root / "var/lib/aegis-package"))

    @unittest.skipUnless(DPKG_ROOT_RUN, "needs Linux dpkg, dpkg-deb and fakeroot (run unprivileged)")
    def test_built_client_package_lists_no_shared_parent_and_purge_keeps_them(self):
        """The builder's real assembly, inert hooks, unprivileged dpkg --root."""
        deb = build_with_builder(self.base, "aegis-client", inert_hooks=True)
        def metadata(path):
            info = path.stat()
            return info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode

        for with_file in (False, True):
            with self.subTest(with_admin_file=with_file):
                root = stock_root(self.base / ("with-file" if with_file else "empty"))
                directory = root / "usr/local/bin"
                saved_directory = metadata(directory)
                admin = directory / "admin-tool"
                if with_file:
                    admin.write_bytes(b"locally managed tool\n")
                    admin.chmod(0o751)
                    saved_admin = metadata(admin)
                dpkg = dpkg_in_root(self, root)
                dpkg("--install", str(deb))
                listed = set((root / "var/lib/dpkg/info/aegis-client.list").read_text().splitlines())
                self.assertEqual(listed & {"/.", *CLIENT_SHARED_PARENTS}, set())
                self.assertIn("/usr/local/lib/aegis", listed)
                self.assertTrue((directory / "aegis-client").is_file())
                (directory / "aegis-client.bak.20261112000000").write_text("copy\n")
                for action in ("--remove", "--purge"):
                    dpkg(action, "aegis-client")
                    self.assertEqual(metadata(directory), saved_directory, action)
                    if with_file:
                        self.assertEqual(metadata(admin), saved_admin, action)
                        self.assertEqual(admin.read_bytes(), b"locally managed tool\n", action)
                for name in CLIENT_SHARED_PARENTS:
                    self.assertTrue((root / name.lstrip("/")).is_dir(), name + " removed by purge")
                self.assertEqual(set(directory.iterdir()), {admin} if with_file else set())
                for name in ("usr/local/lib/aegis", "usr/share/aegis", "usr/share/doc/aegis-client",
                             "usr/share/doc/aegis"):
                    self.assertFalse(os.path.lexists(root / name), name)

    @unittest.skipUnless(DPKG_ROOT_RUN, "needs Linux dpkg, dpkg-deb and fakeroot (run unprivileged)")
    def test_built_packages_bind_the_shared_parents_into_their_real_hooks(self):
        expected = {"aegis-client": CLIENT_SHARED_PARENTS,
                    "aegis-server": SERVER_SHARED_PARENTS}
        for package, parents in expected.items():
            with self.subTest(package=package):
                deb = build_with_builder(self.base / package, package, inert_hooks=False)
                control = self.base / package / "control"
                subprocess.run(["dpkg-deb", "--control", str(deb), str(control)], check=True)
                for hook in ("preinst", "postinst", "prerm", "postrm"):
                    self.assertNotIn("AEGIS_SHARED_PARENTS", (control / hook).read_text(), hook)
                members = subprocess.run(["dpkg-deb", "--contents", str(deb)], check=True,
                                         capture_output=True, text=True).stdout.splitlines()
                directories = {"/" + os.path.normpath(line.split()[-1]) for line in members
                               if line.startswith("d")}
                self.assertEqual(directories & {"/.", *parents}, set())
                self.assertTrue(all("/aegis" in name for name in directories), directories)
                if package == "aegis-server":
                    self.assertIn("for dir in " + " ".join(parents) + "; do",
                                  (control / "preinst").read_text())
                    continue
                for hook in ("preinst", "prerm", "postrm"):
                    body = (control / hook).read_text()
                    compile(body, hook, "exec")
                    literal = re.search(r"^SHARED_PARENTS = tuple\(json\.loads\((.*)\)\)$", body,
                                        re.MULTILINE)
                    self.assertIsNotNone(literal, hook)
                    # Exactly the compact form the release contract admits.
                    self.assertEqual(literal.group(1),
                                     repr(json.dumps(list(parents), separators=(",", ":"))))

    @unittest.skipUnless(DPKG_ROOT_RUN, "needs Linux dpkg, dpkg-deb and fakeroot (run unprivileged)")
    def test_built_server_package_creates_and_removes_only_its_own_parent(self):
        """Real server hooks under dpkg; systemd tools are inert stubs on PATH."""
        deb = build_with_builder(self.base / "build", "aegis-server", inert_hooks=False)
        stub = self.base / "stub"
        stub.mkdir()
        for tool in ("systemctl", "systemd-tmpfiles", "systemd-sysusers"):
            (stub / tool).write_text("#!/bin/sh\nexit 0\n")
            (stub / tool).chmod(0o755)
        record = "var/lib/aegis-package/aegis-server.created-dirs"
        root = stock_root(self.base / "absent", absent=("/usr/local/bin",),
                          parents=SERVER_SHARED_PARENTS)
        dpkg = dpkg_in_root(self, root, stub)
        dpkg("--install", str(deb))
        self.assertTrue((root / "usr/local/bin/aegis-server").is_file())
        self.assertEqual((root / record).read_text(), "/usr/local/bin\n")
        dpkg("--remove", "aegis-server")
        self.assertTrue((root / "usr/local/bin").is_dir())
        dpkg("--purge", "aegis-server")
        self.assertFalse(os.path.lexists(root / "usr/local/bin"))
        self.assertFalse(os.path.lexists((root / record).parent))
        self.assertTrue((root / "usr/local/stock-sentinel").is_file())
        root = stock_root(self.base / "stock", parents=SERVER_SHARED_PARENTS)
        dpkg = dpkg_in_root(self, root, stub)
        dpkg("--install", str(deb))
        self.assertFalse(os.path.lexists(root / "var/lib/aegis-package"))
        dpkg("--purge", "aegis-server")
        self.assertTrue((root / "usr/local/bin").is_dir())


def build_with_builder(base, package, inert_hooks):
    """Run the builder's real build_package for one package without Cargo.

    The rootfs holds small stand-ins for every packaged file except the real THIRD-PARTY-NOTICES,
    whose inventory the builder's pinned license helper parses. inert_hooks replaces the maintainer
    scripts with no-ops (the client hooks need root and PID1); otherwise the real hooks are packaged.
    """
    source = BUILDER.read_text()
    arrays = "".join(re.findall(r"^[A-Z][A-Z0-9_]*=\(\n.*?^\)\n", source, re.M | re.S))
    scalars = "".join(re.findall(r'^[A-Z][A-Z0-9_]*="[^"$`\\]*"\n', source, re.M))
    helpers = "".join(re.search(r"^" + name + r"\(\) \{\n.*?^\}\n", source, re.M | re.S).group(0)
                      for name in ("copy_rootfs_file", "write_control"))
    hooks = "\n".join(function(source, name) for name in (
        "write_client_removal_hook", "write_client_preinst", "write_postinst", "write_prerm",
        "write_postrm", "write_client_upgrade_roster"))
    call = re.search(r'^build_package \\\n  "' + package + r'" \\\n(?:[^\n]*\\\n)*[^\n]*\n',
                     source, re.M).group(0)
    build_function = re.search(r"^build_package\(\) \{\n.*?^\}\n", source, re.M | re.S).group(0)
    arch = subprocess.run(["dpkg", "--print-architecture"], capture_output=True, text=True,
                          check=True).stdout.strip()
    rootfs, work, out = base / "rootfs", base / "work", base / "out"
    for path in (rootfs, work, out):
        path.mkdir(parents=True)
    listing = subprocess.run(["bash", "-eu", "-c", arrays + scalars +
                              'build_package() { shift 2; printf "%s\\n" "$@"; }\n' + call],
                             capture_output=True, text=True, timeout=30, check=True)
    for relative in listing.stdout.split():
        path = rootfs / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text((ROOT / path.name).read_text() if path.name == "THIRD-PARTY-NOTICES" else "#!/bin/sh\nexit 0\n")
        path.chmod(0o755 if "/bin/" in relative else 0o644)
    stubs = "write_md5sums() { :; }\ncargo() { :; }\n"
    if inert_hooks:
        stubs += textwrap.dedent("""
            inert() { printf '#!/bin/sh\\nexit 0\\n' > "$1"; chmod 0755 "$1"; }
            write_client_preinst() { inert "$1"; }
            write_server_preinst() { inert "$1"; }
            write_postinst() { inert "$1"; }
            write_prerm() { inert "$1"; }
            write_postrm() {
              printf '%s\\n' '#!/bin/sh' 'set -e' \\
                '# Inert test hook; the generated purge removes the install.sh copies.' \\
                'if [ "${1:-}" = purge ]; then rm -f -- "${DPKG_ROOT:-}"/usr/local/bin/aegis-*.bak.*; fi' \\
                'exit 0' > "$1"
              chmod 0755 "$1"
            }
            write_client_upgrade_roster() { :; }
            """)
    script = ("set -euo pipefail\numask 022\n" +
              "ROOT=%s\nROOTFS_DIR=%s\nTMP_DIR=%s\nUNVERIFIED_DIR=%s\nVERSION=0.3.50-1\n"
              "DEB_ARCH=%s\n" % tuple(shlex.quote(str(value)) for value in
                                     (ROOT, rootfs, work, out, arch)) + '. "${ROOT}/scripts/lib/release-path-remap.sh"\n' +
              arrays + scalars + helpers + hooks + "\n" + builder_region() + build_function +
              stubs + call)
    # A file, not `bash -c`: the builder region exceeds Linux's 128 KiB limit
    # for one argument (MAX_ARG_STRLEN) since CHG-2026-11-14-21.
    script_path = base / "build-package.sh"
    script_path.write_text(script)
    built = subprocess.run(["bash", str(script_path)], capture_output=True, text=True, timeout=300,
                           env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"})
    if built.returncode != 0:
        raise AssertionError(built.stdout[-2000:] + built.stderr[-2000:])
    return out / ("%s_0.3.50-1_%s.deb" % (package, arch))


def dpkg_in_root(case, root, stub=None):
    """Unprivileged dpkg on a separate root: fakeroot, chrootless scripts."""
    for name in ("info", "updates", "triggers"):
        (root / "var/lib/dpkg" / name).mkdir(parents=True, exist_ok=True)
    (root / "var/lib/dpkg/status").touch()
    path = "/usr/sbin:/usr/bin:/sbin:/bin"
    if stub is not None:
        path = str(stub) + ":" + path
    command = ["fakeroot", "dpkg", "--force-not-root", "--force-script-chrootless",
               "--force-bad-path", "--force-depends", "--root=" + str(root), "--log=/dev/null"]

    def run(*args):
        done = subprocess.run([*command, *args], capture_output=True, text=True, timeout=120,
                              env={"PATH": path, "LANG": "C"})
        case.assertEqual(done.returncode, 0, done.stdout[-2000:] + done.stderr[-2000:])
    return run


BOOT_HELPER_FILES = ("aegis_initrd_policy.py", "aegis_initrd_classic.py",
                     "aegis_initrd_classic_editions.json",
                     "aegis_auto_foreign_policy.py", "aegis_auto_ufw_pins.json")
BOOT_POLICY_FILES = ("etc/dracut.conf.d/99-aegis-no-initrd-network.conf",
                     "usr/lib/dracut/modules.d/99aegis-initrd-gate/module-setup.sh",
                     "usr/lib/dracut/modules.d/99aegis-initrd-gate/aegis-initrd-id.service",
                     "etc/kernel/postinst.d/zy-aegis-initrd-assess",
                     "etc/kernel/postinst.d/00-aegis-initrd-space")
BOOT_BACKUP = "var/lib/aegis-install/boot-backup"
BOOT_GATE = "usr/lib/dracut/modules.d/99aegis-initrd-gate"
# The policy-owned helper copies; the directory is the evidence entry.
BOOT_HELPER_DIR = "usr/lib/aegis/initrd-policy"
# A minimal well-formed mount table (the root mount only) for purge fixtures.
ROOT_MOUNT = "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
# Every path a policy generation or backend owns (pinned to the modules below).
BOOT_POLICY_EVIDENCE = ("etc/dracut.conf.d/99-aegis-no-initrd-network.conf", BOOT_GATE,
                        "etc/kernel/postinst.d/zy-aegis-initrd-assess",
                        "etc/kernel/postinst.d/00-aegis-initrd-space",
                        "etc/default/grub.d/99-aegis-initrd-refusal.cfg",
                        "etc/initramfs-tools/hooks/zz-aegis-classic-network-policy",
                        "var/lib/aegis-install/initrd-classic-source.json",
                        BOOT_HELPER_DIR)
BOOT_ARCHIVE = "var/lib/aegis-install/boot-backup-removed-" + "ab" * 12


def bash_script(script, **kwargs):
    """Run a generated bash script from a file: Linux caps one argv string at
    128 KiB (E2BIG), and the builder region embeds the removal routine."""
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as handle:
        handle.write(script)
    try:
        return subprocess.run(["bash", "-eu", handle.name], **kwargs)
    finally:
        os.unlink(handle.name)


def function_source(path, name):
    text = Path(path).read_text()
    start = text.index("\ndef " + name + "(")
    end = text.find("\ndef ", start + 1)
    return text[start:end if end >= 0 else None]


def remove_boot_policy_files(root):
    """What the real 'initrd-policy uninstall' removes (26.04 guest, 14 Nov)."""
    for name in BOOT_POLICY_FILES:
        (root / name).unlink()
    (root / "usr/lib/dracut/modules.d/99aegis-initrd-gate").rmdir()


class BootPolicyPurge(unittest.TestCase):
    """D2 (Ubuntu 26.04 rehearsal, CHG-2026-11-14-10/-21): plain purge used to
    leave the dracut boot policy (drop-in, gate, two kernel hooks) and its
    private backups; the hooks executed the deleted helper, so dracut --force
    and every later kernel install failed."""

    def setUp(self):
        ClientPurgeLeavesNoInstallationResidue.setUp(self)
        self.helper = {name: ("retained %s\n" % name).encode() for name in BOOT_HELPER_FILES}
        for name in BOOT_POLICY_FILES:
            self.put(name)
        self.put(BOOT_BACKUP + "/manifest.json", json.dumps({"phase": "active"}).encode(), 0o600)
        self.put(BOOT_BACKUP + "/7.0.0-38-generic.initrd", b"stock image\n", 0o600)
        self.put(BOOT_ARCHIVE + "/manifest.json", b"{}", 0o600)
        self.put("var/lib/aegis-install/initrd-policy.lock", b"", 0o600)
        for name, raw in self.helper.items():
            self.put(BOOT_BACKUP + "/purge-helper/" + name, raw, 0o600)
        for directory in (BOOT_BACKUP, BOOT_BACKUP + "/purge-helper", BOOT_ARCHIVE):
            (self.root / directory).chmod(0o700)
        self.calls = []

    put = ClientPurgeLeavesNoInstallationResidue.put
    assert_kept = ClientPurgeLeavesNoInstallationResidue.assert_kept

    def hook(self, uninstall_rc=0):
        hook = generated_postrm(self.root)
        for name, raw in self.helper.items():
            row = hook["EXPECTED"]["files"]["usr/local/lib/aegis/helpers/lib/" + name]
            row["sha256"] = hashlib.sha256(raw).hexdigest()
        root = self.root

        def run(argv, **_kwargs):
            self.calls.append(list(argv))
            if argv[-1] == "uninstall":
                if uninstall_rc == 0:
                    remove_boot_policy_files(root)
                    (root / BOOT_BACKUP / "manifest.json").write_text('{"phase": "removed"}')
                return subprocess.CompletedProcess(argv, uninstall_rc, b"", b"")
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        hook["subprocess"] = SimpleNamespace(run=run, DEVNULL=subprocess.DEVNULL,
                                             PIPE=subprocess.PIPE)
        return hook

    def uninstall_calls(self):
        return [argv for argv in self.calls if argv[-1:] == ["uninstall"]]

    def test_purge_erases_a_lock_the_uninstall_creates(self):
        lock = self.root / "var/lib/aegis-install/initrd-policy.lock"
        lock.unlink()
        hook = self.hook()
        real_run = hook["subprocess"].run

        def run(argv, **kwargs):
            result = real_run(argv, **kwargs)
            if argv[-1:] == ["uninstall"]:
                fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.close(fd)
            return result

        hook["subprocess"].run = run
        hook["postrm_cleanup"]("purge")
        self.assertFalse(os.path.lexists(lock))

    def test_purge_uninstalls_the_policy_and_erases_its_private_backups(self):
        rc, out = run_verify(self.root)
        self.assertEqual(rc, 1, out)
        for name in ("etc/dracut.conf.d/99-aegis-no-initrd-network.conf",
                     "etc/kernel/postinst.d/zy-aegis-initrd-assess", BOOT_BACKUP):
            self.assertIn("verify=leftover path=/" + name + "\n", out)
        self.hook()["postrm_cleanup"]("purge")
        self.assertEqual(self.uninstall_calls(), [[
            "/usr/bin/python3", "-I", "-B",
            str(self.root / BOOT_BACKUP / "purge-helper/aegis_initrd_policy.py"), "uninstall"]])
        for name in (*BOOT_POLICY_FILES, BOOT_BACKUP, BOOT_ARCHIVE,
                     "var/lib/aegis-install/initrd-policy.lock"):
            self.assertFalse(os.path.lexists(self.root / name), name)
        rc, out = run_verify(self.root)
        self.assertEqual(rc, 0, out)
        self.assert_kept()

    def test_refused_policy_uninstall_keeps_backups_and_client_files(self):
        with self.assertRaisesRegex(ValueError, "^AEGIS removal refused: the boot policy uninstall"):
            self.hook(uninstall_rc=1)["postrm_cleanup"]("purge")
        for name in (*BOOT_POLICY_FILES, BOOT_BACKUP + "/7.0.0-38-generic.initrd",
                     BOOT_ARCHIVE + "/manifest.json", *STAND_C_FILES, *STAND_C_BACKUPS):
            self.assertTrue(os.path.lexists(self.root / name), name)

    def test_owner_without_its_retained_helper_refuses_before_any_deletion(self):
        shutil.rmtree(self.root / BOOT_BACKUP / "purge-helper")
        with self.assertRaisesRegex(ValueError, "retained helper is missing or changed"):
            self.hook()["postrm_cleanup"]("purge")
        self.assertEqual(self.uninstall_calls(), [])
        for name in (*BOOT_POLICY_FILES, *STAND_C_FILES, *STAND_C_BACKUPS):
            self.assertTrue(os.path.lexists(self.root / name), name)

    def test_changed_retained_helper_refuses(self):
        (self.root / BOOT_BACKUP / "purge-helper/aegis_auto_foreign_policy.py").write_bytes(b"x\n")
        with self.assertRaisesRegex(ValueError, "retained helper is missing or changed"):
            self.hook()["postrm_cleanup"]("purge")
        self.assertEqual(self.uninstall_calls(), [])

    def test_removed_owner_needs_no_helper_and_loses_its_backups(self):
        remove_boot_policy_files(self.root)
        (self.root / BOOT_BACKUP / "manifest.json").write_text('{"phase": "removed"}')
        shutil.rmtree(self.root / BOOT_BACKUP / "purge-helper")
        self.hook()["postrm_cleanup"]("purge")
        self.assertEqual(self.uninstall_calls(), [])
        self.assertFalse(os.path.lexists(self.root / BOOT_BACKUP))
        self.assertFalse(os.path.lexists(self.root / BOOT_ARCHIVE))
        rc, out = run_verify(self.root)
        self.assertEqual(rc, 0, out)

    def test_remove_uninstalls_the_boot_policy_with_the_retained_copy(self):
        """Removed state (CHG-2026-11-14-21): after apt remove the kernel hooks
        and the dracut drop-in must not call the deleted helper. remove runs the
        retained copy's 'uninstall'; backups, manifest and copy stay for purge."""
        self.hook()["postrm_cleanup"]("remove")
        self.assertEqual(self.uninstall_calls(), [[
            "/usr/bin/python3", "-I", "-B",
            str(self.root / BOOT_BACKUP / "purge-helper/aegis_initrd_policy.py"), "uninstall"]])
        for name in BOOT_POLICY_FILES:
            self.assertFalse(os.path.lexists(self.root / name), name)
        self.assertFalse(os.path.lexists(self.root / "usr/lib/dracut/modules.d/99aegis-initrd-gate"))
        for name in (BOOT_BACKUP + "/manifest.json", BOOT_BACKUP + "/7.0.0-38-generic.initrd",
                     BOOT_BACKUP + "/purge-helper/aegis_initrd_policy.py", *STAND_C_FILES):
            self.assertTrue(os.path.lexists(self.root / name), name)
        # A later purge needs no helper and erases the private material.
        self.calls.clear()
        self.hook()["postrm_cleanup"]("purge")
        self.assertEqual(self.uninstall_calls(), [])
        self.assertFalse(os.path.lexists(self.root / BOOT_BACKUP))

    def test_refused_uninstall_on_remove_keeps_the_policy_and_its_copy(self):
        with self.assertRaisesRegex(ValueError, "^AEGIS removal refused: the boot policy uninstall"):
            self.hook(uninstall_rc=1)["postrm_cleanup"]("remove")
        for name in (*BOOT_POLICY_FILES, BOOT_BACKUP + "/manifest.json",
                     BOOT_BACKUP + "/purge-helper/aegis_initrd_policy.py", *STAND_C_FILES):
            self.assertTrue(os.path.lexists(self.root / name), name)

    def without_manifest(self, *, policy_files=True, copies=True):
        (self.root / BOOT_BACKUP / "manifest.json").unlink()
        shutil.rmtree(self.root / BOOT_BACKUP / "purge-helper")
        if not policy_files:
            remove_boot_policy_files(self.root)
        if not copies:
            (self.root / BOOT_BACKUP / "7.0.0-38-generic.initrd").unlink()

    def assert_nothing_deleted(self, *names):
        self.assertEqual(self.uninstall_calls(), [])
        for name in (*names, *STAND_C_FILES, *STAND_C_BACKUPS, BOOT_ARCHIVE + "/manifest.json",
                     "var/lib/aegis-install/initrd-policy.lock"):
            self.assertTrue(os.path.lexists(self.root / name), name)

    def test_orphan_policy_without_manifest_refuses_prerm_before_any_change(self):
        """reviewer_a review (14 Nov 11:01Z): a missing manifest let prerm skip the
        helper copy while the drop-in and kernel hooks stayed active."""
        self.without_manifest()
        hook = self.hook()
        hook["source_bytes"] = mock.Mock(side_effect=AssertionError("must not read helpers"))
        with self.assertRaisesRegex(ValueError, "^AEGIS removal refused: boot policy material remains "
                                                "without its owner manifest"):
            hook["retain_boot_policy_helper"]()
        self.assertFalse(os.path.lexists(self.root / BOOT_BACKUP / "purge-helper"))
        self.assert_nothing_deleted(*BOOT_POLICY_FILES, BOOT_BACKUP + "/7.0.0-38-generic.initrd")

    def test_orphan_policy_without_manifest_refuses_remove_and_purge(self):
        self.without_manifest()
        for action in ("remove", "purge"):
            with self.subTest(action=action):
                with self.assertRaisesRegex(ValueError, "without its owner manifest"):
                    self.hook()["postrm_cleanup"](action)
                self.assert_nothing_deleted(*BOOT_POLICY_FILES,
                                            BOOT_BACKUP + "/7.0.0-38-generic.initrd")

    def test_each_orphan_policy_path_alone_refuses(self):
        self.without_manifest(policy_files=False, copies=False)
        directories = (BOOT_GATE, BOOT_HELPER_DIR)
        paths = {name: b"x\n" for name in BOOT_POLICY_EVIDENCE if name not in directories}
        paths[BOOT_HELPER_DIR + "/aegis_initrd_policy.py"] = b"x\n"
        for name, raw in sorted(paths.items()):
            with self.subTest(path=name):
                self.put(name, raw, 0o644)
                with self.assertRaisesRegex(ValueError, "without its owner manifest"):
                    self.hook()["postrm_cleanup"]("purge")
                (self.root / name).unlink()
                if name.startswith(BOOT_HELPER_DIR + "/"):
                    (self.root / BOOT_HELPER_DIR).rmdir()
        for directory in directories:
            with self.subTest(path=directory):
                (self.root / directory).mkdir(parents=True)
                with self.assertRaisesRegex(ValueError, "without its owner manifest"):
                    self.hook()["postrm_cleanup"]("purge")
                (self.root / directory).rmdir()

    def test_orphan_initrd_copies_without_manifest_refuse(self):
        self.without_manifest(policy_files=False)
        with self.assertRaisesRegex(ValueError, "without its owner manifest"):
            self.hook()["postrm_cleanup"]("purge")
        self.assert_nothing_deleted(BOOT_BACKUP + "/7.0.0-38-generic.initrd")

    def test_quarantined_or_candidate_boot_image_without_manifest_refuses(self):
        self.without_manifest(policy_files=False, copies=False)
        for leaf in ("initrd.img-7.0.0-38-generic.aegis-refused", "initrd.img-7.0.0-38-generic.aegis-refused-0011223344556677",
                     ".aegis-restored-7.0.0-38-generic-0011223344556677"):
            with self.subTest(leaf=leaf):
                self.put("boot/" + leaf, b"image\n", 0o600)
                with self.assertRaisesRegex(ValueError, "without its owner manifest"):
                    self.hook()["postrm_cleanup"]("purge")
                (self.root / "boot" / leaf).unlink()

    def test_removed_owner_with_policy_residue_refuses(self):
        (self.root / BOOT_BACKUP / "manifest.json").write_text('{"phase": "removed"}')
        with self.assertRaisesRegex(ValueError, "^AEGIS removal refused: the removed boot policy owner "
                                                "still has policy files"):
            self.hook()["postrm_cleanup"]("purge")
        self.assert_nothing_deleted(*BOOT_POLICY_FILES)

    def test_ordinary_boot_files_are_not_evidence(self):
        self.without_manifest(policy_files=False, copies=False)
        shutil.rmtree(self.root / BOOT_BACKUP)
        for leaf in ("initrd.img-7.0.0-38-generic", "vmlinuz-7.0.0-38-generic", "config-7.0.0-38-generic"):
            self.put("boot/" + leaf, b"stock\n", 0o600)
        self.put("etc/dracut.conf.d/10-debian.conf", b"stock\n", 0o644)
        self.put("etc/kernel/postinst.d/dracut", b"stock\n", 0o755)
        self.hook()["postrm_cleanup"]("purge")
        for leaf in ("initrd.img-7.0.0-38-generic", "vmlinuz-7.0.0-38-generic"):
            self.assertTrue((self.root / "boot" / leaf).is_file())

    def test_evidence_names_every_owned_boot_policy_path(self):
        """The manifest-independent list covers every path any policy
        generation or backend owns (dracut current/previous, classic)."""
        sys.path.insert(0, str(ROOT / "scripts/lib"))
        import aegis_initrd_policy as policy
        import aegis_initrd_classic as classic
        owned = set()
        for files in (policy.policy_files(), *policy.previous_policy_files()):
            owned |= set(files)
        for profile in policy.CLASSIC_PROFILES:
            owned |= set(classic.owned_policy_files(profile=profile))
        owned.add(policy.GRUB_REFUSAL)
        expected = set()
        for path in owned:
            if policy.GATE in path.parents:
                path = policy.GATE
            if policy.POLICY_LIB in path.parents:
                path = policy.POLICY_LIB
            expected.add(str(path).lstrip("/"))
        self.assertEqual(set(self.hook()["BOOT_POLICY_PATHS"]), expected)

    def test_prerm_keeps_a_verified_private_helper_copy(self):
        shutil.rmtree(self.root / BOOT_BACKUP / "purge-helper")
        hook = self.hook()
        for name, raw in self.helper.items():
            self.put("usr/local/lib/aegis/helpers/lib/" + name, raw, 0o644)

        def source_bytes(path, mode, expected):
            raw = Path(path).read_bytes()
            if hashlib.sha256(raw).hexdigest() != expected:
                raise ValueError("AEGIS AUTO owner requires typed serial teardown; package removal refused")
            return raw
        hook["source_bytes"] = source_bytes
        hook["retain_boot_policy_helper"]()
        hook["retain_boot_policy_helper"]()  # an existing copy is replaced, not duplicated
        retained = self.root / BOOT_BACKUP / "purge-helper"
        self.assertEqual(stat.S_IMODE(retained.stat().st_mode), 0o700)
        self.assertEqual(sorted(entry.name for entry in retained.iterdir()), sorted(self.helper))
        for name, raw in self.helper.items():
            self.assertEqual((retained / name).read_bytes(), raw)
            self.assertEqual(stat.S_IMODE((retained / name).stat().st_mode), 0o600)
        self.put("usr/local/lib/aegis/helpers/lib/aegis_initrd_policy.py", b"changed\n", 0o644)
        with self.assertRaises(ValueError):
            hook["retain_boot_policy_helper"]()

    def test_prerm_without_a_boot_policy_writes_nothing(self):
        shutil.rmtree(self.root / "var/lib/aegis-install/boot-backup")
        remove_boot_policy_files(self.root)
        hook = self.hook()
        hook["source_bytes"] = mock.Mock(side_effect=AssertionError("must not read helpers"))
        hook["retain_boot_policy_helper"]()
        self.assertFalse(os.path.lexists(self.root / BOOT_BACKUP))

class ClientRemovalFailsClosed(unittest.TestCase):
    """CHG-2026-11-14-32: the client removal hooks route every tree they delete
    through the fail-closed removal: a mount at or under a tree, or a tree on
    another device, refuses before the first deletion. The hooks keep their
    reviewed link rule: a link inside a client tree or a retained copy is
    unlinked with unlinkat and never followed (the fixture's escape link)."""

    def setUp(self):
        ClientPurgeLeavesNoInstallationResidue.setUp(self)
        self.table = self.root.parent / "mountinfo"
        self.table.write_text(ROOT_MOUNT)

    put = ClientPurgeLeavesNoInstallationResidue.put
    assert_kept = ClientPurgeLeavesNoInstallationResidue.assert_kept

    def hook(self):
        hook = generated_postrm(self.root)
        hook["MOUNT_TABLE"] = str(self.table)
        return hook

    def mount(self, relative):
        self.table.write_text(ROOT_MOUNT + "97 22 8:1 /srv %s rw - ext4 /dev/sda1 rw\n"
                              % (self.root.resolve() / relative))

    def assert_nothing_deleted(self):
        for name in (*STAND_C_FILES, *STAND_C_BACKUPS):
            self.assertTrue(os.path.lexists(self.root / name), name)
        self.assertTrue((self.outside / "sentinel").is_file())

    def test_a_mount_under_a_client_tree_refuses_before_any_deletion(self):
        for relative in ("etc/aegis/client", "var/lib/aegis-client", "var/log/aegis-client"):
            with self.subTest(tree=relative):
                self.mount(relative)
                with self.assertRaisesRegex(ValueError, "mount point"):
                    self.hook()["postrm_cleanup"]("purge")
                self.assert_nothing_deleted()

    def test_a_link_in_a_client_tree_is_unlinked_never_followed(self):
        self.assertTrue((self.root / "var/lib/aegis-client/escape").is_symlink())
        self.hook()["postrm_cleanup"]("purge")
        self.assertFalse(os.path.lexists(self.root / "var/lib/aegis-client"))
        self.assertTrue((self.outside / "sentinel").is_file())

    def test_the_product_config_link_is_unlinked(self):
        config = self.root / "etc/aegis/client"
        (config / "aegis-client.toml").write_text("bundle\n")
        if os.path.lexists(config / "aegis.toml"):
            (config / "aegis.toml").unlink()
        (config / "aegis.toml").symlink_to("aegis-client.toml")
        self.hook()["postrm_cleanup"]("purge")
        self.assertFalse(os.path.lexists(config))
        self.assertTrue((self.outside / "sentinel").is_file())

    def receipt(self):
        receipt = self.root / ("var/lib/aegis-auto-uninstall-completed-" + "c" * 32)
        (receipt / "backup").mkdir(parents=True)
        receipt.chmod(0o700)
        (receipt / "backup/aegis.toml").symlink_to(self.outside / "sentinel")
        (receipt / "backup/event.log").write_text("event\n")
        return receipt

    def test_a_copied_link_in_a_retained_copy_is_unlinked_never_followed(self):
        receipt = self.receipt()
        self.hook()["postrm_cleanup"]("purge")
        self.assertFalse(os.path.lexists(receipt))
        self.assertEqual((self.outside / "sentinel").read_text(), "outside the client tree\n")

    def test_a_mount_under_a_retained_copy_refuses_before_any_deletion(self):
        receipt = self.receipt()
        self.mount(str(receipt.relative_to(self.root)) + "/backup")
        with self.assertRaisesRegex(ValueError, "mount point"):
            self.hook()["postrm_cleanup"]("purge")
        self.assert_nothing_deleted()
        self.assertTrue((receipt / "backup/event.log").is_file())


class InstallStateRetirementFailsClosed(unittest.TestCase):
    """CHG-2026-11-14-32: prerm's retirement of /var/lib/aegis-install/client
    used shutil.rmtree; it now goes through the same fail-closed removal."""

    def setUp(self):
        sys.path.insert(0, str(ROOT / "scripts/lib"))
        import aegis_installer_auto_v2 as installer
        self.installer = installer
        tmp = tempfile.TemporaryDirectory(prefix="aegis-install-retire-")
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        base.chmod(0o700)
        self.root = base / "root"
        self.state = self.root / "var/lib/aegis-install/client"
        self.state.mkdir(parents=True)
        for directory in (self.root, self.root / "var", self.root / "var/lib",
                          self.root / "var/lib/aegis-install", self.state):
            directory.chmod(0o755)
        (self.state / "device-guard.conf").write_text("armed=0\n")
        self.table = base / "mountinfo"
        self.table.write_text(ROOT_MOUNT)
        self.outside = base / "outside"
        self.outside.mkdir()
        (self.outside / "sentinel").write_text("outside\n")

    def remove(self):
        return self.installer._fail_closed_remove(str(self.root), "var/lib/aegis-install/client",
                                                  str(self.table))

    def test_retirement_uses_the_fail_closed_removal(self):
        body = function_source(ROOT / "scripts/lib/aegis_installer_auto_v2.py",
                               "_retire_disarmed_install_dir")
        self.assertNotIn("rmtree", body)
        self.assertIn("_fail_closed_remove(", body)

    def test_a_clean_state_directory_is_removed(self):
        self.remove()
        self.assertFalse(os.path.lexists(self.state))

    def test_a_mount_or_a_link_refuses(self):
        (self.state / "escape").symlink_to(self.outside)
        with self.assertRaisesRegex(self.installer.Refused, "symbolic link"):
            self.remove()
        (self.state / "escape").unlink()
        self.table.write_text(ROOT_MOUNT + "97 22 8:1 /srv %s rw - ext4 /dev/sda1 rw\n" % self.state)
        with self.assertRaisesRegex(self.installer.Refused, "mount point"):
            self.remove()
        self.assertTrue((self.state / "device-guard.conf").is_file())
        self.assertTrue((self.outside / "sentinel").is_file())


class UninstallHandoffFailsClosed(unittest.TestCase):
    """CHG-2026-11-14-32: the explicit package handoff preflights its three
    deletions before its first change and removes them fail-closed."""

    def test_handoff_preflights_before_its_first_change_and_never_rm_rf(self):
        source = (ROOT / "scripts/aegis-ubuntu-uninstall.sh").read_text()
        body = source.split("\nexplicit_role_package_handoff() {\n", 1)[1].split("\n}\n", 1)[0]
        self.assertNotIn("rm -rf", body)
        preflight = body.index("fs_purge preflight")
        for change in ('rmdir -- "${identity_dropin}"', "install -o root", "systemctl stop",
                       "fs_purge remove"):
            self.assertLess(preflight, body.index(change), change)
        for target in ("etc/systemd/system/aegis-client.service.d",
                       "etc/systemd/system/aegis-wide-tun-firewall.service.d",
                       "var/lib/aegis-install/client"):
            self.assertIn(target, body[preflight:body.index("\n", preflight + 200)])


class RemovalHoldsIdentity(unittest.TestCase):
    """reviewer_a P1-a (purge-fs2 80c76a91, 14:53Z): a file was stat-ed and then
    unlinked by name with no held identity, so a swap between the two left the
    original outside the tree while the removal reported success. Nested
    directories also lacked an owner and mode check."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="aegis-removal-identity-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.base.chmod(0o700)
        self.root = self.base / "root"
        self.tree = self.root / "var/lib/aegis-client"
        (self.tree / "nested").mkdir(parents=True)
        for directory in (self.root, self.root / "var", self.root / "var/lib", self.tree,
                          self.tree / "nested"):
            directory.chmod(0o755)
        (self.tree / "nested/victim").write_text("original\n")
        self.outside = self.base / "outside"
        self.outside.mkdir()
        source = (ROOT / "scripts/purge-installed-aegis.sh").read_text()
        marker = ("# >>> AEGIS fail-closed tree removal", "# <<< AEGIS fail-closed tree removal")
        block = marker[0] + source.split(marker[0], 1)[1].split(marker[1], 1)[0]
        self.fs = {"__name__": "aegis_fs_removal_under_test"}
        exec(compile(block, "<fail-closed tree removal>", "exec"), self.fs)

    def remove(self):
        fs = self.fs
        plan = fs["inspect"](str(self.root), "var/lib/aegis-client", (), str(self.root))
        try:
            fs["erase"](*plan)
        finally:
            fs.get("release", lambda plan: os.close(plan[0]))(plan)

    def swap(self):
        """Move the original out of the tree and leave a decoy under its name."""
        os.rename(self.tree / "nested/victim", self.outside / "victim")
        (self.tree / "nested/victim").write_text("decoy\n")

    def quarantined(self):
        return sorted(self.root.glob("var/lib/.aegis-quarantine-*/*"))

    def swapping(self):
        """Swap the victim right before the first call that removes or moves it
        by name (os.unlink before the fix, os.rename into the quarantine after)."""
        real_rename, real_unlink = os.rename, os.unlink
        swapped = []

        def first(path):
            if path == "victim" and not swapped:
                swapped.append(True)
                self.swap()

        def rename(src, dst, *args, **kwargs):
            first(src)
            return real_rename(src, dst, *args, **kwargs)

        def unlink(path, *args, **kwargs):
            first(path)
            return real_unlink(path, *args, **kwargs)
        return swapped, mock.patch.object(self.fs["os"], "rename", rename), \
            mock.patch.object(self.fs["os"], "unlink", unlink)

    def test_a_swap_between_the_last_check_and_the_removal_keeps_the_decoy(self):
        """reviewer_a 15:12Z: the decoy swapped in right before the removal must
        survive (put back under its name) and the removal must refuse."""
        swapped, rename, unlink = self.swapping()
        with rename, unlink:
            with self.assertRaisesRegex(self.fs["Refused"], "victim"):
                self.remove()
        self.assertTrue(swapped)
        self.assertEqual((self.outside / "victim").read_text(), "original\n")
        self.assertTrue((self.tree / "nested/victim").is_file(), "the decoy was deleted")
        self.assertEqual((self.tree / "nested/victim").read_text(), "decoy\n")
        self.assertEqual(self.quarantined(), [])

    def test_a_decoy_that_cannot_go_back_stays_in_the_quarantine(self):
        swapped, rename, unlink = self.swapping()
        with rename, unlink, mock.patch.dict(self.fs, {"rename_noreplace": lambda *_a: False}):
            with self.assertRaisesRegex(self.fs["Refused"], "kept in the quarantine"):
                self.remove()
        kept = self.quarantined()
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0].read_text(), "decoy\n")
        self.assertEqual((self.outside / "victim").read_text(), "original\n")

    def test_a_swap_between_stat_and_removal_refuses(self):
        real_stat = os.stat
        seen = []

        def stat_then_swap(path, *args, **kwargs):
            result = real_stat(path, *args, **kwargs)
            if path == "victim" and kwargs.get("dir_fd") is not None:
                seen.append(True)
                if len(seen) == 2:
                    self.swap()
            return result
        with mock.patch.object(self.fs["os"], "stat", stat_then_swap):
            with self.assertRaisesRegex(self.fs["Refused"], "victim"):
                self.remove()
        self.assertEqual((self.outside / "victim").read_text(), "original\n")
        self.assertEqual((self.tree / "nested/victim").read_text(), "decoy\n")

    def test_a_hard_linked_file_refuses_before_removal(self):
        os.link(self.tree / "nested/victim", self.outside / "second-name")
        with self.assertRaisesRegex(self.fs["Refused"], "hard link"):
            self.remove()
        self.assertTrue((self.tree / "nested/victim").is_file())

    def test_a_nested_directory_open_to_group_or_others_refuses(self):
        for mode in (0o775, 0o757, 0o777):
            with self.subTest(mode=oct(mode)):
                (self.tree / "nested").chmod(mode)
                with self.assertRaisesRegex(self.fs["Refused"], "nested"):
                    self.remove()
                self.assertTrue((self.tree / "nested/victim").is_file())
        (self.tree / "nested").chmod(0o755)
        self.remove()
        self.assertFalse(os.path.lexists(self.tree))
        self.assertEqual(sorted(self.root.glob("var/lib/.aegis-quarantine-*")), [])

    def test_a_target_open_to_group_or_others_refuses(self):
        """reviewer_a 15:12Z: the target's own owner and mode are constrained too."""
        self.tree.chmod(0o777)
        with self.assertRaisesRegex(self.fs["Refused"], "aegis-client is not a directory of root"):
            self.remove()
        self.assertTrue((self.tree / "nested/victim").is_file())


class ProductConfigLinkException(unittest.TestCase):
    """CHG-2026-11-14-30: the release removal admits exactly one link, the one
    the client postinst creates: etc/aegis/client/aegis.toml -> aegis-client.toml
    (relative, same directory). It is unlinked with unlinkat (dir_fd) and never
    followed. Any other link, or this path with any other target, refuses."""

    LINKS = (("etc/aegis/client/aegis.toml", "aegis-client.toml"),)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="aegis-product-link-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.base.chmod(0o700)
        self.root = self.base / "root"
        (self.root / "etc/aegis/client").mkdir(parents=True)
        for directory in (self.root, self.root / "etc", self.root / "etc/aegis",
                          self.root / "etc/aegis/client"):
            directory.chmod(0o755)
        (self.root / "etc/aegis/client/aegis-client.toml").write_text("bundle\n")
        self.outside = self.base / "outside"
        self.outside.mkdir()
        (self.outside / "aegis-client.toml").write_text("outside\n")
        source = (ROOT / "scripts/purge-installed-aegis.sh").read_text()
        marker = ("# >>> AEGIS fail-closed tree removal", "# <<< AEGIS fail-closed tree removal")
        block = marker[0] + source.split(marker[0], 1)[1].split(marker[1], 1)[0]
        self.fs = {"__name__": "aegis_fs_removal_under_test"}
        exec(compile(block, "<fail-closed tree removal>", "exec"), self.fs)

    def remove(self):
        fs = self.fs
        plan = fs["inspect"](str(self.root), "etc/aegis/client", (), str(self.root), False, self.LINKS)
        try:
            fs["erase"](*plan, self.LINKS)
        finally:
            fs.get("release", lambda plan: os.close(plan[0]))(plan)

    def test_the_exact_link_is_unlinked_with_unlinkat_and_never_followed(self):
        """Since reviewer_a 15:12Z the link is renamed (renameat) into the private
        quarantine and unlinked there (unlinkat); it is never followed."""
        link = self.root / "etc/aegis/client/aegis.toml"
        link.symlink_to("aegis-client.toml")
        # Dangling once the target is gone first: following it would fail.
        (self.root / "etc/aegis/client/aegis-client.toml").unlink()
        renames, unlinks = [], []
        real_rename, real_unlink, real_stat = os.rename, os.unlink, os.stat

        def rename(src, dst, *args, **kwargs):
            renames.append((src, kwargs.get("src_dir_fd"), kwargs.get("dst_dir_fd")))
            return real_rename(src, dst, *args, **kwargs)

        def unlink(path, *args, **kwargs):
            unlinks.append((path, kwargs.get("dir_fd")))
            return real_unlink(path, *args, **kwargs)

        def no_follow_stat(path, *args, **kwargs):
            if path == "aegis.toml":
                self.assertIs(kwargs.get("follow_symlinks"), False, "the link was followed")
            return real_stat(path, *args, **kwargs)
        with mock.patch.object(self.fs["os"], "rename", rename), \
             mock.patch.object(self.fs["os"], "unlink", unlink), \
             mock.patch.object(self.fs["os"], "stat", no_follow_stat):
            self.remove()
        moved = [row for row in renames if row[0] == "aegis.toml"]
        self.assertEqual(len(moved), 1)
        self.assertIsNotNone(moved[0][1])
        self.assertIsNotNone(moved[0][2])
        self.assertTrue(unlinks and all(fd is not None for _name, fd in unlinks))
        self.assertFalse(os.path.lexists(self.root / "etc/aegis/client"))
        self.assertEqual((self.outside / "aegis-client.toml").read_text(), "outside\n")

    def test_the_product_path_with_any_other_target_refuses(self):
        for text in (str(self.outside / "aegis-client.toml"), "./aegis-client.toml",
                     "../client/aegis-client.toml", "aegis-client.toml/", "other.toml",
                     "../../../" + str(self.outside.relative_to("/")) + "/aegis-client.toml"):
            with self.subTest(target=text):
                link = self.root / "etc/aegis/client/aegis.toml"
                if os.path.lexists(link):
                    link.unlink()
                link.symlink_to(text)
                with self.assertRaisesRegex(self.fs["Refused"], "aegis.toml is a symbolic link"):
                    self.remove()
                self.assertTrue(link.is_symlink())
                self.assertEqual((self.outside / "aegis-client.toml").read_text(), "outside\n")

    def test_the_product_target_under_any_other_path_refuses(self):
        for name in ("etc/aegis/client/aegis.toml.bak", "etc/aegis/client/sub/aegis.toml",
                     "etc/aegis/client/aegis-client.toml.link"):
            with self.subTest(path=name):
                link = self.root / name
                link.parent.mkdir(exist_ok=True)
                link.parent.chmod(0o755)
                link.symlink_to("aegis-client.toml")
                with self.assertRaisesRegex(self.fs["Refused"], "is a symbolic link"):
                    self.remove()
                self.assertTrue(link.is_symlink())
                link.unlink()


if __name__ == "__main__":
    unittest.main()
