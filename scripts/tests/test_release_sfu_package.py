"""Inert package-input checks. No native build or LiveKit session is run."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import shutil
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PACKAGE = load("release_sfu", ROOT / "scripts/lib/release-sfu.py")
FIXTURE = load("native_fixture", ROOT / "scripts/tests/test_linux_sfu_native_preflight.py")
PACKAGING = load("role_fixture", ROOT / "scripts/test-project-license-packaging.py")


class PackageInputs(unittest.TestCase):
    def setUp(self):
        self.fixture = FIXTURE.NativePreflight()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.execution = self.fixture.execution
        license_bytes = (ROOT / "tools/macos/aegis-network-extension/legal/LICENSE-LIBVPX").read_bytes()
        (self.execution / "source/LICENSE").write_bytes(license_bytes)
        self.fixture.report["assets"]["source/LICENSE"] = {
            "bytes": len(license_bytes), "sha256": hashlib.sha256(license_bytes).hexdigest()}
        (self.execution / "source/PATENTS").write_bytes(
            (ROOT / "packaging/licenses/libvpx/PATENTS").read_bytes())
        self.fixture.report["profile"] = "linux-x86_64"
        self.fixture.report["recipe_sha256"] = hashlib.sha256(
            (ROOT / "scripts/qa/sfu-libvpx-native-r1.py").read_bytes()).hexdigest()
        self.notices = self.fixture.root / "notices"
        scopes = "linux-x64-client,linux-x64-server,linux-arm64-client,linux-arm64-server"
        registry = "registry+https://github.com/rust-lang/crates.io-index"
        self.notices.write_text(
            "name | version | source | SPDX license expression | scopes | upstream license files\n"
            f"vpx-rs | 0.2.1 | {registry} | BSD-2-Clause | {scopes} | LICENSE\n"
            f"env-libvpx-sys | 5.1.3 | {registry} | MPL-2.0 | {scopes} | LICENSE\n")
        self.environment = {
            "AEGIS_SFU_NATIVE_EXECUTION": str(self.execution),
            "AEGIS_SFU_NATIVE_RECEIPT": str(self.fixture.receipt),
            "AEGIS_SFU_NATIVE_RECEIPT_SHA256": self.fixture.write_report(),
            "AEGIS_SFU_NOTICES": str(self.notices),
        }
        # Only the Cargo-based whole-notice regeneration is simulated here.
        self.generator = self.enterContext(mock.patch.object(PACKAGE.subprocess, "run"))

    def check(self):
        return PACKAGE.native_inputs("x86_64", self.environment)

    def test_native_receipt_license_symbols_and_complete_notice_scope_are_checked(self):
        checked = self.check()[-1]
        self.assertEqual(checked["architecture"], "x86_64")
        argv = self.generator.call_args.args[0]
        self.assertIn("--private-linux-sfu", argv)
        self.assertIn("--check", argv)
        self.assertTrue(self.generator.call_args.kwargs["check"])
        self.assertIn("SYMBOLS", checked["staged_inputs"])

    def test_native_identity_mismatches_refuse(self):
        for field, value in (("profile", "host"), ("recipe_sha256", "0" * 64)):
            with self.subTest(field=field):
                before = self.fixture.report[field]
                self.fixture.report[field] = value
                self.environment["AEGIS_SFU_NATIVE_RECEIPT_SHA256"] = self.fixture.write_report()
                with self.assertRaises(ValueError):
                    self.check()
                self.fixture.report[field] = before
        self.environment["AEGIS_SFU_NATIVE_RECEIPT_SHA256"] = "0" * 64
        with self.assertRaises(ValueError):
            self.check()

    def test_dynamic_and_alternate_native_paths_refuse(self):
        for name, value in (("VPX_DYNAMIC", "1"), ("VPX_LIB_DIR", "/tmp"),
                            ("VPX_INCLUDE_DIR", "/tmp"), ("VPX_STATIC", "0"),
                            ("PKG_CONFIG_LIBDIR_x86_64_unknown_linux_gnu", "/tmp"),
                            ("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER", "other"),
                            ("RUSTFLAGS", "-L /tmp")):
            with self.subTest(name=name), self.assertRaises(ValueError):
                PACKAGE.native_inputs("x86_64", dict(self.environment, **{name: value}))
        with self.assertRaises(ValueError):
            PACKAGE.native_inputs("armv7l", self.environment)

    def test_missing_linux_notice_profile_and_changed_patents_refuse(self):
        original = self.notices.read_text()
        self.notices.write_text(original.replace("linux-x64-server", "other-server"))
        with self.assertRaises(ValueError):
            self.check()
        self.notices.write_text(original)
        (self.execution / "source/PATENTS").write_text("changed text")
        with self.assertRaises(ValueError):
            self.check()

    def test_notice_regeneration_failure_refuses(self):
        self.generator.side_effect = subprocess.CalledProcessError(1, ["notice-generator"])
        with self.assertRaises(subprocess.CalledProcessError):
            self.check()

    def test_staging_rejects_asset_change_and_dynamic_elf(self):
        inputs = self.check()
        doc = self.fixture.root / "doc"
        doc.mkdir()
        binary = self.fixture.root / "binary"
        binary.write_bytes(b"inert executable fixture")
        with mock.patch.object(PACKAGE.NATIVE, "verify_elf", side_effect=ValueError("dynamic")):
            with self.assertRaises(ValueError):
                PACKAGE.stage_inputs(*inputs, doc, binary, binary)
        (self.execution / "source/LICENSE").write_text("changed after preflight")
        with mock.patch.object(PACKAGE.NATIVE, "verify_elf"):
            with self.assertRaises(ValueError):
                PACKAGE.stage_inputs(*inputs, doc, binary, binary)

    def test_staging_preserves_source_texts_symbols_and_receipt(self):
        inputs = self.check()
        doc = self.fixture.root / "doc"
        doc.mkdir()
        binary = self.fixture.root / "binary"
        binary.write_bytes(b"inert executable fixture")
        with mock.patch.object(PACKAGE.NATIVE, "verify_elf") as verify:
            PACKAGE.stage_inputs(*inputs, doc, binary, binary)
        self.assertEqual(verify.call_count, 2)
        native = doc / "third-party/libvpx"
        for name, source in (
                ("LICENSE", self.execution / "source/LICENSE"),
                ("PATENTS", self.execution / "source/PATENTS"),
                ("SYMBOLS", self.execution / "logs/symbols.stdout"),
                ("native-receipt.json", self.fixture.receipt)):
            self.assertEqual((native / name).read_bytes(), source.read_bytes())
        inventory = json.loads((native / "inventory.json").read_text())
        self.assertFalse(inventory["media_qualified"])
        self.assertFalse(inventory["installed_acceptance"])
        for name, expected in inventory["files"].items():
            self.assertEqual(hashlib.sha256((native / name).read_bytes()).hexdigest(), expected)
        self.assertIn("third-party/libvpx/SYMBOLS", (doc / "THIRD-PARTY-NOTICES").read_text())


class PackageSwitch(unittest.TestCase):
    def run_switch(self, mode, preflight_status=0):
        environment = dict(os.environ, ROOT=str(ROOT), ARCH="x86_64",
                           PREFLIGHT_STATUS=str(preflight_status))
        environment.pop("AEGIS_BUILD_SFU_MEDIA", None)
        if mode is not None:
            environment["AEGIS_BUILD_SFU_MEDIA"] = mode
        environment.update({name: "/synthetic-input" for name in (
            "AEGIS_SFU_NATIVE_EXECUTION", "AEGIS_SFU_NATIVE_RECEIPT",
            "AEGIS_SFU_NATIVE_RECEIPT_SHA256", "AEGIS_SFU_NOTICES")})
        environment.pop("AEGIS_RELEASE_CROSS_TARGET", None)
        command = '''set -eu
source "$ROOT/scripts/lib/release-sfu.sh"
python3() { printf 'NATIVE_PREFLIGHT\n'; return "$PREFLIGHT_STATUS"; }
if ! configure_release_sfu; then exit 1; fi
printf 'server=%s client=%s\n' "$SFU_SERVER_FEATURES" "$SFU_CLIENT_SUFFIX"
printf 'cargo=%s verify=%s\n' "${SFU_CARGO_ARGS[*]}" "${SFU_VERIFY_ARGS[*]}"
'''
        return subprocess.run(["bash", "-c", command], env=environment,
                              capture_output=True, text=True, check=False)

    def test_default_does_not_probe_or_enable_native_library(self):
        for mode in (None, "0"):
            result = self.run_switch(mode)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("NATIVE_PREFLIGHT", result.stdout)
            self.assertIn("server=none client=\n", result.stdout)
            self.assertIn("cargo= verify=\n", result.stdout)

    def test_opt_in_enables_media_and_exact_server_check_together(self):
        result = self.run_switch("1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("NATIVE_PREFLIGHT", result.stdout)
        self.assertIn("server=sfu-media-vp8 client=,sfu-media-vp8", result.stdout)
        self.assertIn("cargo=--features sfu-media-vp8 verify=--sfu-media-vp8", result.stdout)

    def test_invalid_switch_refuses(self):
        for mode in ("", "true", "01", "2"):
            self.assertNotEqual(self.run_switch(mode).returncode, 0)

    def test_failed_native_preflight_cannot_enable_media(self):
        result = self.run_switch("1", preflight_status=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("server=sfu-media-vp8", result.stdout)


class RoleDocuments(unittest.TestCase):
    def setUp(self):
        self.fixture = PACKAGING.Packaging()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        result = self.fixture.run_packager("build-package-root.sh")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        candidates = list(self.fixture.output.glob("frivane-package-root-*-linux-x86_64"))
        self.assertEqual(len(candidates), 1)
        self.seed = Path(self.fixture.temp.name) / "native-doc-seed"
        shutil.copytree(candidates[0], self.seed)
        self.documents = {
            "LICENSE": (ROOT / "tools/macos/aegis-network-extension/legal/LICENSE-LIBVPX").read_bytes(),
            "PATENTS": (ROOT / "packaging/licenses/libvpx/PATENTS").read_bytes(),
            "SYMBOLS": b"inert symbol fixture; not a native build\n",
            "native-receipt.json": b'{"fixture_only":true}\n',
            "inventory.json": b'{"fixture_only":true}\n',
        }
        self.native = self.seed / "rootfs/usr/share/doc/aegis/third-party/libvpx"
        self.native.mkdir()
        for name, content in self.documents.items():
            (self.native / name).write_bytes(content)
        self.fixture.env.update(AEGIS_BUILD_SFU_MEDIA="1",
                                SFU_ROLE_SEED=str(self.seed),
                                SFU_ROLE_PACKAGE=candidates[0].name)
        # Only the package-root producer is replaced. The role packagers,
        # document copy helper and payload/spec checks execute unchanged.
        PACKAGING.write(self.fixture.root / "scripts/build-package-root.sh", '''#!/bin/bash
set -eu
mkdir -p "$1/$SFU_ROLE_PACKAGE"
cp -a "$SFU_ROLE_SEED/." "$1/$SFU_ROLE_PACKAGE/"
''', 0o755)

    def assert_payload(self, suffix):
        for role in ("aegis-client", "aegis-server"):
            artifacts = list(self.fixture.output.glob(role.replace("aegis", "frivane") + "*" + suffix))
            self.assertEqual(len(artifacts), 1)
            with PACKAGING.open_payload(artifacts[0]) as payload:
                members = {item.name.lstrip("./"): item for item in payload.getmembers()}
                for name, expected in self.documents.items():
                    path = f"usr/share/doc/{role}/third-party/libvpx/{name}"
                    self.assertIn(path, members)
                    self.assertEqual(payload.extractfile(members[path]).read(), expected)
                    self.assertEqual(members[path].mode & 0o777, 0o644)
            if suffix == ".rpm":
                spec = (self.fixture.output / (role.replace("aegis", "frivane") + ".fixture.spec")).read_text()
                self.assertIn(f"%dir /usr/share/doc/{role}/third-party/libvpx\n", spec)
                for name in ("LICENSE", "PATENTS"):
                    self.assertIn(f"%license /usr/share/doc/{role}/third-party/libvpx/{name}\n", spec)

    def test_split_deb_preserves_checked_native_documents_in_both_roles(self):
        result = self.fixture.run_packager("build-split-deb-packages.sh")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assert_payload(".deb")

    def test_rpm_preserves_checked_native_documents_and_closed_spec(self):
        result = self.fixture.run_packager("build-rpm-packages.sh", restrictive_umask=True)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assert_payload(".rpm")

    def test_role_packages_refuse_missing_native_patents(self):
        (self.native / "PATENTS").unlink()
        for name in ("build-split-deb-packages.sh", "build-rpm-packages.sh"):
            result = self.fixture.run_packager(name)
            self.assertNotEqual(result.returncode, 0)
        self.assertFalse(list(self.fixture.output.glob("*.deb")))
        self.assertFalse(list(self.fixture.output.glob("*.rpm")))


if __name__ == "__main__":
    unittest.main()
