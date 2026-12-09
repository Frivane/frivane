#!/usr/bin/env python3
"""Exercise stopped-disk failure projection without retaining guest logs."""

import importlib.util
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from unittest import mock


HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("hosted_r10", HERE / "run-hosted-guest-r10.py")
hosted = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hosted)


class FakeGuest:
    files = {}
    mountpoints = {"/": "/dev/root"}
    mount_failures = frozenset()
    drive_options = []

    def __init__(self, **_kwargs):
        pass

    def set_backend(self, _backend):
        pass

    def add_drive_opts(self, _disk, **_kwargs):
        type(self).drive_options.append(_kwargs)

    def launch(self):
        pass

    def inspect_os(self):
        return ["root"]

    def inspect_get_mountpoints(self, _root):
        return type(self).mountpoints

    def mount_ro(self, _device, _mountpoint):
        if _mountpoint in type(self).mount_failures:
            raise RuntimeError("guestfs: PRIVATE_SECRET /guest/private/key: mount")

    def exists(self, path):
        return path in self.files

    def lstatns(self, path):
        if path not in self.files:
            raise RuntimeError("guestfs: private guest path was absent")
        return {"st_size": len(self.files[path]), "st_mode": stat.S_IFREG | 0o600,
                "st_nlink": 1}

    def download(self, source, destination):
        Path(destination).write_bytes(self.files[source])

    def close(self):
        pass


class FaultGuest(FakeGuest):
    operation = None
    suffix = None

    def __getattribute__(self, name):
        original = super().__getattribute__(name)
        if name != type(self).operation:
            return original

        def inject(*args, **kwargs):
            if type(self).suffix is None or (args and str(args[0]).endswith(type(self).suffix)):
                if name == "download":
                    Path(args[1]).write_bytes(b"PRIVATE_SECRET partial copy")
                raise RuntimeError("guestfs: PRIVATE_SECRET /guest/private/key: unreachable")
            return original(*args, **kwargs)
        return inject


class HostedOfflineEvidence(unittest.TestCase):
    head = "a" * 40

    def run_extract(self, files, guest_factory=FakeGuest):
        FakeGuest.files = files
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            success, failed = work / "success", work / "failed"
            success.mkdir()
            failed.mkdir()
            with mock.patch.dict(sys.modules, {"guestfs": types.SimpleNamespace(GuestFS=guest_factory)}):
                try:
                    outcome = hosted.extract(work / "stopped.qcow2", work, self.head,
                                             success, failed)
                except RuntimeError as error:
                    outcome = str(error)
            names = sorted(path.name for path in failed.iterdir())
            terminal = json.loads((failed / "guest-terminal.json").read_bytes()) if (
                failed / "guest-terminal.json").exists() else None
            self.assertFalse(any(b"PRIVATE_SECRET" in path.read_bytes()
                                 for path in work.rglob("*") if path.is_file()))
            return outcome, names, terminal

    def test_guestfs_runtime_errors_have_fixed_codes_and_never_retain_text(self):
        status_failed = json.dumps({"schema": 1, "head": self.head, "exit_code": 1}).encode()
        status_success = json.dumps({"schema": 1, "head": self.head, "exit_code": 0}).encode()
        evidence = b"public test receipt"
        manifest = json.dumps({"retained": [{"name": "preflight--root-readiness.stdout",
                                             "sha256": hashlib.sha256(evidence).hexdigest()}]}).encode()
        failed_files = {
            hosted.GUEST_ROOT + "/status.json": status_failed,
            hosted.GUEST_ROOT + "/failed/retained-allowlist.json": manifest,
            hosted.GUEST_ROOT + "/failed/preflight--root-readiness.stdout": evidence,
        }
        success_files = {
            hosted.GUEST_ROOT + "/status.json": status_success,
            hosted.GUEST_ROOT + "/success/native39-success.json": b"{}",
            hosted.GUEST_ROOT + "/success/server-source-closure.json": b"{}",
        }
        cases = (
            ("set_backend", None, "offline_guest_backend", failed_files),
            ("add_drive_opts", None, "offline_guest_drive", failed_files),
            ("launch", None, "offline_guest_launch", failed_files),
            ("inspect_os", None, "offline_guest_inspect", failed_files),
            ("inspect_get_mountpoints", None, "offline_guest_mountpoints", failed_files),
            ("mount_ro", None, "offline_guest_mount", failed_files),
            ("exists", "/status.json", "offline_guest_status_exists", failed_files),
            ("lstatns", "/status.json", "offline_guest_status_stat", failed_files),
            ("download", "/status.json", "offline_guest_status_copy", failed_files),
            ("exists", "/retained-allowlist.json", "offline_guest_manifest_exists", failed_files),
            ("lstatns", "/retained-allowlist.json", "offline_guest_manifest_stat", failed_files),
            ("download", "/retained-allowlist.json", "offline_guest_manifest_copy", failed_files),
            ("lstatns", "/preflight--root-readiness.stdout", "offline_guest_failure_stat", failed_files),
            ("download", "/preflight--root-readiness.stdout", "offline_guest_failure_copy", failed_files),
            ("lstatns", "/native39-success.json", "offline_guest_success_stat", success_files),
            ("download", "/native39-success.json", "offline_guest_success_copy", success_files),
            ("close", None, "offline_guest_close", failed_files),
        )
        for operation, suffix, expected, files in cases:
            with self.subTest(expected=expected):
                FaultGuest.operation, FaultGuest.suffix = operation, suffix
                result, _, _ = self.run_extract(files, FaultGuest)
                self.assertEqual(result, expected)
                self.assertIn(hosted.failure_phase("offline_evidence", result), {
                    "offline_guest_mount", "offline_guest_status", "offline_success_evidence",
                    "offline_failure_manifest", "offline_guest_close"})

        def fail_create(**_kwargs):
            raise RuntimeError("guestfs: PRIVATE_SECRET /guest/private/key: create")
        result, _, _ = self.run_extract(failed_files, fail_create)
        self.assertEqual(result, "offline_guest_create")

    def test_close_error_does_not_replace_primary_refusal(self):
        class MissingAndClose(FakeGuest):
            def close(self):
                raise RuntimeError("guestfs: PRIVATE_SECRET /guest/private/key: close")
        result, _, _ = self.run_extract({}, MissingAndClose)
        self.assertEqual(result, "guest_terminal_status_missing")

    def test_failed_guest_without_retainer_manifest_has_fixed_refusal(self):
        status = json.dumps({"schema": 1, "head": self.head, "exit_code": 1}).encode()
        result, names, terminal = self.run_extract({hosted.GUEST_ROOT + "/status.json": status})
        self.assertEqual(result, "guest_failure_manifest_missing")
        self.assertEqual(hosted.failure_phase("offline_evidence", result),
                         "offline_failure_manifest")
        self.assertEqual(names, ["guest-terminal.json"])
        self.assertEqual(terminal, {"schema": 1, "head": self.head,
                                    "exit_code": 1, "release_acceptance": False})

    def test_missing_guest_terminal_status_has_fixed_refusal(self):
        result, names, terminal = self.run_extract({})
        self.assertEqual(result, "guest_terminal_status_missing")
        self.assertEqual(hosted.failure_phase("offline_evidence", result),
                         "offline_guest_status")
        self.assertEqual(names, [])
        self.assertIsNone(terminal)

    def test_empty_allowlisted_guest_failure_remains_failure(self):
        status = json.dumps({"schema": 1, "head": self.head, "exit_code": 1}).encode()
        manifest = json.dumps({"retained": [], "native_raw_outputs_collected": False,
                               "release_acceptance": False}).encode()
        result, names, terminal = self.run_extract({
            hosted.GUEST_ROOT + "/status.json": status,
            hosted.GUEST_ROOT + "/failed/retained-allowlist.json": manifest})
        self.assertIs(result, False)
        self.assertEqual(names, ["guest-terminal.json", "retained-allowlist.json"])
        self.assertEqual(terminal["exit_code"], 1)

    def test_changed_failure_leaf_is_not_retained(self):
        status = json.dumps({"schema": 1, "head": self.head, "exit_code": 1}).encode()
        manifest = json.dumps({"retained": [{"name": "preflight--root-readiness.stdout",
                                             "sha256": "0" * 64}]}).encode()
        result, names, terminal = self.run_extract({
            hosted.GUEST_ROOT + "/status.json": status,
            hosted.GUEST_ROOT + "/failed/retained-allowlist.json": manifest,
            hosted.GUEST_ROOT + "/failed/preflight--root-readiness.stdout": b"changed"})
        self.assertEqual(result, "guest_failure_evidence_digest_refused")
        self.assertEqual(names, ["guest-terminal.json", "retained-allowlist.json"])
        self.assertEqual(terminal["exit_code"], 1)

    def test_required_mounts_and_qcow2_format_remain_fail_closed(self):
        class MountGuest(FakeGuest):
            mountpoints = {"/": "/dev/root", "/boot/efi": "/dev/efi",
                           "/var": "/dev/var", "/tmp": "/dev/tmp"}
            mount_failures = frozenset()
            drive_options = []

        status = json.dumps({"schema": 1, "head": self.head, "exit_code": 1}).encode()
        manifest = json.dumps({"retained": [], "release_acceptance": False}).encode()
        files = {hosted.GUEST_ROOT + "/status.json": status,
                 hosted.GUEST_ROOT + "/failed/retained-allowlist.json": manifest}
        MountGuest.mount_failures = frozenset({"/boot/efi"})
        result, _, _ = self.run_extract(files, MountGuest)
        self.assertIs(result, False)
        self.assertEqual(MountGuest.drive_options[-1],
                         {"readonly": 1, "format": "qcow2"})
        for required in ("/", "/var"):
            with self.subTest(required=required):
                MountGuest.mount_failures = frozenset({required})
                result, names, _ = self.run_extract(files, MountGuest)
                self.assertEqual(result, "offline_guest_mount")
                self.assertEqual(names, [])

        with tempfile.TemporaryDirectory() as directory:
            failed = Path(directory) / "failed"
            failed.mkdir()
            with mock.patch.dict(sys.modules, {"guestfs": types.SimpleNamespace(GuestFS=MountGuest)}):
                MountGuest.mount_failures = frozenset({"/boot/efi"})
                hosted.salvage_stopped_failure(Path(directory) / "disk.qcow2", failed,
                                               "123", "1")
                self.assertEqual(MountGuest.drive_options[-1],
                                 {"readonly": 1, "format": "qcow2"})
                for required in ("/", "/var", "/tmp"):
                    with self.subTest(salvage_required=required):
                        MountGuest.mount_failures = frozenset({required})
                        with self.assertRaisesRegex(RuntimeError, "^offline_guest_mount$"):
                            hosted.salvage_stopped_failure(
                                Path(directory) / "disk.qcow2", failed, "123", "1")


def fixture_git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


class HostedSourceSnapshot(unittest.TestCase):
    def fixture(self, base):
        root = base / "repo"
        root.mkdir()
        fixture_git(root, "init", "-q")
        fixture_git(root, "config", "user.email", "fixture@example.invalid")
        fixture_git(root, "config", "user.name", "Fixture")
        files = {
            "src/main.rs": "fn main() {}\n",
            "nested/targeted.txt": "included\n",
            "a/ok.txt": "included\n",
            "artifacts/receipt.json": "excluded\n",
            "a/target/object.o": "excluded\n",
            "a/.scratch-old/copy.txt": "excluded\n",
            ".scratch-top/copy.txt": "excluded\n",
        }
        for name, body in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body)
        fixture_git(root, "add", ".")
        fixture_git(root, "commit", "-qm", "fixture")
        return root

    def test_exact_commit_manifest_archive_and_sparse_guest(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = self.fixture(base)
            with (root / ".git/config").open("ab") as config:
                config.write(b"\n[credential]\n\thelper = fake-private-token\n")
            head = subprocess.check_output(["git", "-C", str(root),
                                            "rev-parse", "HEAD"]).strip()
            (root / ".git/shallow").write_bytes(head + b"\n")
            work = base / "work"
            work.mkdir()
            with mock.patch.object(hosted, "ROOT", root):
                archive, archive_sha, manifest, manifest_sha = hosted.source_checkout(work)
            self.assertEqual(hosted.sha(archive), archive_sha)
            self.assertEqual(hosted.sha(manifest), manifest_sha)
            value = json.loads(manifest.read_bytes())
            self.assertEqual(value["included_members"], 3)
            self.assertEqual(value["excluded_members"], 4)
            self.assertEqual([item["path"] for item in value["files"]],
                             ["a/ok.txt", "nested/targeted.txt", "src/main.rs"])
            with tarfile.open(archive, "r:") as source:
                transported_config = source.extractfile(".git/config").read()
                self.assertEqual(transported_config, hosted.SANITIZED_GIT_CONFIG)
                self.assertNotIn(b"fake-private-token", transported_config)
                self.assertEqual(source.extractfile(".git/shallow").read(), head + b"\n")
                self.assertFalse(any("/hooks/" in item.name for item in source.getmembers()))
                names = [item.name.removeprefix("./") for item in source.getmembers()
                         if item.isfile() and not item.name.removeprefix("./").startswith(".git")]
                self.assertEqual(names, [item["path"] for item in value["files"]])
                guest = base / "guest"
                guest.mkdir()
                source.extractall(guest, filter="data")
            # The production verifier fixes /home/ubuntu paths. Replace only
            # those two roots for this disposable local fixture.
            guest_manifest = base / "source-manifest.json"
            guest_manifest.write_bytes(manifest.read_bytes())
            verifier = hosted.source_verifier().replace(
                "root=Path('/home/ubuntu/aegis')", f"root=Path({str(guest)!r})").replace(
                "Path('/home/ubuntu/source-manifest.json')",
                f"Path({str(guest_manifest)!r})")
            script = base / "source-verify.py"
            script.write_text(verifier)
            result = subprocess.run([sys.executable, "-I", str(script), str(guest_manifest),
                                     manifest_sha, value["head"]], capture_output=True,
                                    check=False)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            receipt = json.loads(result.stdout)
            self.assertEqual(receipt["status"], "filtered_source_verified")
            self.assertEqual(receipt["manifest_sha256"], manifest_sha)
            for excluded in ("artifacts/receipt.json", "a/target/object.o",
                             "a/.scratch-old/copy.txt", ".scratch-top/copy.txt"):
                self.assertFalse((guest / excluded).exists())
            self.assertFalse(subprocess.check_output(
                ["git", "-C", str(guest), "status", "--porcelain"]))

    def test_any_tracked_symlink_remains_a_refusal(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = self.fixture(base)
            (root / "artifacts" / "link").symlink_to("/tmp/private")
            fixture_git(root, "add", ".")
            fixture_git(root, "commit", "-qm", "excluded link")
            work = base / "work"
            work.mkdir()
            with mock.patch.object(hosted, "ROOT", root):
                with self.assertRaisesRegex(RuntimeError,
                                            "tracked_symlink_submodule_or_conflict_refused"):
                    hosted.source_checkout(work)

    def test_dirty_tracked_source_cannot_claim_commit_binding(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = self.fixture(base)
            (root / "src/main.rs").write_text("fn changed() {}\n")
            work = base / "work"
            work.mkdir()
            with mock.patch.object(hosted, "ROOT", root):
                with self.assertRaisesRegex(RuntimeError,
                                            "committed_clean_source_required"):
                    hosted.source_checkout(work)
            self.assertFalse((work / "checkout.tar").exists())

    def test_generated_guest_worker_parses_with_manifest_gate(self):
        script = hosted.guest_worker("123", "1", "a" * 40,
                                     "b" * 64, "c" * 64, "d" * 64)
        result = subprocess.run(["bash", "-n"], input=script,
                                capture_output=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertIn(b"source-verify.py", script)
        self.assertIn(b"source-manifest.json", script)


if __name__ == "__main__":
    unittest.main()
