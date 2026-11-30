"""Inert source admission checks for the B-09 Linux component operator."""

import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import json

ROOT = Path(__file__).resolve().parents[2]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GUEST = load("b09_linux_guest", "scripts/qa/b09-linux-store-r1/guest.py")
HOST = load("b09_linux_host", "scripts/qa/b09-linux-store-r1/host.py")


class LinuxStoreAdmission(unittest.TestCase):
    def test_public_transport_is_readable_without_changing_private_original(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory);source = root / "private.json";dest = root / "transport.json"
            source.write_text('{"public_source": true}');source.chmod(0o600)
            HOST.stage_public_manifest(source, dest)
            self.assertEqual(source.read_bytes(), dest.read_bytes())
            self.assertEqual(source.stat().st_mode & 0o777, 0o600)
            self.assertEqual(dest.stat().st_mode & 0o777, 0o644)
            with self.assertRaises(FileExistsError):
                HOST.stage_public_manifest(source, dest)

    def test_source_dir_is_created_once_and_refuses_existing_or_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            GUEST.create_source_dir(source)
            self.assertEqual(source.stat().st_mode & 0o777, 0o700)
            with self.assertRaisesRegex(RuntimeError, "source_dir_not_fresh"):
                GUEST.create_source_dir(source)
            redirect = root / "redirect"
            redirect.symlink_to(source, target_is_directory=True)
            with self.assertRaisesRegex(RuntimeError, "source_dir_not_fresh"):
                GUEST.create_source_dir(redirect)

    def test_ordinary_nonzero_retained_but_safety_reason_aborts(self):
        failed = []
        self.assertFalse(GUEST.closed_command_result(
            {"reason": "exit", "log_bytes": 12, "exit_code": 101},
            "store-test", failed))
        self.assertEqual(failed, ["store-test"])
        self.assertTrue(GUEST.closed_command_result(
            {"reason": "exit", "log_bytes": 0, "exit_code": 0},
            "next-list", failed))
        with self.assertRaisesRegex(RuntimeError, "command_safety_refusal"):
            GUEST.closed_command_result(
                {"reason": "command_deadline", "log_bytes": 0, "exit_code": -9},
                "timeout", failed)
        self.assertEqual(failed, ["store-test"])

    def test_exact_roster_refuses_same_count_wrong_name_and_duplicate(self):
        names = "bundle_tokens::tests::one: test\nbundle_tokens::tests::two: test\n"
        digest = hashlib.sha256(b"bundle_tokens::tests::one\n"
                                b"bundle_tokens::tests::two\n").hexdigest()
        self.assertEqual(GUEST.exact_names(names, 2, digest), digest)
        with self.assertRaisesRegex(RuntimeError, "selected_roster_identity"):
            GUEST.exact_names(names.replace("two", "other"), 2, digest)
        with self.assertRaisesRegex(RuntimeError, "selected_roster_identity"):
            GUEST.exact_names(names.replace("two", "one"), 2, digest)

    def test_git_archive_mode_survives_private_umask_and_empty_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "source.tar"
            source = root / "source"
            source.mkdir()
            contents = {"empty.txt": b"", "scripts/run.sh": b"#!/bin/sh\nexit 0\n"}
            with tarfile.open(archive, "w") as tar:
                for name, raw in contents.items():
                    member = tarfile.TarInfo(name)
                    member.size = len(raw)
                    member.mode = 0o755 if name.endswith(".sh") else 0o644
                    tar.addfile(member, io.BytesIO(raw))
            args = SimpleNamespace(archive=archive, archive_sha=GUEST.sha(archive),
                                   source=source)
            rows = {name: hashlib.sha256(raw).hexdigest()
                    for name, raw in contents.items()}
            previous = GUEST.os.umask(0o077)
            original_source_rows = GUEST.source_rows
            try:
                modes = GUEST.extract(args, rows)
                self.assertEqual(modes, {"empty.txt": 0o644, "scripts/run.sh": 0o755})
                self.assertEqual((source / "empty.txt").stat().st_mode & 0o777, 0o644)
                self.assertEqual((source / "scripts/run.sh").stat().st_mode & 0o777, 0o755)
                # Source verification also rejects a later mode change with unchanged bytes.
                GUEST.source_rows = lambda _: rows
                GUEST.verify(args, rows, modes)
                (source / "empty.txt").chmod(0o600)
                with self.assertRaisesRegex(RuntimeError, "source_changed"):
                    GUEST.verify(args, rows, modes)
            finally:
                GUEST.source_rows = original_source_rows
                GUEST.os.umask(previous)

    def test_exact_container_rejects_privilege_mount_and_host_pid(self):
        cid = "a" * 64
        owner = "b" * 64
        name = "reviewer_a-b09-store-dummy"
        row = {"Name": "/" + name, "Image": HOST.IMAGE, "Id": cid,
               "Config": {"Labels": {"org.aegis.reviewer_a.owner": owner}},
               "Mounts": [], "HostConfig": {"NetworkMode": "none",
               "CgroupnsMode": "private", "Privileged": False, "CapDrop": ["ALL"],
               "Init": True, "SecurityOpt": ["no-new-privileges:true"],
               "Memory": 4 << 30, "PidsLimit": 512, "Binds": [], "PidMode": ""}}
        self.assertEqual(HOST.exact_container(row, cid, name, owner), cid)
        for section, key, wrong in (("HostConfig", "Privileged", True),
                                    ("HostConfig", "PidMode", "host"),
                                    ("HostConfig", "CapDrop", []),
                                    ("Config", "Labels", {})):
            altered = {**row, section: {**row[section], key: wrong}}
            with self.assertRaisesRegex(RuntimeError, "container_identity"):
                HOST.exact_container(altered, cid, name, owner)
        altered = {**row, "Mounts": [{"Source": "/host"}]}
        with self.assertRaisesRegex(RuntimeError, "container_identity"):
            HOST.exact_container(altered, cid, name, owner)

    def test_watchdog_absence_precedes_second_exact_cid_pid0_proof(self):
        cid = "a" * 64
        owner = "b" * 64
        name = "reviewer_a-b09-store-dummy"
        label = "org.aegis.reviewer_a.b09-store-dummy"
        with tempfile.TemporaryDirectory() as directory:
            receipts = Path(directory)
            events = []
            state = {"Running": False, "Pid": 0}

            def fake_run(argv, **_):
                events.append(tuple(argv))
                if argv[0] == "/bin/launchctl":
                    if argv[1] == "bootout":
                        (receipts / "guard-stop.jsonl").write_text("guard fired\n")
                    return SimpleNamespace(returncode=113 if argv[1] == "print" and
                                           len([e for e in events if e[1] == "print"]) == 2
                                           else 0, stdout=b"")
                row = {"Name": "/" + name, "Image": HOST.IMAGE, "Id": cid,
                       "Config": {"Labels": {"org.aegis.reviewer_a.owner": owner}},
                       "Mounts": [], "State": state,
                       "HostConfig": {"NetworkMode": "none", "CgroupnsMode": "private",
                       "Privileged": False, "CapDrop": ["ALL"], "Init": True,
                       "SecurityOpt": ["no-new-privileges:true"], "Memory": 4 << 30,
                       "PidsLimit": 512, "Binds": [], "PidMode": ""}}
                return SimpleNamespace(returncode=0, stdout=json.dumps([row]).encode())

            with patch.object(HOST, "run", fake_run):
                self.assertTrue(HOST.disarm_and_recheck(cid, name, owner, label,
                                                         receipts, True))
                self.assertEqual([event[1] for event in events],
                                 ["print", "bootout", "print", "inspect"])
                state["Pid"] = 9
                with self.assertRaisesRegex(RuntimeError,
                                            "postguard_cid_pid0_unproved"):
                    HOST.disarm_and_recheck(cid, name, owner, label,
                                            receipts, False)


if __name__ == "__main__":
    unittest.main()
