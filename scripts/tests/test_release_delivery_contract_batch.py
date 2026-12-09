"""Mandatory roster, failure continuation and process-group timeout checks."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

SOURCE = Path(__file__).resolve().parents[1] / "qa/release-delivery-contract-batch-r1.py"
SPEC = importlib.util.spec_from_file_location("delivery_batch", SOURCE)
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


class DeliveryBatchTests(unittest.TestCase):
    def test_source_provenance_replaces_stale_caller_values_without_mutating_them(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "Cargo.lock").write_text("version = 4\n")
            git_environment = {key: value for key, value in os.environ.items()
                               if not key.startswith("GIT_")}
            git_environment.update({"GIT_CONFIG_NOSYSTEM": "1",
                                    "GIT_CONFIG_GLOBAL": os.devnull,
                                    "GIT_AUTHOR_NAME": "degree team",
                                    "GIT_COMMITTER_NAME": "degree team",
                                    "GIT_AUTHOR_EMAIL": "degree-team@users.noreply.github.com",
                                    "GIT_COMMITTER_EMAIL": "degree-team@users.noreply.github.com"})
            for args in (["init", "-q"], ["add", "Cargo.lock"],
                         ["-c", "user.name=degree team", "-c",
                          "user.email=degree-team@users.noreply.github.com",
                          "-c", "commit.gpgsign=false", "commit", "-qm", "fixture"]):
                subprocess.run(["git", "-C", str(root), *args], check=True,
                               env=git_environment, capture_output=True, timeout=10)
            stale = {"AEGIS_BUILD_GIT_SHA": "stale", "AEGIS_BUILD_TIMESTAMP": "stale",
                     "AEGIS_CARGO_LOCK_SHA256": "stale", "AEGIS_TEST_PRESERVED": "yes"}
            with mock.patch.dict(os.environ, {**git_environment, **stale}, clear=True):
                environment = M.delivery_environment(root)
                for key, value in stale.items():
                    self.assertEqual(os.environ[key], value)
                code = (
                    "import hashlib,os,subprocess; from pathlib import Path; "
                    "source=subprocess.check_output(['git','show','-s','--format=%H%n%cI','HEAD'],"
                    "text=True).splitlines(); "
                    "assert os.environ['AEGIS_BUILD_GIT_SHA']==source[0]; "
                    "assert os.environ['AEGIS_BUILD_TIMESTAMP']==source[1]; "
                    "assert os.environ['AEGIS_CARGO_LOCK_SHA256']=="
                    "hashlib.sha256(Path('Cargo.lock').read_bytes()).hexdigest(); "
                    "assert os.environ['AEGIS_TEST_PRESERVED']=='yes'"
                )
                self.assertEqual(M.run_batch(
                    [("provenance", [sys.executable, "-c", code])], root,
                    root / "logs", timeout=10, environment=environment), 0)

    def test_import_keeps_public_and_private_caller_umasks(self):
        for mode in (0o022, 0o077):
            code = (
                "import os,importlib.util; "
                f"os.umask({mode}); "
                f"s=importlib.util.spec_from_file_location('fresh_collector',{str(SOURCE)!r}); "
                "m=importlib.util.module_from_spec(s); s.loader.exec_module(m); "
                f"print(oct(os.umask({mode})))"
            )
            result = subprocess.run([sys.executable, "-I", "-B", "-c", code],
                                    capture_output=True, text=True, check=True, timeout=10)
            self.assertEqual(result.stdout.strip(), oct(mode))

    def test_mandatory_roster_keeps_both_privilege_contexts(self):
        rows = M.commands(Path("/checkout"), "/user-home")
        self.assertEqual(len(rows), 28)
        self.assertEqual(len({name for name, _ in rows}), 28)
        self.assertEqual(rows[0][1], ["bash", "./scripts/test-release-delivery-contract.sh"])
        self.assertEqual(rows[-1][1], ["bash", "./scripts/test-build-linux-release-program-bundle-contract.sh"])
        script = "./scripts/test-validate-debian-package-host-contract.sh"
        self.assertEqual(rows[6][1], ["bash", script])
        self.assertEqual(rows[7][1], [
            "sudo", "-n", "env", "HOME=/user-home", "PATH=/usr/bin:/bin",
            "AEGIS_TEST_SECRET_READER=/checkout/target/debug/aegis-server", "bash", script])

    def test_failure_continues_later_contract_but_batch_refuses(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            marker = root / "later-ran"
            rows = [("failure", [sys.executable, "-c", "raise SystemExit(7)"]),
                    ("later", [sys.executable, "-c", "from pathlib import Path; Path('later-ran').touch()"])]
            self.assertEqual(M.run_batch(rows, root, root / "logs", timeout=10), 1)
            self.assertTrue(marker.is_file())
            import json
            result = json.loads((root / "logs/summary.json").read_text())
            self.assertFalse(result["accepted"])
            self.assertEqual([r["exit_code"] for r in result["results"]], [7, 0])
            with self.assertRaises(FileExistsError):
                M.run_batch(rows, root, root / "logs", timeout=10)

    def test_timeout_closes_descendant_group_and_keeps_failure(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            code = ("import os,subprocess,sys,time; from pathlib import Path; "
                    "subprocess.Popen([sys.executable,'-c','import time; time.sleep(120)']); "
                    "Path('pgid').write_text(str(os.getpgrp())); time.sleep(120)")
            self.assertEqual(M.run_batch([("timeout", [sys.executable, "-c", code])],
                                         root, root / "logs", timeout=1), 1)
            pgid = int((root / "pgid").read_text())
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                try:
                    os.killpg(pgid, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.05)
            with self.assertRaises(ProcessLookupError):
                os.killpg(pgid, 0)
            import json
            row = json.loads((root / "logs/summary.json").read_text())["results"][0]
            self.assertEqual((row["exit_code"], row["reason"]), (124, "timeout"))

    def test_zero_exit_skip_cannot_admit_the_required_batch(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            rows = [("skipped", [sys.executable, "-c", "print('SKIP: required tool missing')"]),
                    ("later", [sys.executable, "-c", "pass"])]
            self.assertEqual(M.run_batch(rows, root, root / "logs", timeout=10), 1)
            import json
            result = json.loads((root / "logs/summary.json").read_text())
            self.assertFalse(result["accepted"])
            self.assertEqual(result["completed"], 2)
            row = result["results"][0]
            self.assertEqual((row["exit_code"], row["command_exit_code"], row["reason"]),
                             (125, 0, "unexecuted_skip"))


if __name__ == "__main__":
    unittest.main()
