#!/usr/bin/env python3
"""One bounded, source-bound batch of non-build release source contracts.

The candidate is read only. Logs and the result live in a unique private
execution directory; they are never copied into a source evidence archive.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time

os.umask(0o077)
PYTHON = "/opt/homebrew/bin/python3"
BASH = "/bin/bash"
MAX_LOG = 4 << 20
PER_COMMAND_SECONDS = 120
TOTAL_SECONDS = 15 * PER_COMMAND_SECONDS + 60

# The exact fifteen command-level controls. Internal unittest method counts
# stay in each raw log and are not silently promoted to a command-level PASS.
ROSTER = (
    ("evidence_boundary", (PYTHON, "-I", "-B", "scripts/security/test_tracked_evidence_secrets.py")),
    ("evidence_containment", (PYTHON, "-I", "-B", "scripts/security/check-tracked-evidence-secrets.py")),
    ("url_parser", (PYTHON, "-I", "-B", "scripts/security/test_tracked_evidence_url_credentials.py")),
    ("url_containment", (PYTHON, "-I", "-B", "scripts/security/check-tracked-evidence-url-credentials.py")),
    ("audit_policy_ne_lock", (BASH, "scripts/test-cargo-audit-policy-contract.sh")),
    ("cargo_lockfiles", (BASH, "scripts/test-cargo-lockfiles-contract.sh")),
    ("h2_order", (BASH, "scripts/test-h2-pseudo-header-order-contract.sh")),
    ("h2_order_manifest", (BASH, "scripts/test-h2-pseudo-header-order-manifest-contract.sh")),
    ("vendored_integrity", (BASH, "scripts/test-vendored-integrity-contract.sh")),
    ("vendored_advisory_coverage", (BASH, "scripts/test-vendored-advisory-coverage-contract.sh")),
    ("workflow_batch", (PYTHON, "-I", "-B", "scripts/test-ci-batch-workflow-contract.py")),
    ("release_governance", (BASH, "scripts/test-release-governance-contract.sh")),
    ("release_source_ci", (BASH, "scripts/test-release-source-ci-contract.sh")),
    ("b11_soak_observer", (BASH, "scripts/test-soak-route-observer-contract.sh")),
    ("b14_current_routes", (PYTHON, "-I", "-B", "scripts/tests/test_auto_capture.py",
                            "CaptureRefusalTests.test_capture_routes_refuse_unparsed_next_hop_sets",
                            "CaptureRefusalTests.test_redirect_probe_route_refuses_unparsed_next_hop_sets",
                            "CaptureRefusalTests.test_both_halves_require_unique_tun_routes_and_effective_lookup")),
)


def require(ok, label):
    if not ok:
        raise RuntimeError(label)


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for part in iter(lambda: stream.read(1 << 20), b""):
            h.update(part)
    return h.hexdigest()


def write_new(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def source_check(repo, commit, manifest, manifest_sha):
    require(digest(manifest) == manifest_sha, "source_manifest_changed")
    row = json.loads(manifest.read_bytes())
    require(row.get("source_commit") == commit and
            row.get("included_count") == len(row.get("files", [])),
            "source_manifest_identity")
    require(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo,
                                    timeout=15).decode().strip() == commit and
            not subprocess.check_output(["git", "status", "--porcelain",
                                         "--untracked-files=all"], cwd=repo,
                                        timeout=30), "source_checkout_changed")
    seen = set()
    for rel, pin in row["files"]:
        name = Path(rel)
        require(rel not in seen and not name.is_absolute() and ".." not in name.parts
                and not any(x in ("artifacts", "target") or x.startswith(".scratch-")
                            for x in name.parts), "source_member_path")
        seen.add(rel)
        path = repo / name
        require(path.is_file() and not path.is_symlink() and digest(path) == pin,
                "source_member_changed")
    require(len(seen) == row["included_count"], "source_member_count")


def exited_unreaped(pid):
    return os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None


def signal_group(pid, sig):
    try:
        os.killpg(pid, sig)
    except ProcessLookupError:
        pass


def group_members(pgid):
    result = subprocess.run(["/bin/ps", "-axo", "pid=,pgid="], capture_output=True,
                            timeout=5, check=True)
    members = set()
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) == 2 and int(fields[1]) == pgid and int(fields[0]) != pgid:
            members.add(int(fields[0]))
    return members


def close_child(child):
    # Keep the exact group leader unreaped until all descendants have left.
    # macOS refuses killpg for an exited sole leader; prove its group empty first.
    if exited_unreaped(child.pid) and not group_members(child.pid):
        rc = child.wait(timeout=2)
        require(not group_members(child.pid), "child_group_reappeared")
        return rc
    signal_group(child.pid, signal.SIGTERM)
    for sig in (None, signal.SIGKILL):
        if sig is not None:
            signal_group(child.pid, sig)
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            if exited_unreaped(child.pid) and not group_members(child.pid):
                rc = child.wait(timeout=2)
                require(not group_members(child.pid), "child_group_reappeared")
                return rc
            time.sleep(0.1)
    raise RuntimeError("child_group_cleanup_ambiguous")


def one(repo, execution, name, argv, stop):
    log = execution / (name + ".log")
    with log.open("xb") as output:
        child = subprocess.Popen(argv, cwd=repo, stdin=subprocess.DEVNULL,
                                 stdout=output, stderr=subprocess.STDOUT,
                                 start_new_session=True,
                                 env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1",
                                      "CARGO_NET_OFFLINE": "true"})
        started = time.monotonic()
        reason = "exit"
        try:
            while not exited_unreaped(child.pid):
                if stop[0]:
                    reason = "operator_stop"
                elif time.monotonic() - started >= PER_COMMAND_SECONDS:
                    reason = "command_deadline"
                elif log.stat().st_size > MAX_LOG:
                    reason = "log_cap"
                if reason != "exit":
                    break
                time.sleep(0.1)
        finally:
            rc = close_child(child)
        output.flush()
        os.fsync(output.fileno())
    return {"name": name, "argv": list(argv), "exit_code": rc,
            "reason": reason, "elapsed_seconds": round(time.monotonic() - started, 3),
            "log_sha256": digest(log), "log_bytes": log.stat().st_size,
            "log": str(log), "passed": reason == "exit" and rc == 0 and
            log.stat().st_size <= MAX_LOG}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--manifest-sha", required=True)
    parser.add_argument("--operator-sha", required=True)
    parser.add_argument("--execution", type=Path, required=True)
    args = parser.parse_args()
    require(re.fullmatch(r"[0-9a-f]{40}", args.commit) and
            re.fullmatch(r"[0-9a-f]{64}", args.manifest_sha) and
            re.fullmatch(r"[0-9a-f]{64}", args.operator_sha), "hash_shape")
    require(args.repo.is_dir() and not args.repo.is_symlink() and
            args.execution.parent == Path("/private/tmp") and
            not args.execution.exists() and
            digest(Path(__file__).resolve()) == args.operator_sha,
            "operator_or_execution_identity")
    source_check(args.repo, args.commit, args.manifest, args.manifest_sha)
    for _, argv in ROSTER:
        require((args.repo / argv[-1]).is_file() if argv[-1].startswith("scripts/")
                else True, "command_source_missing")
    args.execution.mkdir(mode=0o700)
    stop = [False]
    signal.signal(signal.SIGTERM, lambda *_: stop.__setitem__(0, True))
    began = time.monotonic()
    rows = []
    attempted = 0
    failure = None
    try:
        for name, argv in ROSTER:
            if stop[0] or time.monotonic() - began >= TOTAL_SECONDS:
                failure = "operator_deadline_or_stop"
                break
            attempted += 1
            row = one(args.repo, args.execution, name, argv, stop)
            rows.append(row)
            if not row["passed"]:
                failure = "one_or_more_contracts_failed"
        source_check(args.repo, args.commit, args.manifest, args.manifest_sha)
        require(digest(Path(__file__).resolve()) == args.operator_sha,
                "operator_source_changed")
    except BaseException as error:
        # Do not put arbitrary subprocess/path text into a portable result.
        failure = "internal_" + type(error).__name__
    result = {"schema": "aegis_final_source_contract_batch_r1",
              "source_commit": args.commit, "manifest_sha256": args.manifest_sha,
              "operator_sha256": args.operator_sha, "platform": sys.platform,
              "roster_count": len(ROSTER), "commands_executed": attempted,
              "commands_skipped": len(ROSTER) - attempted,
              "commands_passed": sum(row["passed"] for row in rows),
              "commands_failed": attempted - sum(row["passed"] for row in rows),
              "rows": rows, "failure": failure,
              "accepted": failure is None and len(rows) == len(ROSTER) and
              all(row["passed"] for row in rows)}
    write_new(args.execution / "result.json",
              (json.dumps(result, sort_keys=True, indent=2) + "\n").encode())
    return 0 if result["accepted"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
