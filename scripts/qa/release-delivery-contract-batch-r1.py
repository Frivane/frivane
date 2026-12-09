#!/usr/bin/env python3
"""Run every mandatory delivery contract and retain each independent result."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[2]
_SPEC = importlib.util.spec_from_file_location(
    "delivery_process_closure", Path(__file__).with_name("run-final-source-contracts-r1.py"))
_CLOSURE = importlib.util.module_from_spec(_SPEC)
_CALLER_UMASK = os.umask(0o077)
try:
    _SPEC.loader.exec_module(_CLOSURE)
finally:
    # C15 is also a private-evidence command and sets umask at import time.
    # The original delivery commands must keep their caller's actual policy.
    os.umask(_CALLER_UMASK)
SCRIPTS = (
    "test-release-delivery-contract.sh",
    "test-bootstrap-install-contract.sh",
    "test-package-root-contract.sh",
    "test-deb-package-contract.sh",
    "test-split-deb-packages-contract.sh",
    "test-rpm-packages-contract.sh",
    "test-validate-debian-package-host-contract.sh",
    "test-validate-debian-package-host-contract.sh",
    "test-ubuntu-release-gate-status-contract.sh",
    "test-validate-ubuntu-product-release-contract.sh",
    "test-ubuntu-product-operator-loop-contract.sh",
    "test-build-ubuntu-controlled-pilot-playbook-contract.sh",
    "test-build-ubuntu-controlled-pilot-bundle-contract.sh",
    "test-build-ubuntu-controlled-pilot-review-bundle-contract.sh",
    "test-build-ubuntu-release-review-contract.sh",
    "test-ubuntu-release-wave-status-contract.sh",
    "test-build-ubuntu-release-wave-bundle-contract.sh",
    "test-mimicry-wire-validation-contract.sh",
    "test-build-post-release-stealth-wave-summary-contract.sh",
    "test-validate-mimicry-wire-host-contract.sh",
    "test-macos-wide-pf-contract.sh",
    "test-validate-rpm-package-host-contract.sh",
    "test-linux-package-acceptance-matrix-contract.sh",
    "test-build-linux-next-expansion-playbook-contract.sh",
    "test-build-linux-next-expansion-review-bundle-contract.sh",
    "test-linux-next-expansion-status-contract.sh",
    "test-build-linux-next-expansion-wave-bundle-contract.sh",
    "test-build-linux-release-program-bundle-contract.sh",
)


def commands(root, home):
    result = []
    for index, name in enumerate(SCRIPTS):
        argv = ["bash", "./scripts/" + name]
        if index == 7:
            argv = ["sudo", "-n", "env", "HOME=" + home, "PATH=/usr/bin:/bin",
                    "AEGIS_TEST_SECRET_READER=" + str(root / "target/debug/aegis-server"),
                    *argv]
        result.append((f"{index + 1:02d}-{name.removesuffix('.sh')}" +
                       ("-root" if index == 7 else ""), argv))
    return result


def close(process):
    if process.returncode is not None:
        return process.returncode
    # The shared source closer keeps the leader unreaped, checks descendants,
    # and handles Darwin refusing killpg for an exited sole group leader.
    return _CLOSURE.close_child(process)


def wait_unreaped(process, timeout):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        if _CLOSURE.exited_unreaped(process.pid):
            return
        time.sleep(0.05)
    raise subprocess.TimeoutExpired(process.args, timeout)


def delivery_environment(root):
    # All builders use these source values. Keeping their callers consistent
    # avoids rebuilding the host CLI whenever Cargo observes unset provenance.
    source = subprocess.check_output(
        ["git", "-C", str(root), "show", "-s", "--format=%H%n%cI", "HEAD"],
        text=True, timeout=15).splitlines()
    return {**os.environ, "AEGIS_BUILD_GIT_SHA": source[0],
            "AEGIS_BUILD_TIMESTAMP": source[1],
            "AEGIS_CARGO_LOCK_SHA256": hashlib.sha256((root / "Cargo.lock").read_bytes()).hexdigest()}


def run_batch(items, root, logs, timeout=1200, environment=None):
    logs.mkdir(mode=0o700, parents=True, exist_ok=False)
    rows = []
    active = None

    def interrupted(signum, _frame):
        if active is not None:
            close(active)
        raise SystemExit(128 + signum)

    previous = {sig: signal.signal(sig, interrupted) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        for name, argv in items:
            started = time.time()
            print(json.dumps({"contract": name, "event": "start"}), flush=True)
            log = logs / (name + ".log")
            reason = "exit"
            with log.open("xb") as stream:
                try:
                    active = subprocess.Popen(argv, cwd=root, stdin=subprocess.DEVNULL,
                                              stdout=stream, stderr=subprocess.STDOUT,
                                              env=environment,
                                              start_new_session=True)
                except OSError as error:
                    reason = "spawn_refused"
                    rc = 127
                    stream.write((str(error) + "\n").encode())
                else:
                    try:
                        wait_unreaped(active, timeout)
                    except subprocess.TimeoutExpired:
                        reason = "timeout"
                        rc = 124
                    finally:
                        actual_rc = close(active)
                        active = None
                    if reason == "exit":
                        rc = actual_rc
            # Preserve normal CI diagnostics, with the complete untruncated log
            # beside the machine-readable summary.
            command_rc = rc
            skipped = False
            with log.open("r", errors="replace") as stream:
                for line in stream:
                    skipped |= line.lstrip().startswith("SKIP:")
                    print(line, end="", flush=True)
            if rc == 0 and skipped:
                rc, reason = 125, "unexecuted_skip"
            row = {"contract": name, "argv": argv, "exit_code": rc,
                   "command_exit_code": command_rc, "reason": reason,
                   "seconds": round(time.time() - started, 3), "log": log.name}
            rows.append(row)
            (logs / "summary.json").write_text(json.dumps({
                "completed": len(rows), "required": len(items),
                "accepted": len(rows) == len(items) and all(r["exit_code"] == 0 for r in rows),
                "results": rows,
            }, indent=2) + "\n")
            print(json.dumps(row), flush=True)
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    return 0 if all(row["exit_code"] == 0 for row in rows) and len(rows) == len(items) else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("the complete mandatory delivery batch requires Linux")
    return run_batch(commands(ROOT, os.environ["HOME"]), ROOT, args.logs,
                     environment=delivery_environment(ROOT))


if __name__ == "__main__":
    raise SystemExit(main())
