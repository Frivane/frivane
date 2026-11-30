#!/usr/bin/env python3
"""Verification-only Linux lane. No release, routing, service or signing acceptance."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import runpy
import re
import signal
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
CONTROLLER = ROOT / "scripts/security/run-installer-auto-native-ci.py"
SELECTION = ROOT / "scripts/security/installer-auto-native-selection.json"

class OuterBoundExpired(BaseException):
    pass

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def save(path, record):
    with path.open("x", encoding="utf-8") as output:
        json.dump(record, output, sort_keys=True)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())

def admit():
    if sys.platform != "linux":
        raise RuntimeError("actual_linux_required")
    record = json.loads((HERE / "recipe-source-custody.json").read_text())
    if record.get("schema") != 1 or record.get("dispatch_admitted") is not True:
        raise RuntimeError("qa_lane_source_not_admitted")
    for name, expected in record["frozen_recipe_sha256"].items():
        path = ROOT / name
        if path.is_symlink() or not path.is_file() or digest(path) != expected:
            raise RuntimeError("closed_recipe_source_changed")
    selection = json.loads(SELECTION.read_text())
    cohort = HERE / "cohort-source-binding-r9.json"
    if digest(cohort) != selection["cohort_receipt_sha256"]:
        raise RuntimeError("cohort_receipt_binding_changed")
    for name, expected in selection["source_pins"].items():
        if digest(ROOT / name) != expected:
            raise RuntimeError("final_formatted_cohort_not_renewed")

def invoke(path, arguments):
    old = sys.argv
    sys.argv = [str(path), *arguments]
    try:
        namespace = runpy.run_path(str(path))
        namespace["main"]()
    finally:
        sys.argv = old

def stage(directory, label, seconds, operation, expected_original=False):
    # Same-process outer exception reaches the existing controller's owned
    # try/finally. Never SIGKILL a supervisor and abandon its separate child SID.
    # Reserve its original10s cleanup inside this OUTER bound, not a new test
    # deadline or a widened native delivery allowance.
    if seconds <= 10:
        raise RuntimeError("outer_cleanup_reservation_missing")
    before = time.monotonic()
    prior = signal.getsignal(signal.SIGALRM)
    def expired(signum, frame):
        raise OuterBoundExpired()
    signal.signal(signal.SIGALRM, expired)
    status = "failed"
    out = directory / (label + ".stdout")
    err = directory / (label + ".stderr")
    try:
        with out.open("x") as stdout, err.open("x") as stderr:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                signal.setitimer(signal.ITIMER_REAL, seconds - 10)
                try:
                    operation()
                except AssertionError as failure:
                    if not expected_original or str(failure) != "supervisor abandoned original child":
                        raise
                    # Actual pinned causal fixture independently closes/reaps
                    # its retained original child in finally before this return.
                    traceback.print_exc()
                    status = "expected_original_causal_refusal"
                else:
                    if expected_original:
                        raise RuntimeError("original_causal_control_unexpected_pass")
                    status = "pass"
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, prior)
        elapsed = time.monotonic() - before
        save(directory / (label + ".receipt.json"), {
            "status": status, "bound_seconds": seconds, "elapsed_seconds": elapsed,
            "stdout_sha256": digest(out) if out.exists() else None,
            "stderr_sha256": digest(err) if err.exists() else None,
            "real_native_acceptance": False,
        })
    if elapsed > seconds or status == "failed":
        raise RuntimeError("outer_bound_or_stage_result_refused")
    return out

def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["preflight", "supervisors", "build", "lists", "native"])
    parser.add_argument("--directory", required=True)
    parser.add_argument("--build-directory")
    args = parser.parse_args()
    admit()
    os.chdir(ROOT)
    directory = Path(args.directory).absolute()
    if directory.parent != Path("/tmp"):
        raise RuntimeError("fresh_private_output_under_tmp_required")
    directory.mkdir(mode=0o700, exist_ok=False)
    if args.mode == "preflight":
        result = stage(directory, "root-readiness", 60,
                       lambda: invoke(CONTROLLER, ["preflight"]))
        if json.loads(result.read_text()) != {"status": "prerequisites_present", "native_tests_run": 0}:
            raise RuntimeError("actual_root_readiness_result_refused")
    elif args.mode == "supervisors":
        fixture = HERE / "inert-supervisor-exception-fixture.py"
        stage(directory, "original-causal", 70,
              lambda: invoke(fixture, ["--runner", str(HERE / "original-r3-supervisor.py")]), True)
        result = stage(directory, "successor-five", 70,
                       lambda: invoke(fixture, ["--runner", str(CONTROLLER)]))
        if json.loads(result.read_text()) != {"status": "inert_supervisor_cases_passed", "cases": 5, "product_tests_run": 0}:
            raise RuntimeError("five_actual_supervisor_controls_refused")
    elif args.mode == "build":
        if os.geteuid() == 0 or args.build_directory is None:
            raise RuntimeError("unprivileged_explicit_build_directory_required")
        build = Path(args.build_directory).absolute()
        if build.parent != Path("/tmp"):
            raise RuntimeError("private_build_under_tmp_required")
        build.mkdir(mode=0o700, exist_ok=False)
        stage(directory, "locked-all-feature-explicit-native-build", 2400,
              lambda: invoke(CONTROLLER, ["build", "--directory", str(build)]))
    elif args.mode == "lists":
        if args.build_directory is None:
            raise RuntimeError("actual_build_directory_missing")
        result = stage(directory, "actual-compiled-lists49", 100,
            lambda: invoke(HERE / "compiled-list-controls-r9.py", ["--runner", str(CONTROLLER),
                "--selection", str(SELECTION), "--build-directory", args.build_directory,
                "--receipt-directory", str(directory) + "-actual-lists"]))
        summary = json.loads(result.read_text())
        if summary != {"positive_controls": 1, "negative_controls": 48,
                       "selected_methods_executed": 0, "native_tests_executed": 0,
                       "release_acceptance": False}:
            raise RuntimeError("actual_compiled_list49_result_refused")
    else:
        if args.build_directory is None:
            raise RuntimeError("actual_build_directory_missing")
        result = stage(directory, "exact-root-filesystem39", 900,
            lambda: invoke(CONTROLLER, ["run", "--directory", args.build_directory]))
        summary = json.loads(result.read_text())
        if summary.get("status") != "pass_filesystem_only" or summary.get("passed") != 39 or summary.get("test_count") != 39:
            raise RuntimeError("exact_native_filesystem39_result_refused")
    save(directory / "lane-stage-complete.json", {"status": "pass_scoped_" + args.mode,
        "release_acceptance": False, "vm_or_live_capture": False})
    print(json.dumps({"status": "pass_scoped_" + args.mode, "release_acceptance": False}))

if __name__ == "__main__":
    try:
        main()
    except BaseException as error:
        code = str(error) if isinstance(error, RuntimeError) and re.fullmatch(r'[a-zA-Z0-9_]{1,80}', str(error)) else type(error).__name__
        print("AUTO QA stage refused: " + code, file=sys.stderr)
        # Only the controller JSON aggregate, never arbitrary test log text.
        try:
            directory_arg = sys.argv[sys.argv.index('--directory') + 1]
            aggregate = Path(directory_arg) / 'exact-root-filesystem39.stdout'
            if aggregate.is_file() and not aggregate.is_symlink():
                for line in aggregate.read_text().splitlines():
                    try:
                        value = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(value, dict) and value.get('test_count') == 39:
                        name = value.get('active_test_name', '')
                        status = value.get('status', '')
                        if re.fullmatch(r'[a-zA-Z0-9_:]{1,240}', name) and re.fullmatch(r'[a-zA-Z0-9_]{1,80}', status):
                            print(json.dumps({'phase': 'exact_root_filesystem39', 'status': status, 'active_test_name': name,
                                'active_test_index': value.get('active_test_index'), 'passed': value.get('passed'), 'release_acceptance': False}), file=sys.stderr)
        except (ValueError, IndexError, OSError):
            pass
        raise SystemExit(1)
