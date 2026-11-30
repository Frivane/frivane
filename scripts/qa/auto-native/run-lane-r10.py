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
import stat
import subprocess
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
CONTROLLER = ROOT / "scripts/security/run-installer-auto-native-ci-r10.py"
SELECTION = ROOT / "scripts/security/installer-auto-native-selection-r10.json"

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
    record = json.loads((HERE / "recipe-source-custody-r10.json").read_text())
    if record.get("schema") != 1 or record.get("dispatch_admitted") is not True:
        raise RuntimeError("qa_lane_source_not_admitted")
    for name, expected in record["frozen_recipe_sha256"].items():
        path = ROOT / name
        if path.is_symlink() or not path.is_file() or digest(path) != expected:
            raise RuntimeError("closed_recipe_source_changed")
    selection = json.loads(SELECTION.read_text())
    cohort = HERE / "cohort-source-binding-r10.json"
    if digest(cohort) != selection["cohort_receipt_sha256"]:
        raise RuntimeError("cohort_receipt_binding_changed")
    for name, expected in selection["source_pins"].items():
        if digest(ROOT / name) != expected:
            raise RuntimeError("final_formatted_cohort_not_renewed")
    # Direct lane invocation must pass the same independently reviewed
    # accepted-native evidence gate as the workflow's preceding static step.
    validator = runpy.run_path(str(HERE / "validate-cohort-r10.py"))
    validator["verify"]()

def invoke(path, arguments):
    old = sys.argv
    sys.argv = [str(path), *arguments]
    try:
        namespace = runpy.run_path(str(path))
        namespace["main"]()
    finally:
        sys.argv = old

def token(error):
    return (str(error) if isinstance(error, RuntimeError) and
            re.fullmatch(r"[a-zA-Z0-9_]{1,80}", str(error)) else type(error).__name__)

def sync_paths(directory, *paths):
    # A host-forced Stop follows a refused guest stage within seconds; only
    # fsynced bytes reach the disk image. Best effort: never masks a result.
    for path in (*paths, directory):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            continue
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)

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
    reason = None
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
    except BaseException as error:
        reason = token(error)
        raise
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, prior)
        elapsed = time.monotonic() - before
        sync_paths(directory, out, err)
        save(directory / (label + ".receipt.json"), {
            "status": status, "bound_seconds": seconds, "elapsed_seconds": elapsed,
            "stdout_sha256": digest(out) if out.exists() else None,
            "stderr_sha256": digest(err) if err.exists() else None,
            "reason": reason, "release_acceptance": False,
        })
        sync_paths(directory)
    if elapsed > seconds or status == "failed":
        raise RuntimeError("outer_bound_or_stage_result_refused")
    return out

LOCAL_TARGET_BYTES = 3584 * 1024 * 1024

def local_target_mount(build, create=False):
    # Only the signed disposable Lima lane may use volatile compiler objects.
    # Stage logs, build receipts, and the source checkout remain on guest disk.
    if os.environ.get("AEGIS_AUTO_DISPOSABLE_CI") != "lima-local-disposable":
        return
    if (sys.platform != "linux" or
            (create and os.geteuid() == 0) or
            (not create and os.geteuid() != 0)):
        raise RuntimeError("local_tmpfs_guest_role_required")
    controller = runpy.run_path(str(CONTROLLER))
    controller["disposable_boundary"]()
    if build.parent != Path("/tmp") or not re.fullmatch(
            r"/tmp/aegis-auto-[0-9]{1,20}-[0-9]{1,5}-build", str(build)):
        raise RuntimeError("local_tmpfs_build_path_refused")
    info = build.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid == 0 or info.st_gid == 0
            or stat.S_IMODE(info.st_mode) != 0o700
            or (create and (info.st_uid, info.st_gid) !=
                (os.geteuid(), os.getegid()))):
        raise RuntimeError("local_tmpfs_build_owner_refused")
    owner_uid, owner_gid = info.st_uid, info.st_gid
    target = build / "cargo-target"
    if create:
        if target.exists() or target.is_symlink():
            raise RuntimeError("local_tmpfs_existing_target_refused")
        target.mkdir(mode=0o700)
    path = target.lstat()
    if not stat.S_ISDIR(path.st_mode) or stat.S_ISLNK(path.st_mode):
        raise RuntimeError("local_tmpfs_target_refused")
    memory = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, _, value = line.partition(":")
        if key in ("MemTotal", "MemAvailable", "SwapTotal"):
            match = re.fullmatch(r"\s*([0-9]+) kB", value)
            if match is None:
                raise RuntimeError("local_tmpfs_memory_format_refused")
            memory[key] = int(match.group(1)) * 1024
    if len(memory) != 3 or memory["SwapTotal"] != 0 or (
            create and (memory["MemTotal"] < 7 * 1024**3 or
                        memory["MemAvailable"] < 5 * 1024**3)):
        raise RuntimeError("local_tmpfs_memory_refused")
    if [line.split() for line in Path("/proc/swaps").read_text().splitlines()] != [
            ["Filename", "Type", "Size", "Used", "Priority"]]:
        raise RuntimeError("local_tmpfs_swap_refused")
    if create:
        options = (f"size=3584m,mode=0700,uid={owner_uid},"
                   f"gid={owner_gid},nosuid,nodev")
        result = subprocess.run(
            ["/usr/bin/sudo", "-n", "--", "/usr/bin/mount", "-t", "tmpfs",
             "-o", options, "tmpfs", str(target)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=20, check=False)
        if result.returncode:
            raise RuntimeError("local_tmpfs_mount_refused")
    entries = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split()
        if len(fields) >= 5 and fields[4] == str(target):
            entries.append((fields, line.partition(" - ")))
    mounted = target.lstat()
    capacity = os.statvfs(target)
    if len(entries) != 1:
        raise RuntimeError("local_tmpfs_readback_refused")
    fields, (_left, separator, right) = entries[0]
    if len(fields) < 10:
        raise RuntimeError("local_tmpfs_readback_refused")
    mount_id = fields[0]
    if (not mount_id.isdecimal() or not separator or
            right.split()[:2] != ["tmpfs", "tmpfs"] or
            not {"nosuid", "nodev"} <= set(fields[5].split(",")) or
            mounted.st_dev == info.st_dev or
            mounted.st_uid != owner_uid or mounted.st_gid != owner_gid or
            stat.S_IMODE(mounted.st_mode) != 0o700 or
            capacity.f_blocks * capacity.f_frsize != LOCAL_TARGET_BYTES):
        raise RuntimeError("local_tmpfs_readback_refused")
    receipt = {"schema": "aegis_r10_local_tmpfs_target_v1",
               "path": str(target), "mount_id": int(mount_id),
               "device": mounted.st_dev, "uid": owner_uid, "gid": owner_gid,
               "capacity_bytes": LOCAL_TARGET_BYTES,
               "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
               "release_acceptance": False}
    proof = build / "local-target-tmpfs.json"
    if create:
        save(proof, receipt)
    elif json.loads(proof.read_text()) != receipt:
        raise RuntimeError("local_tmpfs_generation_changed")

def local_target_mount_stage(build):
    try:
        local_target_mount(build, create=True)
    except BaseException as error:
        # This sanitized token is retained beside stage()'s bounded failure
        # receipt. Never print mount stderr or arbitrary guest file contents.
        code = (str(error) if isinstance(error, RuntimeError) and
                re.fullmatch(r"[a-zA-Z0-9_]{1,80}", str(error))
                else type(error).__name__)
        print(json.dumps({"phase": "local_cargo_target_tmpfs", "status": "failed",
                          "reason": code, "release_acceptance": False}),
              file=sys.stderr)
        raise
    print(json.dumps({"phase": "local_cargo_target_tmpfs", "status": "mounted",
                      "release_acceptance": False}))

def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["preflight", "supervisors", "build", "lists", "provision", "native"])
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
        if os.environ.get("AEGIS_AUTO_DISPOSABLE_CI") == "lima-local-disposable":
            stage(directory, "local-cargo-target-tmpfs", 45,
                  lambda: local_target_mount_stage(build))
        stage(directory, "locked-all-feature-explicit-native-build", 3600,
              lambda: invoke(CONTROLLER, ["build", "--directory", str(build)]))
    elif args.mode == "lists":
        if args.build_directory is None:
            raise RuntimeError("actual_build_directory_missing")
        local_target_mount(Path(args.build_directory).absolute())
        result = stage(directory, "actual-compiled-lists49", 100,
            lambda: invoke(HERE / "compiled-list-controls-r10.py", ["--runner", str(CONTROLLER),
                "--selection", str(SELECTION), "--build-directory", args.build_directory,
                "--receipt-directory", str(directory) + "-actual-lists"]))
        summary = json.loads(result.read_text())
        if summary != {"positive_controls": 1, "negative_controls": 48,
                       "selected_methods_executed": 0, "native_tests_executed": 0,
                       "release_acceptance": False}:
            raise RuntimeError("actual_compiled_list49_result_refused")
    elif args.mode == "provision":
        if args.build_directory is None:
            raise RuntimeError("actual_build_directory_missing")
        local_target_mount(Path(args.build_directory).absolute())
        result = stage(directory, "source-built-installed-payloads", 450,
            lambda: invoke(CONTROLLER, ["provision", "--directory", args.build_directory]))
        summary = json.loads(result.read_text())
        if summary.get("status") != "installed_source_built_payloads" or summary.get("release_acceptance") is not False:
            raise RuntimeError("actual_installed_client_provision_refused")
    else:
        if args.build_directory is None:
            raise RuntimeError("actual_build_directory_missing")
        local_target_mount(Path(args.build_directory).absolute())
        result = stage(directory, "exact-root-filesystem39", 900,
            lambda: invoke(CONTROLLER, ["run", "--directory", args.build_directory]))
        summary = json.loads(result.read_text())
        if summary.get("status") != "pass_filesystem_only" or summary.get("passed") != 39 or summary.get("test_count") != 39:
            raise RuntimeError("exact_native_filesystem39_result_refused")
    save(directory / "lane-stage-complete.json", {"status": "pass_scoped_" + args.mode,
        "release_acceptance": False})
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
