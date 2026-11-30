#!/usr/bin/env python3
"""One source-bound host Clippy run with an independent disk/owner watchdog.

The target directory is disposable execution storage. Logs and result are
private text; this operator does not publish a release or modify a host policy.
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
FLOOR = 35 << 30
RESERVE = 256 << 20
MAX_LOG = 32 << 20
SECONDS = 1800
COMMAND = ["/opt/homebrew/bin/gtimeout", "-k", "10s", "1800s",
           "/usr/bin/nice", "-n", "10", "/opt/homebrew/bin/rustup", "run",
           "1.97.1", "cargo", "clippy", "--locked", "--offline", "-j2",
           "--workspace", "--all-targets", "--all-features", "--",
           "-Dwarnings"]


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def verify_source(repo, manifest, expected_commit, expected_manifest):
    require(sha(manifest) == expected_manifest, "source_manifest_changed")
    row = json.loads(manifest.read_bytes())
    require(row.get("source_commit") == expected_commit and
            row.get("included_count") == len(row.get("files", [])),
            "source_manifest_schema")
    for relative, expected in row["files"]:
        name = Path(relative)
        require(not name.is_absolute() and ".." not in name.parts and
                not any(part in ("artifacts", "target") or
                        part.startswith(".scratch-") for part in name.parts),
                "source_manifest_path")
        path = repo / name
        require(path.is_file() and not path.is_symlink() and
                sha(path) == expected, "source_file_changed")
    require(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo,
                                    text=True).strip() == expected_commit and
            not subprocess.check_output(["git", "status", "--porcelain"],
                                        cwd=repo), "source_not_clean_exact")


def write_new(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())


def marker(pid):
    result = subprocess.run(["/bin/ps", "-o", "lstart=", "-p", str(pid)],
                            capture_output=True, timeout=2, check=False)
    if result.returncode:
        return None
    value = result.stdout.decode("ascii", "strict").strip()
    return value if 1 <= len(value) <= 64 else None


def free():
    info = os.statvfs("/System/Volumes/Data")
    return info.f_bavail * info.f_frsize


def priority_preflight():
    probe = subprocess.run(["/usr/bin/nice", "-n", "10", "/bin/sh",
                            "-c", "/bin/ps -o ni= -p $$"],
                           capture_output=True, timeout=3, check=False)
    require(probe.returncode == 0 and not probe.stderr and
            int(probe.stdout.strip()) >= 10, "nice10_unavailable")


def group_absent(pgid):
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return True
    return False


def group_gone(pgid, seconds=6):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if group_absent(pgid):
            return True
        time.sleep(0.1)
    return group_absent(pgid)


def signal_group(pgid, sig):
    try:
        os.killpg(pgid, sig)
    except ProcessLookupError:
        pass


def stop_group(child, start):
    # A live leader must still have the exact recorded birth marker. When the
    # leader has exited, its unreaped descendants hold that same PGID.
    if child.poll() is None and start is not None and marker(child.pid) != start:
        return False
    if group_absent(child.pid):
        return child.poll() is not None
    signal_group(child.pid, signal.SIGTERM)
    try:
        child.wait(timeout=6)
    except subprocess.TimeoutExpired:
        signal_group(child.pid, signal.SIGKILL)
        child.wait(timeout=6)
    if not group_gone(child.pid):
        signal_group(child.pid, signal.SIGKILL)
    return child.poll() is not None and group_gone(child.pid)


def stop_recorded_group(run):
    ledger = run / "child.json"
    if not ledger.exists():
        # The worker cannot exec Cargo without the GO file, which is written
        # only after this ledger is durable.
        return not (run / "go").exists()
    row = json.loads(ledger.read_bytes())
    pid, start = row["pid"], row["start"]
    require(type(pid) is int and pid > 1 and row["pgid"] == pid and
            type(start) is str and 1 <= len(start) <= 64,
            "child_ledger_identity")
    observed = marker(pid)
    require(observed is None or observed == start, "child_pid_reused")
    if group_absent(pid):
        return True
    signal_group(pid, signal.SIGTERM)
    if not group_gone(pid):
        signal_group(pid, signal.SIGKILL)
    return group_gone(pid)


def child_mode(run):
    require(run.parent == Path("/private/tmp") and run.is_dir() and
            stat.S_IMODE(run.stat().st_mode) == 0o700, "child_execution_dir")
    deadline = time.monotonic() + 10
    while not (run / "go").exists():
        if time.monotonic() >= deadline:
            return 124
        time.sleep(0.05)
    ledger = json.loads((run / "child.json").read_bytes())
    require(ledger["pid"] == os.getpid() and ledger["pgid"] == os.getpgrp() and
            ledger["start"] == marker(os.getpid()),
            "child_go_without_exact_ledger")
    os.execvpe(COMMAND[0], COMMAND, os.environ)


def watch(args):
    run = Path(args.execution)
    target = Path(args.target)
    require(run.is_dir() and stat.S_IMODE(run.stat().st_mode) == 0o700,
            "private_execution_dir")
    require(target.parent == Path("/private/tmp") and target.is_dir() and
            not target.is_symlink(), "disposable_target_identity")
    require(sha(Path(__file__).resolve()) == args.operator_sha,
            "operator_source_changed")
    require(marker(args.owner_pid) == args.owner_start, "owner_identity_changed")
    require(free() >= FLOOR + RESERVE, "data_floor_before_clippy")
    priority_preflight()
    verify_source(Path(args.repo), Path(args.manifest), args.commit,
                  args.manifest_sha)
    env = os.environ.copy()
    env.update(CARGO_INCREMENTAL="0", CARGO_BUILD_JOBS="2",
               CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=args.target)
    with (run / "clippy.stdout").open("xb") as out, \
         (run / "clippy.stderr").open("xb") as err:
        child = subprocess.Popen([sys.executable, str(Path(__file__).resolve()),
                                  "--child", args.execution], cwd=args.repo, env=env,
                                 stdin=subprocess.DEVNULL, stdout=out,
                                 stderr=err, start_new_session=True)
        start = marker(child.pid)
        stopped = False
        try:
            require(start is not None and os.getpgid(child.pid) == child.pid,
                    "child_group_identity")
            write_new(run / "child.json", json.dumps(
                {"pid": child.pid, "start": start, "pgid": child.pid},
                sort_keys=True).encode() + b"\n")
            write_new(run / "go", b"")
            cause = "cargo_exit"
            minimum = free()
            deadline = time.monotonic() + SECONDS + 30
            while child.poll() is None:
                minimum = min(minimum, free())
                if minimum < FLOOR + RESERVE:
                    cause = "data_floor_guard"
                elif marker(args.owner_pid) != args.owner_start:
                    cause = "owner_lost"
                elif time.monotonic() >= deadline:
                    cause = "watchdog_deadline"
                elif (run / "clippy.stdout").stat().st_size > MAX_LOG or \
                     (run / "clippy.stderr").stat().st_size > MAX_LOG:
                    cause = "log_cap"
                if cause != "cargo_exit":
                    break
                time.sleep(0.5)
            stopped = stop_group(child, start)
            rc = child.wait(timeout=12)
        finally:
            stop_group(child, start)
    minimum = min(minimum, free())
    source_stable = True
    try:
        verify_source(Path(args.repo), Path(args.manifest), args.commit,
                      args.manifest_sha)
        require(sha(Path(__file__).resolve()) == args.operator_sha,
                "operator_source_changed")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        source_stable = False
    stdout_size = (run / "clippy.stdout").stat().st_size
    stderr_size = (run / "clippy.stderr").stat().st_size
    result = {"schema": "aegis_b08_clippy_host_r1", "source_commit": args.commit,
              "manifest_sha256": args.manifest_sha, "command": COMMAND,
              "operator_sha256": args.operator_sha,
              "target": args.target, "platform": "darwin", "cause": cause,
              "exit_code": rc, "child_stopped": stopped, "minimum_free": minimum,
              "source_stable": source_stable, "stdout_bytes": stdout_size,
              "stderr_bytes": stderr_size,
              "stdout_sha256": sha(run / "clippy.stdout"),
              "stderr_sha256": sha(run / "clippy.stderr"),
              "accepted": cause == "cargo_exit" and rc == 0 and stopped and
                          source_stable and minimum >= FLOOR + RESERVE and
                          stdout_size <= MAX_LOG and stderr_size <= MAX_LOG}
    write_new(run / "result.json", json.dumps(result, sort_keys=True).encode() + b"\n")
    return 0 if result["accepted"] else 1


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--child":
        return child_mode(Path(sys.argv[2]))
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--manifest-sha", required=True)
    parser.add_argument("--operator-sha", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--execution", required=True)
    parser.add_argument("--watch", action="store_true")
    parser.add_argument("--owner-pid", type=int)
    parser.add_argument("--owner-start")
    args = parser.parse_args()
    require(re.fullmatch(r"[0-9a-f]{40}", args.commit) is not None,
            "commit_shape")
    require(re.fullmatch(r"[0-9a-f]{64}", args.manifest_sha) is not None,
            "manifest_sha_shape")
    require(re.fullmatch(r"[0-9a-f]{64}", args.operator_sha) is not None and
            sha(Path(__file__).resolve()) == args.operator_sha,
            "operator_source_changed")
    if args.watch:
        return watch(args)
    repo = Path(args.repo)
    manifest = Path(args.manifest)
    execution = Path(args.execution)
    target = Path(args.target)
    require(repo.is_dir() and not repo.is_symlink() and
            execution.parent == Path("/private/tmp") and
            target.parent == Path("/private/tmp") and
            not execution.exists() and not target.exists(), "exclusive_paths")
    verify_source(repo, manifest, args.commit, args.manifest_sha)
    require(free() >= FLOOR + RESERVE, "data_floor_before_clippy")
    priority_preflight()
    execution.mkdir(mode=0o700)
    target.mkdir(mode=0o700)
    owner_start = marker(os.getpid())
    require(owner_start is not None, "owner_marker_absent")
    cmd = [sys.executable, str(Path(__file__).resolve()), "--watch",
           "--repo", str(repo), "--commit", args.commit, "--manifest",
           str(manifest), "--manifest-sha", args.manifest_sha,
           "--operator-sha", args.operator_sha,
           "--target", str(target), "--execution", str(execution),
           "--owner-pid", str(os.getpid()), "--owner-start", owner_start]
    with (execution / "watchdog.stdout").open("xb") as out, \
         (execution / "watchdog.stderr").open("xb") as err:
        watchdog = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=out,
                                   stderr=err, start_new_session=True)
        try:
            rc = watchdog.wait(timeout=SECONDS + 90)
        except subprocess.TimeoutExpired:
            signal_group(watchdog.pid, signal.SIGTERM)
            rc = 124
        finally:
            require(stop_recorded_group(execution),
                    "child_group_cleanup_ambiguous")
    require((execution / "result.json").is_file(), "watchdog_result_missing")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
