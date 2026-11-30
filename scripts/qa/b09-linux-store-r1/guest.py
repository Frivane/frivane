#!/usr/bin/env python3
"""Source-bound Linux store component; no installed or live authority claim."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import tarfile
import time

C15_SHA = "0d1b216465385a0cc1f3c5ccd8ab32566c441a8f8e9563164d08eb1a5dbfa752"
ROSTER = (
    ("store", ("--lib", "bundle_tokens::tests::"), 32,
     "4feb7b6d8b3979ae11c55e96251d216d8639ce33a16a2621594e2f6e059f9858"),
    ("format", ("--lib", "bundle_tokens::token_format_tests::"), 2,
     "cff2eb3fbc28788148b01d53da978bc91abb65c8d27a6c5897237b5967b61993"),
    ("endpoint", ("--lib", "session::bundle_endpoint::tests::"), 14,
     "a1c8d8ab6732822e559b46d7a810f531e846acaa4beecde8838427ad452ffddd"),
    ("endpoint-format", ("--lib", "session::bundle_endpoint::token_format_tests::"), 4,
     "ee11a43f1e6bb4785729be3877cfa9fee5c2b057155da824021b320064262bfa"),
    ("tls-integration", ("--test", "bundle_endpoint_integration"), 5,
     "ce0aa990e7cd78d700d25b921ca607660538558c52f7e848ea0fe31d809a5abd"),
)
TOTAL_SECONDS = 3600
ELF_LINE = re.compile(
    r"^\s*Running (?:unittests src/lib\.rs|tests/bundle_endpoint_integration\.rs) "
    r"\((/qa-target/debug/deps/(?:aegis_server|bundle_endpoint_integration)-[0-9a-f]+)\)$",
    re.M,
)


def need(value, label):
    if not value:
        raise RuntimeError(label)


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as source:
        for raw in iter(lambda: source.read(1 << 20), b""):
            h.update(raw)
    return h.hexdigest()


def write_new(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())


def source_rows(args):
    need(sha(args.manifest) == args.manifest_sha, "manifest_changed")
    row = json.loads(args.manifest.read_bytes())
    need(row["source_commit"] == args.commit and
         row["included_count"] == len(row["files"]), "source_identity")
    paths = {}
    for name, pin in row["files"]:
        path = Path(name)
        need(not path.is_absolute() and ".." not in path.parts and
             not any(p in ("target", "artifacts") or p.startswith(".scratch-")
                     for p in path.parts) and name not in paths and
             re.fullmatch(r"[0-9a-f]{64}", pin), "source_member_identity")
        paths[name] = pin
    return paths


def create_source_dir(path):
    need(not path.exists() and not path.is_symlink(), "source_dir_not_fresh")
    path.mkdir(mode=0o700)
    facts = path.lstat()
    need(stat.S_ISDIR(facts.st_mode) and facts.st_uid == os.geteuid() and
         stat.S_IMODE(facts.st_mode) == 0o700, "source_dir_identity")


def extract(args, rows):
    need(sha(args.archive) == args.archive_sha and
         args.archive.stat().st_size <= 192 << 20 and
         args.source.is_dir() and not any(args.source.iterdir()), "archive_identity")
    seen = set()
    modes = {}
    with tarfile.open(args.archive, "r:") as archive:
        for member in archive:
            name = member.name.rstrip("/")
            path = Path(name)
            need(name and not path.is_absolute() and ".." not in path.parts,
                 "archive_path")
            if member.isdir():
                need(any(p.startswith(name + "/") for p in rows), "archive_directory")
                continue
            need(member.isfile() and name in rows and name not in seen and
                 0 <= member.size <= 16 << 20 and
                 member.mode & 0o7777 in (0o644, 0o755), "archive_leaf")
            seen.add(name)
            dest = args.source / name
            dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with archive.extractfile(member) as original:
                raw = original.read((16 << 20) + 1)
            need(len(raw) == member.size and hashlib.sha256(raw).hexdigest() == rows[name]
                 and raw[:4] not in (b"\x7fELF", b"MZ\x90\x00", b"\xcf\xfa\xed\xfe"),
                 "archive_source_hash")
            fd = os.open(dest, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                         member.mode & 0o777)
            with os.fdopen(fd, "wb") as output:
                output.write(raw)
                os.fchmod(output.fileno(), member.mode & 0o777)
                output.flush()
                os.fsync(output.fileno())
            modes[name] = member.mode & 0o777
    need(seen == set(rows), "archive_member_set")
    return modes


def verify(args, rows, modes):
    need(source_rows(args) == rows, "source_manifest_changed")
    actual = set()
    for path in args.source.rglob("*"):
        need(not path.is_symlink(), "source_symlink")
        if path.is_file():
            rel = str(path.relative_to(args.source))
            found = path.lstat()
            need(rel in rows and sha(path) == rows[rel] and
                 stat.S_ISREG(found.st_mode) and found.st_uid == os.geteuid() and
                 found.st_nlink == 1 and stat.S_IMODE(found.st_mode) == modes[rel],
                 "source_changed")
            actual.add(rel)
    need(actual == set(rows), "source_file_set")


def exact_names(log, expected, roster_sha):
    names = re.findall(r"^([A-Za-z0-9_:]+): test$", log, re.M)
    digest = hashlib.sha256(("\n".join(sorted(names)) + "\n").encode()).hexdigest()
    need(len(names) == len(set(names)) == expected and digest == roster_sha,
         "selected_roster_identity")
    return digest


def test_elf(log, target):
    matches = ELF_LINE.findall(log)
    need(len(matches) == 1, "test_elf_line")
    path = Path(matches[0])
    expected_name = "bundle_endpoint_integration" if target[0] == "--test" else "aegis_server"
    need(path.name.startswith(expected_name + "-") and path.parent == Path("/qa-target/debug/deps"),
         "test_elf_path")
    st = path.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1 and
         st.st_mode & 0o111 and path.open("rb").read(4) == b"\x7fELF",
         "test_elf_identity")
    return {"path": str(path), "sha256": sha(path)}


def closed_command_result(result, label, failures):
    # C15.one has closed the owned process group before returning this row.
    need(result["reason"] == "exit" and result["log_bytes"] <= 4 << 20,
         "command_safety_refusal")
    if result["exit_code"] != 0:
        failures.append(label)
        return False
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "target", "out", "manifest", "archive"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("commit", "manifest-sha", "archive-sha", "build-timestamp", "registry-manifest-sha"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    need(__import__("sys").platform == "linux" and os.geteuid() == 0 and
         args.source == Path("/qa") and args.target == Path("/qa-target") and
         args.out == Path("/qa-out") and not args.target.exists() and
         not args.out.exists() and re.fullmatch(r"[0-9a-f]{40}", args.commit) and
         all(re.fullmatch(r"[0-9a-f]{64}", pin)
             for pin in (args.manifest_sha, args.archive_sha)), "guest_admission")
    create_source_dir(args.source)
    rows = source_rows(args)
    modes = extract(args, rows)
    verify(args, rows, modes)
    helper_path = args.source / "scripts/qa/run-final-source-contracts-r1.py"
    need(sha(helper_path) == C15_SHA, "c15_identity")
    spec = importlib.util.spec_from_file_location("b09_c15", helper_path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    helper.PER_COMMAND_SECONDS = 900
    spec = importlib.util.spec_from_file_location("b09_registry", args.source / "scripts/qa/b09-linux-store-r1/offline_registry.py")
    registry = importlib.util.module_from_spec(spec);spec.loader.exec_module(registry)
    os.environ["CARGO_HOME"] = "/root/.cargo"
    registry.install(args.source / "Cargo.lock", Path("/tmp/registry.tar"),
                     Path("/tmp/registry.json"), args.registry_manifest_sha,
                     Path("/root/.cargo/registry"))
    rustup = "/usr/local/cargo/bin/rustup"
    version = subprocess.run([rustup, "run", "1.97.1", "rustc", "-vV"],
                             capture_output=True, check=True, timeout=10)
    text = version.stdout.decode()
    need(text.startswith("rustc 1.97.1 ") and
         "host: aarch64-unknown-linux-gnu\n" in text, "rust_toolchain_identity")
    os.environ.update({"CARGO_NET_OFFLINE": "true", "CARGO_INCREMENTAL": "0",
                       "CARGO_TARGET_DIR": str(args.target),
                       "CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_PROFILE_TEST_DEBUG": "0",
                       "AEGIS_BUILD_GIT_SHA": args.commit,
                       "AEGIS_BUILD_TIMESTAMP": args.build_timestamp,
                       "AEGIS_BUILD_TARGET": "aarch64-unknown-linux-gnu",
                       "AEGIS_BUILD_FEATURES": "aegis-server/no-default-features",
                       "AEGIS_CARGO_LOCK_SHA256": sha(args.source / "Cargo.lock")})
    metadata = subprocess.run([rustup, "run", "1.97.1", "cargo", "metadata", "--locked",
                               "--offline", "--format-version=1"], cwd=args.source,
                              capture_output=True, check=True, timeout=60)
    need(json.loads(metadata.stdout)["workspace_root"] == str(args.source), "offline_metadata_identity")
    args.out.mkdir(mode=0o700)
    stop = [False]
    signal.signal(signal.SIGTERM, lambda *_: stop.__setitem__(0, True))
    signal.signal(signal.SIGINT, lambda *_: stop.__setitem__(0, True))
    prefix = ("/usr/bin/nice", "-n", "10", rustup, "run", "1.97.1", "cargo")
    checks = []
    ordinary_failures = []
    failure = None
    closed = True
    began = time.monotonic()
    try:
        for name, target, expected, roster_sha in ROSTER:
            list_elf = None
            for suffix, mode in (("list", "--list"), ("test", "--test-threads=1")):
                remaining = TOTAL_SECONDS - (time.monotonic() - began)
                need(remaining >= 1 and not stop[0], "whole_batch_deadline_or_stop")
                helper.PER_COMMAND_SECONDS = min(900, int(remaining))
                closed = False
                result = helper.one(args.source, args.out, name + "-" + suffix,
                    (*prefix, "test", "--locked", "--offline", "-j", "2", "-p",
                     "aegis-server", "--no-default-features", *target, "--", mode), stop)
                closed = True
                checks.append(result)
                ordinary_ok = closed_command_result(result, name + "-" + suffix,
                                                    ordinary_failures)
                log = Path(result["log"]).read_text()
                if not ordinary_ok:
                    if suffix == "list":
                        # A failed list did not admit this selector's test ELF.
                        break
                    continue
                elf = test_elf(log, target)
                result["test_elf"] = elf
                if suffix == "list":
                    result["roster_sha256"] = exact_names(log, expected, roster_sha)
                    list_elf = elf
                else:
                    need(elf == list_elf, "test_elf_changed")
                    footer = re.findall(r"^test result: ok\. (\d+) passed; 0 failed; "
                        r"0 ignored; 0 measured; \d+ filtered out;", log, re.M)
                    need(footer == [str(expected)], "actual_test_count")
            verify(args, rows, modes)
        remaining = TOTAL_SECONDS - (time.monotonic() - began)
        need(remaining >= 1 and not stop[0], "whole_batch_deadline_or_stop")
        helper.PER_COMMAND_SECONDS = min(900, int(remaining))
        closed = False
        lint = helper.one(args.source, args.out, "strict-server-clippy",
            (*prefix, "clippy", "--locked", "--offline", "--keep-going", "-j", "2",
             "-p", "aegis-server", "--no-default-features", "--all-targets", "--",
             "-D", "warnings"), stop)
        closed = True
        checks.append(lint)
        closed_command_result(lint, "strict-server-clippy", ordinary_failures)
        verify(args, rows, modes)
    except Exception as error:
        failure = "component_refusal_" + type(error).__name__
    result = {"schema": "aegis_b09_linux_store_component_r1", "source": args.commit,
              "manifest_sha256": args.manifest_sha, "archive_sha256": args.archive_sha,
              "profile": "aegis-server/no-default, dev+test debug0, Linux arm64/Rust1.97.1",
              "rows": checks, "failure": failure, "groups_closed": closed,
              "ordinary_failed_rows": ordinary_failures,
              "elapsed_seconds": round(time.monotonic() - began, 3),
              "whole_deadline_seconds": TOTAL_SECONDS,
              "accepted": failure is None and not ordinary_failures and
                          len(checks) == 11 and closed,
              "installed_or_authority_acceptance": False}
    write_new(args.out / "result.json", result)
    return 0 if result["accepted"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
