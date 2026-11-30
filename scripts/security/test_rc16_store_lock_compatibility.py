#!/usr/bin/env python3
"""Source-bound RC16/current symlink witness; synthetic files only.

This is an admission check for a proposed F14 canary, not a deployed-binary
test. It proves that the store JSON shape stayed the same while the old lock
open can follow a symbolic link. Named-inode replacement is not tested here.
No token store or host is opened.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
RC16 = "86aeadf0aaf714413d0675642cf6bab61697b5e4"
RC16_SHA = "5d7d8c1b61a8deae4c8d131d221ea085811dcecce78d6b478730ad021ec9e79d"
CURRENT_SHA = "bc9b67fa032512acddac5639275c538873424e125ff4eef6e6d6a84a964a3a3a"
STATUS_SHA = "47056b1cb1c5f900d0a1978ffbbddf1cbc0a9dae14898b29ec02b3edab4b73bb"


def source_bytes():
    old = subprocess.run(
        ["git", "show", f"{RC16}:aegis-server/src/bundle_tokens.rs"],
        cwd=ROOT, capture_output=True, check=True, timeout=5,
    ).stdout
    current = (ROOT / "aegis-server/src/bundle_tokens.rs").read_bytes()
    status = (ROOT / "aegis-server/src/bundle_token_status.rs").read_bytes()
    assert hashlib.sha256(old).hexdigest() == RC16_SHA
    assert hashlib.sha256(current).hexdigest() == CURRENT_SHA
    assert hashlib.sha256(status).hexdigest() == STATUS_SHA
    return old.decode("utf-8"), current.decode("utf-8"), status.decode("utf-8")


def body(source, marker):
    start = source.index(marker)
    begin = source.index("{", start)
    depth = 0
    for index in range(begin, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[begin + 1:index]
    raise AssertionError("unclosed source block")


def fields(source, name):
    return tuple(re.findall(
        r"^\s*pub\s+(\w+):\s*(.+?),\s*$",
        body(source, f"pub struct {name} "), re.M,
    ))


def shape_and_lock(old, current, status):
    schema = r'BUNDLE_TOKEN_STORE_SCHEMA: &str = "([^"]+)"'
    assert re.search(schema, old).group(1) == re.search(schema, current).group(1)
    assert re.search(schema, old).group(1) == "aegis_bundle_token_store_v1"
    for struct in ("BundleTokenRecord", "BundleTokenStoreFile"):
        assert fields(old, struct) == fields(current, struct)
    old_lock = body(old, "impl StoreLock ")
    new_lock = body(current, "impl StoreLock ")
    assert "options.read(true).write(true).create(true).truncate(false)" in old_lock
    assert ".open(&lock_path)" in old_lock and "O_NOFOLLOW" not in old_lock
    assert "set_private_permissions(&file)?" in old_lock
    old_owner = body(old, "fn apply_desired_store_owner(")
    old_selection = body(old, "fn desired_owner_for_root_write(")
    assert "let Some(owner) = Self::desired_owner_for_root_write(store_path) else" in old_owner
    assert "return Ok(())" in old_owner
    assert "if !Self::is_effective_root()" in old_selection
    assert "return None" in old_selection
    assert "file.try_lock()" in old_lock and "self.reload()?" in old
    assert "libc::openat(" in new_lock and "libc::O_NOFOLLOW" in new_lock
    assert "verify_lock_leaf(" in new_lock and "file.try_lock()" in new_lock
    assert "self.reload()?" in current
    assert "lock_file.try_lock_shared()" in status
    assert "O_NOFOLLOW" in body(status, "fn open_private(")
    return {
        "store_schema": "aegis_bundle_token_store_v1",
        "record_fields": tuple(name for name, _ in fields(old, "BundleTokenRecord")),
        "store_fields": tuple(name for name, _ in fields(old, "BundleTokenStoreFile")),
        "old_follows_lock_leaf": True,
        "current_nofollow": True,
    }


def symlink_witness(lock_source):
    # Select the flags from the exact pinned Rust branch. The RC16 owner helper
    # is a no-op for this unprivileged service-UID model, as checked above.
    assert os.geteuid() != 0, "unprivileged owner path required"
    if "libc::openat(" in lock_source and "libc::O_NOFOLLOW" in lock_source:
        nofollow = True
    else:
        assert "options.read(true).write(true).create(true).truncate(false)" in lock_source
        assert ".open(&lock_path)" in lock_source and "O_NOFOLLOW" not in lock_source
        nofollow = False
    with tempfile.TemporaryDirectory(prefix="aegis-f14-rc16-lock-") as private:
        root = Path(private)
        victim = root / "synthetic-victim"
        lock = root / "synthetic-store.json.lock"
        victim.write_bytes(b"synthetic unchanged bytes")
        victim.chmod(0o644)
        lock.symlink_to(victim)
        flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC
        if nofollow:
            flags |= os.O_NOFOLLOW | os.O_EXCL
        try:
            fd = os.open(lock, flags, 0o600)
        except FileExistsError:
            if nofollow:
                try:
                    fd = os.open(lock, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
                except OSError:
                    fd = None
            else:
                raise
        except OSError:
            fd = None
        if fd is not None:
            try:
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
        safe = fd is None and victim.read_bytes() == b"synthetic unchanged bytes"
        safe &= victim.stat().st_mode & 0o777 == 0o644
        return bool(safe)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--epoch", choices=("rc16", "current", "both"), default="both")
    args = parser.parse_args(argv)
    old, current, status = source_bytes()
    contract = shape_and_lock(old, current, status)
    sources = {"rc16": body(old, "impl StoreLock "),
               "current": body(current, "impl StoreLock ")}
    results = {}
    for epoch in (("rc16", "current") if args.epoch == "both" else (args.epoch,)):
        results[epoch] = {
            "symlink_refused_without_touch": symlink_witness(sources[epoch]),
        }
    print(json.dumps({"format": contract, "safety": results}, sort_keys=True))
    if args.epoch == "both":
        assert results["rc16"] == {"symlink_refused_without_touch": False}
        assert results["current"] == {"symlink_refused_without_touch": True}
        return 0
    return 0 if all(results[args.epoch].values()) else 1


def history_available():
    if not (ROOT / '.git').exists():
        return False
    result = subprocess.run(['git', 'cat-file', '-e', RC16 + '^{commit}'],
                            cwd=ROOT, capture_output=True, timeout=5)
    return result.returncode == 0


class HistoricalSourceContract(unittest.TestCase):
    @unittest.skipUnless(history_available(), 'requires the pinned RC16 Git history')
    def test_rc16_and_current_source_lock_contract(self):
        self.assertEqual(main([]), 0)


if __name__ == "__main__":
    raise SystemExit(main())
