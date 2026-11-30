#!/usr/bin/env python3
"""Reject known credential forms in tracked, bounded text evidence.

This is a narrow containment gate, not a history/archive or general secret audit.
Diagnostics contain opaque file indices and finding classes, never paths or
matched contents.
"""
from pathlib import Path
import json
import os
import re
import stat
import subprocess
import sys
import tomllib

MAX_TEXT_BYTES = 2 * 1024 * 1024
# Retained evidence fixtures that CI contracts read. The historical evidence
# tree was moved to an archive outside Git on 6 November 2026.
EVIDENCE_PREFIX = "scripts/tests/fixtures/evidence/"
TEXT_SUFFIXES = {".toml", ".json", ".md", ".txt", ".private", ".log", ".sh",
                 ".py", ".yaml", ".yml", ".csv", ".out", ".stdout", ".stderr",
                 ".pem", ".key", ".crt", ".conf", ".env"}
TOKEN = re.compile(r'''(?:^\s*auth_token\s*=\s*|[,{]\s*["']auth_token["']\s*:\s*|^\s*["']auth_token["']\s*:\s*)["']([^"'\r\n]+)["']''', re.M)
REDACTION = re.compile(r"^(?:REDACTED(?:[_ -][A-Za-z0-9_-]+)?|<REDACTED(?:[_ -][A-Za-z0-9_ -]+)?>|\[REDACTED\])$", re.I)
PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----")
SHELL_TEMPLATE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*\}$")


class OversizedEvidence(Exception):
    pass


class UntrustedEvidence(Exception):
    pass


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read_bounded_evidence(root: Path, name: str) -> bytes:
    """Hold every path component and one regular file through a bounded read."""
    if not isinstance(root, Path) or not isinstance(name, str):
        raise UntrustedEvidence
    parts = name.split("/")
    if not parts or any(part in ("", ".", "..") or "\0" in part
                        for part in parts):
        raise UntrustedEvidence
    # Some platforms cannot hold directory-relative, no-follow descriptors.
    # Refuse recognized evidence there instead of falling back to Path.open.
    required_flags = ("O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC", "O_NONBLOCK")
    if (any(not hasattr(os, flag) for flag in required_flags)
            or os.open not in os.supports_dir_fd
            or os.stat not in os.supports_dir_fd):
        raise UntrustedEvidence
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    held = []
    try:
        held.append(os.open(root, directory_flags))
        root_identity = _identity(os.fstat(held[0]))
        if not stat.S_ISDIR(root_identity[2]):
            raise UntrustedEvidence
        directory_identities = [root_identity]
        for part in parts[:-1]:
            held.append(os.open(part, directory_flags, dir_fd=held[-1]))
            info = os.fstat(held[-1])
            if not stat.S_ISDIR(info.st_mode):
                raise UntrustedEvidence
            directory_identities.append(_identity(info))
        file_fd = os.open(parts[-1], file_flags, dir_fd=held[-1])
        held.append(file_fd)
        before = os.fstat(file_fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise UntrustedEvidence
        if before.st_size > MAX_TEXT_BYTES:
            raise OversizedEvidence
        raw = bytearray()
        while len(raw) <= MAX_TEXT_BYTES:
            chunk = os.read(file_fd, min(65536, MAX_TEXT_BYTES + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        if len(raw) > MAX_TEXT_BYTES:
            raise OversizedEvidence
        named = os.stat(parts[-1], dir_fd=held[-2], follow_symlinks=False)
        if (len(raw) != before.st_size or
                _identity(before) != _identity(os.fstat(file_fd)) or
                _identity(before) != _identity(named)):
            raise UntrustedEvidence
        for index, identity in enumerate(directory_identities):
            if _identity(os.fstat(held[index])) != identity:
                raise UntrustedEvidence
            named_dir = (os.stat(root, follow_symlinks=False) if index == 0
                         else os.stat(parts[index - 1], dir_fd=held[index - 1],
                                      follow_symlinks=False))
            if _identity(named_dir) != identity:
                raise UntrustedEvidence
        return bytes(raw)
    finally:
        for fd in reversed(held):
            os.close(fd)


def credential_values(content: str, suffix: str) -> list[str]:
    values = TOKEN.findall(content)
    # A usable configuration can quote/escape keys and span string values.
    # Decode complete bounded TOML/JSON before checking those semantic values;
    # historical fragments and logs retain the narrower lexical inspection.
    parser = {".toml": tomllib.loads, ".json": json.loads}.get(suffix)
    if parser is None:
        return values
    try:
        pending = [parser(content)]
    except (ValueError, RecursionError):
        return values
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            for key, value in item.items():
                if key == "auth_token" and isinstance(value, str):
                    values.append(value)
                elif isinstance(value, (dict, list)):
                    pending.append(value)
        elif isinstance(item, list):
            pending.extend(value for value in item if isinstance(value, (dict, list)))
    return values


def scan(root: Path, paths: list[str]) -> dict:
    findings = []
    inspected = excluded = 0
    for index, name in enumerate(paths, 1):
        if not name.startswith(EVIDENCE_PREFIX):
            continue
        path = root / name
        if path.suffix not in TEXT_SUFFIXES and not path.name.startswith(".env."):
            excluded += 1
            continue
        try:
            raw = read_bounded_evidence(root, name)
            content = raw.decode("utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8")
        except OversizedEvidence:
            findings.append({"file_index": index, "kind": "oversized_text_evidence"})
            continue
        except (OSError, UnicodeError, UntrustedEvidence):
            findings.append({"file_index": index, "kind": "evidence_text_unreadable"})
            continue
        inspected += 1
        if any(value and not REDACTION.fullmatch(value.strip()) and not SHELL_TEMPLATE.fullmatch(value.strip())
               for value in credential_values(content, path.suffix)):
            findings.append({"file_index": index, "kind": "unredacted_relay_credential"})
        if PRIVATE_KEY.search(content):
            findings.append({"file_index": index, "kind": "private_key_material"})
        if path.name == "bundle-url.private" and content.strip() and content.strip() != "https://redacted.invalid/private-bundle-url-removed":
            findings.append({"file_index": index, "kind": "private_bundle_url"})
    return {"gate": "tracked_bounded_text_evidence", "inspected_files": inspected,
            "excluded_binary_large_or_other_files": excluded, "findings": findings,
            "history_archives_and_credential_revocation_verified": False}


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    result = subprocess.run(["git", "ls-files", "-z", "--", EVIDENCE_PREFIX], cwd=root,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False)
    if result.returncode:
        print(json.dumps({"gate": "tracked_bounded_text_evidence", "error": "tracked_inventory_unavailable"}))
        return 1
    report = scan(root, [p.decode("utf-8", errors="strict") for p in result.stdout.split(b"\0") if p])
    print(json.dumps(report, sort_keys=True))
    return int(bool(report["findings"]))


if __name__ == "__main__":
    sys.exit(main())
