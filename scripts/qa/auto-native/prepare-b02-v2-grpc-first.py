#!/usr/bin/env python3
"""Stage a private B-02 AUTO V2 fixture with authenticated gRPC first.

This changes only TCP carrier order. It preserves the TLS backend, credentials,
endpoints, UDP plan, and every other policy value. Never prints config content.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tomllib

OLD = ["https_ws", "grpc_stream", "legacy_tls", "masque_derived"]
NEW = ["grpc_stream", "https_ws", "legacy_tls", "masque_derived"]


def private_read(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_size > 4 * 1024 * 1024):
            raise ValueError("input_not_private_regular")
        return os.read(fd, info.st_size + 1)
    finally:
        os.close(fd)


def section_key(lines: list[str], heading: str, key: str) -> int:
    heads = [i for i, line in enumerate(lines) if line.strip() == heading]
    if len(heads) != 1:
        raise ValueError("section_ambiguous")
    start = heads[0]
    end = next((i for i in range(start + 1, len(lines))
                if lines[i].lstrip().startswith("[")), len(lines))
    keys = [i for i in range(start + 1, end)
            if re.match(r"^\s*" + re.escape(key) + r"\s*=", lines[i])]
    if len(keys) != 1:
        raise ValueError("key_ambiguous")
    return keys[0]


def stage(source: Path, destination: Path, old_server_sha256: str | None = None,
          new_server_file: Path | None = None) -> dict:
    raw = private_read(source)
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError("source_too_large")
    text = raw.decode("utf-8")
    config = tomllib.loads(text)
    relay = config.get("relay")
    if config.get("mode") != "relay" or not isinstance(relay, dict):
        raise ValueError("not_relay_config")
    if relay.get("inner_tls") is not None or relay.get("transport_priority") != OLD:
        raise ValueError("source_plan_unexpected")
    if not isinstance(relay.get("auth_token"), str):
        raise ValueError("legacy_auth_missing")
    lines = text.splitlines(keepends=True)
    lines[section_key(lines, "[relay]", "transport_priority")] = ('transport_priority = '
        '["grpc_stream", "https_ws", "legacy_tls", "masque_derived"]\n')
    if (old_server_sha256 is None) != (new_server_file is None):
        raise ValueError("endpoint_pin_incomplete")
    if old_server_sha256 is not None:
        if not re.fullmatch(r"[0-9a-f]{64}", old_server_sha256):
            raise ValueError("endpoint_pin_invalid")
        old_server = relay.get("server")
        if (not isinstance(old_server, str) or
                hashlib.sha256(old_server.encode()).hexdigest() != old_server_sha256):
            raise ValueError("endpoint_pin_mismatch")
        new_server = private_read(new_server_file).decode("utf-8").strip()
        if (not re.fullmatch(r"[A-Za-z0-9.:-]{3,255}", new_server)
                or new_server == old_server):
            raise ValueError("new_endpoint_invalid")
        lines[section_key(lines, "[relay]", "server")] = ('server = '
            + json.dumps(new_server) + '\n')
        relay["server"] = new_server
        endpoints = relay.get("endpoints", [])
        if endpoints:
            if (not isinstance(endpoints, list) or len(endpoints) != 1
                    or endpoints[0].get("server") != old_server):
                raise ValueError("endpoint_set_unexpected")
            lines[section_key(lines, "[[relay.endpoints]]", "server")] = ('server = '
                + json.dumps(new_server) + '\n')
            endpoints[0]["server"] = new_server
    staged = "".join(lines).encode("utf-8")
    parsed = tomllib.loads(staged.decode("utf-8"))
    config["relay"]["transport_priority"] = NEW
    if parsed != config:
        raise ValueError("unexpected_config_change")
    parent = destination.parent
    parent_info = parent.lstat()
    if (not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid != os.geteuid()
            or stat.S_IMODE(parent_info.st_mode) != 0o700):
        raise ValueError("output_parent_not_private")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(destination, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(staged)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
    if stat.S_IMODE(destination.stat().st_mode) != 0o600:
        destination.unlink()
        raise ValueError("output_not_private")
    return {"schema": "aegis_b02_v2_grpc_first_fixture_v1",
            "source_sha256": hashlib.sha256(raw).hexdigest(),
            "staged_sha256": hashlib.sha256(staged).hexdigest(),
            "tcp_first": "grpc_stream", "tls_backend_preserved": True,
            "endpoint_changed": old_server_sha256 is not None,
            "new_server_sha256": (hashlib.sha256(new_server.encode()).hexdigest()
                                  if old_server_sha256 is not None else None)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--old-server-sha256")
    parser.add_argument("--new-server-file", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        result = stage(args.source, args.destination, args.old_server_sha256,
                       args.new_server_file)
    except (OSError, ValueError, UnicodeError, tomllib.TOMLDecodeError):
        parser.exit(1, "fixture_staging_refused\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
