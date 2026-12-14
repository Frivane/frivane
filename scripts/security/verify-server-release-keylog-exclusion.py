#!/usr/bin/env python3
"""Refuse packaging a server built with the stand-only QUIC keylog feature."""

import argparse
import hashlib
import json
from pathlib import Path
import sys


def verify(messages: Path, manifest: Path, binary: Path, *, sfu_media_vp8=False) -> str:
    if not messages.is_file() or messages.stat().st_size > 32 * 1024 * 1024:
        raise ValueError("server Cargo build messages missing or oversized")
    records = []
    for line in messages.read_text(encoding="utf-8").splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError("invalid server Cargo build message") from error
        if item.get("reason") != "compiler-artifact":
            continue
        target = item.get("target", {})
        if target.get("name") != "aegis-server" or "bin" not in target.get("kind", []):
            continue
        observed_manifest = Path(item.get("manifest_path", ""))
        if observed_manifest.resolve() != manifest.resolve():
            continue
        records.append(item)
    if len(records) != 1:
        raise ValueError("expected exactly one server Cargo compiler artifact")
    record = records[0]
    # Cargo reports the package's enabled features, including the media
    # feature's local dependency. Keep an exact list for each build variant;
    # accepting arbitrary non-keylog features would weaken this boundary.
    expected_features = ["sfu-media-vp8", "webrtc-carrier"] if sfu_media_vp8 else []
    if record.get("features") != expected_features:
        raise ValueError("server release features differ from the requested variant")
    profile = record.get("profile", {})
    if profile.get("debug_assertions") is not False or profile.get("opt_level") != "3":
        raise ValueError("server Cargo artifact is not the release profile")
    executable = record.get("executable")
    if not isinstance(executable, str) or Path(executable).resolve() != binary.resolve():
        raise ValueError("server Cargo artifact is not the packaged executable")
    if not binary.is_file():
        raise ValueError("server release binary is missing")
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    return digest


def verify_copy(copy: Path, expected_sha256: str) -> None:
    if len(expected_sha256) != 64 or any(c not in "0123456789abcdef" for c in expected_sha256):
        raise ValueError("invalid checked server hash")
    if not copy.is_file() or hashlib.sha256(copy.read_bytes()).hexdigest() != expected_sha256:
        raise ValueError("packaged server hash differs from checked Cargo artifact")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--messages", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--sfu-media-vp8", action="store_true",
                        help="Require the exact opt-in SFU media feature set")
    parser.add_argument("--copy", type=Path)
    parser.add_argument("--expected-sha256")
    args = parser.parse_args()
    try:
        digest = verify(args.messages, args.manifest, args.binary,
                        sfu_media_vp8=args.sfu_media_vp8)
        if args.copy is not None or args.expected_sha256 is not None:
            if args.copy is None or args.expected_sha256 != digest:
                raise ValueError("server artifact changed after feature check")
            verify_copy(args.copy, digest)
    except (OSError, UnicodeError, ValueError, TypeError) as error:
        print(f"server release feature exclusion refused: {error}", file=sys.stderr)
        return 1
    print(digest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
