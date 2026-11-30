#!/usr/bin/env python3
"""Capture Chrome stable and show drift against the mimicry profile.

Reads aegis-chrome-profile/chrome-stable.toml. With --write, updates that
file when TCP TLS, HTTP/2, QUIC or the User-Agent drifted, then the caller
runs the profile tests. Live comparisons are local only: a TCP ClientHello
listener, a self-signed HTTP/2 server, a QUIC Initial catcher (including a
repeat of the transport parameters), and a netlog of one fetch POST to that
local server with QUIC disabled. No TLS key log is written.

Exit 0 when the profile matches, 2 when drift was reported or written,
1 when Chrome could not be measured. --require-chrome turns a missing
browser into exit 1 instead of a quiet skip.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import hmac
import os
import platform
import re
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "aegis-chrome-profile" / "chrome-stable.toml"
PREFACE_FIXTURE = ROOT / "aegis-chrome-profile" / "fixtures" / "h2-connection-preface.hex"
MAX_ISOLATED_PROFILE_BYTES = 64 * 1024
MAX_ISOLATED_PREFACE_BYTES = 4096
MAX_INITIAL_DATAGRAMS = 32
MAX_INITIAL_DATAGRAM_BYTES = 65507
MAX_INITIAL_EVIDENCE_BYTES = 256 * 1024

GREASE = lambda v: (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)

# The non-GREASE extensions supported by the enrolled builders for the
# measured Chrome 157/158 TCP and QUIC shapes. A future browser extension
# needs an explicit implementation/review, never a silent template copy.
MODELLED_TCP_EXTENSIONS = frozenset({
    0x0000, 0x0005, 0x000A, 0x000B, 0x000D, 0x0010, 0x0012, 0x0017,
    0x001B, 0x0023, 0x002B, 0x002D, 0x0033, 0x44CD, 0xFE0D, 0xFF01,
})
MODELLED_QUIC_EXTENSIONS = frozenset({
    0x0000, 0x000A, 0x000D, 0x0010, 0x001B, 0x002B, 0x002D,
    0x0033, 0x0039, 0x44CD, 0xFE0D,
})

TLS13 = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
}
TLS12 = {
    0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256",
    0xC02F: "ECDHE-RSA-AES128-GCM-SHA256",
    0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384",
    0xC030: "ECDHE-RSA-AES256-GCM-SHA384",
    0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305",
    0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305",
    0xC013: "ECDHE-RSA-AES128-SHA",
    0xC014: "ECDHE-RSA-AES256-SHA",
    0x009C: "AES128-GCM-SHA256",
    0x009D: "AES256-GCM-SHA384",
    0x002F: "AES128-SHA",
    0x0035: "AES256-SHA",
}
GROUPS = {
    0x11EC: "X25519MLKEM768",
    0x001D: "X25519",
    0x0017: "P-256",
    0x0018: "P-384",
    0x0019: "P-521",
}
SETTING_NAMES = {
    1: "HEADER_TABLE_SIZE",
    2: "ENABLE_PUSH",
    3: "MAX_CONCURRENT_STREAMS",
    4: "INITIAL_WINDOW_SIZE",
    5: "MAX_FRAME_SIZE",
    6: "MAX_HEADER_LIST_SIZE",
    8: "ENABLE_CONNECT_PROTOCOL",
}


def find_chrome(explicit: str | None) -> str | None:
    if explicit and os.access(explicit, os.X_OK):
        return explicit
    home = Path.home()
    candidates = [
        home
        / ".aegis-cursor-evidence/chrome/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
        home
        / ".aegis-cursor-evidence/chrome/chrome-mac-x64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
        Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        Path("/usr/bin/google-chrome"),
        Path("/usr/bin/google-chrome-stable"),
    ]
    for path in candidates:
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    return None


def chrome_version(binary: str) -> str:
    out = subprocess.check_output([binary, "--version"], text=True, stderr=subprocess.DEVNULL)
    match = re.search(r"(\d+\.\d+\.\d+\.\d+)", out)
    return match.group(1) if match else "unknown"


def chrome_executable_pin(binary: str) -> tuple[str, tuple[int, int, int, int, int]]:
    """Hash one regular executable path and retain its observed file identity.

    A second pin after capture catches replacement or mutation before a private
    completion marker is written. This identifies the candidate file path; it
    does not attest Chrome's entire app bundle or the launched process image.
    """
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(binary, flags)
        try:
            before = os.fstat(descriptor)
            if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 1024 * 1024 * 1024:
                raise RuntimeError("Chrome executable identity refused")
            digest = hashlib.sha256()
            remaining = before.st_size
            while remaining:
                chunk = os.read(descriptor, min(1024 * 1024, remaining))
                if not chunk:
                    raise RuntimeError("Chrome executable changed during hashing")
                digest.update(chunk)
                remaining -= len(chunk)
            # Never follow a concurrently growing file indefinitely. One extra
            # byte is enough to reject growth before any completion marker.
            if os.read(descriptor, 1):
                raise RuntimeError("Chrome executable changed during hashing")
            after = os.fstat(descriptor)
            named = os.stat(binary, follow_symlinks=False)
            identity = lambda item: (
                item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns, item.st_ctime_ns
            )
            if identity(before) != identity(after) or identity(after) != identity(named):
                raise RuntimeError("Chrome executable changed during hashing")
            return digest.hexdigest(), identity(after)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise RuntimeError("Chrome executable identity refused") from exc


def require_same_chrome_executable(binary: str, pinned: tuple[str, tuple[int, int, int, int, int]]) -> None:
    if chrome_executable_pin(binary) != pinned:
        raise RuntimeError("Chrome executable changed during capture")


def linux_process_provenance(
    pid: int, pinned: tuple[str, tuple[int, int, int, int, int]]
) -> dict:
    """Bind a just-launched Linux process to the pinned Chrome image and namespace."""
    if sys.platform != "linux" or not isinstance(pid, int) or pid <= 1:
        raise ValueError("Linux Chrome PID evidence refused")
    try:
        return _linux_process_snapshot(pid, pinned)
    except FileNotFoundError as exc:
        raise ValueError("Chrome process disappeared") from exc


def _linux_process_snapshot(
    pid: int, pinned: tuple[str, tuple[int, int, int, int, int]]
) -> dict:
    base = Path(f"/proc/{pid}")

    def starttime() -> int:
        statline = (base / "stat").read_text()
        tail = statline.rsplit(") ", 1)
        if len(tail) != 2:
            raise ValueError("Chrome process stat refused")
        return int(tail[1].split()[19])

    first = starttime()
    exe_fd = os.open(base / "exe", os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    try:
        exe_stat = os.fstat(exe_fd)
        if (not stat.S_ISREG(exe_stat.st_mode)
                or (exe_stat.st_dev, exe_stat.st_ino) != pinned[1][:2]):
            raise ValueError("launched Chrome image differs from pin")
        image_digest = hashlib.sha256()
        remaining = exe_stat.st_size
        if not 0 < remaining <= 1024 * 1024 * 1024:
            raise ValueError("launched Chrome image size refused")
        while remaining:
            chunk = os.read(exe_fd, min(1024 * 1024, remaining))
            if not chunk:
                raise ValueError("launched Chrome image truncated")
            image_digest.update(chunk)
            remaining -= len(chunk)
        if os.read(exe_fd, 1) or image_digest.hexdigest() != pinned[0]:
            raise ValueError("launched Chrome image digest differs from pin")
        if os.fstat(exe_fd).st_size != exe_stat.st_size:
            raise ValueError("launched Chrome image changed")
    finally:
        os.close(exe_fd)
    netns = os.stat(base / "ns/net").st_ino
    if netns != os.stat("/proc/self/ns/net").st_ino:
        raise ValueError("launched Chrome changed network namespace")
    cgroup = (base / "cgroup").read_text()
    if not cgroup or len(cgroup) > 4096:
        raise ValueError("Chrome cgroup evidence refused")
    label = (base / "attr/current").read_text().strip()
    if not label or len(label) > 256:
        raise ValueError("Chrome AppArmor label evidence refused")
    status = (base / "status").read_text()
    uid = re.search(r"(?m)^Uid:\s+(\d+)\s+(\d+)\s+", status)
    if uid is None or int(uid[1]) != os.getuid() or int(uid[2]) != os.geteuid():
        raise ValueError("launched Chrome UID differs")
    if starttime() != first or os.stat(base / "ns/net").st_ino != netns:
        raise ValueError("Chrome process identity changed during snapshot")
    return {
        "pid": pid, "starttime_ticks": first, "exe_dev": exe_stat.st_dev,
        "exe_inode": exe_stat.st_ino, "exe_sha256": pinned[0],
        "netns_inode": netns, "cgroup": cgroup.strip(),
        "apparmor_label": label, "uid": os.getuid(),
    }


def quic_varint(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise ValueError("short QUIC varint")
    prefix = data[offset] >> 6
    length = 1 << prefix
    if offset + length > len(data):
        raise ValueError("short QUIC varint")
    raw = int.from_bytes(data[offset : offset + length], "big")
    return raw & ((1 << (8 * length - 2)) - 1), offset + length


def parse_quic_transport_parameters(payload: bytes) -> dict[str, int]:
    """RFC 9000 transport parameters from a QUIC ClientHello extension."""
    names = {
        0x01: "max_idle_timeout_ms",
        0x04: "initial_max_data",
        0x05: "initial_max_stream_data_bidi_local",
        0x06: "initial_max_stream_data_bidi_remote",
        0x07: "initial_max_stream_data_uni",
        0x08: "initial_max_streams_bidi",
        0x09: "initial_max_streams_uni",
    }
    found: dict[str, int] = {}
    offset = 0
    while offset < len(payload):
        ident, offset = quic_varint(payload, offset)
        length, offset = quic_varint(payload, offset)
        if offset + length > len(payload):
            raise ValueError("short QUIC transport parameter")
        value = payload[offset : offset + length]
        offset += length
        # Grease parameters (31 * N + 27) are not part of the profile.
        if (ident - 27) % 31 == 0:
            continue
        name = names.get(ident)
        if name is None or not value:
            continue
        found[name] = quic_varint_exact(value)
    limits = [
        found.get("initial_max_stream_data_bidi_local"),
        found.get("initial_max_stream_data_bidi_remote"),
        found.get("initial_max_stream_data_uni"),
    ]
    if limits[0] is not None and all(item == limits[0] for item in limits):
        found["initial_max_stream_data"] = limits[0]
    return found


def complete_quic_recipe(payload: bytes) -> dict[str, int | bool | str]:
    """Classify only transport parameters actually present in one Chrome Initial.

    An absent optional parameter becomes an explicit measured absence. Unknown
    non-GREASE IDs or malformed values refuse the future candidate instead of
    inheriting Chrome 157's recipe.
    """
    if not 0 < len(payload) <= 64 * 1024:
        raise ValueError("future Chrome QUIC transport capture incomplete")
    known = {
        0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
        0x0C, 0x0E, 0x0F, 0x11, 0x20, 0x2AB2, 0x3127, 0x3128, 0xFF04DE1B,
    }
    values: dict[int, bytes] = {}
    seen: set[int] = set()
    offset = 0
    while offset < len(payload):
        ident, offset = quic_varint(payload, offset)
        length, offset = quic_varint(payload, offset)
        if length > len(payload) - offset:
            raise ValueError("future Chrome QUIC transport capture truncated")
        value = payload[offset:offset + length]
        offset += length
        if ident in seen:
            raise ValueError("future Chrome QUIC transport parameter duplicated")
        seen.add(ident)
        if (ident - 27) % 31 == 0:
            continue
        if ident not in known:
            raise ValueError("future Chrome QUIC transport parameter unclassified")
        values[ident] = value
    required = (0x01, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0F)
    if any(ident not in values for ident in required):
        raise ValueError("future Chrome QUIC transport capture incomplete")
    integers = {
        ident: quic_varint_exact(value)
        for ident, value in values.items()
        if ident in {
            0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
            0x0A, 0x0B, 0x0E, 0x20, 0x3127, 0xFF04DE1B,
        }
    }
    if (0x03 in integers and integers[0x03] < 1200
            or 0x0A in integers and integers[0x0A] > 20
            or 0x0B in integers and integers[0x0B] >= 2**14
            or 0x0E in integers and integers[0x0E] < 2
            or integers[0x08] > 2**60 or integers[0x09] > 2**60):
        raise ValueError("future Chrome QUIC transport parameter invalid")
    if values.get(0x0C, b"") or values.get(0x2AB2, b""):
        raise ValueError("future Chrome QUIC transport parameter must be empty")
    stream_limits = [quic_varint_exact(values[ident]) for ident in (0x05, 0x06, 0x07)]
    if len(set(stream_limits)) != 1 or len(values[0x0F]) > 20:
        raise ValueError("future Chrome QUIC transport recipe unsupported")
    version_info = values.get(0x11)
    version_grease = False
    if version_info is not None:
        if len(version_info) not in (8, 12) or version_info[:4] != b"\x00\x00\x00\x01":
            raise ValueError("future Chrome QUIC version information unsupported")
        available = [version_info[i:i + 4] for i in range(4, len(version_info), 4)]
        if available.count(b"\x00\x00\x00\x01") != 1:
            raise ValueError("future Chrome QUIC version information unsupported")
        other = [item for item in available if item != b"\x00\x00\x00\x01"]
        if any(any(byte & 0x0F != 0x0A for byte in item) for item in other):
            raise ValueError("future Chrome QUIC version information unsupported")
        version_grease = bool(other)
    options = values.get(0x3128, b"")
    if len(options) % 4 or any(byte < 0x41 or byte > 0x5A for byte in options):
        raise ValueError("future Chrome QUIC connection options unsupported")
    max_ack_delay = values.get(0x0B)
    return {
        "apply": True,
        "initial_max_data": quic_varint_exact(values[0x04]),
        "initial_max_stream_data": stream_limits[0],
        "initial_max_streams_bidi": quic_varint_exact(values[0x08]),
        "initial_max_streams_uni": quic_varint_exact(values[0x09]),
        "max_idle_timeout_ms": quic_varint_exact(values[0x01]),
        "max_datagram_frame_size": quic_varint_exact(values[0x20]) if 0x20 in values else 0,
        "version_information": version_info is not None,
        "version_information_grease": version_grease,
        "google_connection_options": options.decode("ascii"),
        "grease_quic_bit": 0x2AB2 in values,
        "source_connection_id_length": len(values[0x0F]),
        "retain_active_connection_id_limit": 0x0E in values,
        "retain_min_ack_delay": 0xFF04DE1B in values,
        "retain_google_initial_rtt": 0x3127 in values,
        "max_ack_delay_present": max_ack_delay is not None,
        **({"max_ack_delay_ms": quic_varint_exact(max_ack_delay)}
           if max_ack_delay is not None else {}),
    }


def quic_initial_source_cid_from_tp(payload: bytes) -> bytes:
    """Return the exact transmitted source CID, after full TP validation."""
    complete_quic_recipe(payload)
    offset = 0
    while offset < len(payload):
        ident, offset = quic_varint(payload, offset)
        length, offset = quic_varint(payload, offset)
        value = payload[offset:offset + length]
        offset += length
        if ident == 0x0F:
            return value
    raise ValueError("future Chrome QUIC source CID missing")


def encode_quic_varint(value: int) -> bytes:
    if value < 0x40:
        return bytes([value])
    if value < 0x4000:
        return (value | 0x4000).to_bytes(2, "big")
    if value < 0x4000_0000:
        return (value | 0x8000_0000).to_bytes(4, "big")
    return (value | 0xC000_0000_0000_0000).to_bytes(8, "big")


def quic_varint_exact(data: bytes) -> int:
    value, offset = quic_varint(data, 0)
    if offset != len(data):
        raise ValueError("QUIC transport parameter value is not one varint")
    return value


def encode_transport_parameter(ident: int, value: int) -> bytes:
    raw = encode_quic_varint(value)
    return encode_quic_varint(ident) + encode_quic_varint(len(raw)) + raw


def self_test_quic_transport() -> None:
    # Expected bytes are written here, not copied from the encoder.
    # 40 64 is the QUIC varint for 100; a raw integer read of those bytes is 16484.
    independent = [
        (0x08, "initial_max_streams_bidi", 100, bytes.fromhex("08024064")),
        (0x01, "max_idle_timeout_ms", 30_000, bytes.fromhex("010480007530")),
        (0x04, "initial_max_data", 15_728_640, bytes.fromhex("040480f00000")),
        (0x05, "initial_max_stream_data_bidi_local", 6_291_456, bytes.fromhex("050480600000")),
    ]
    for ident, name, value, wire in independent:
        parsed = parse_quic_transport_parameters(wire)
        assert parsed == {name: value}, (wire.hex(), parsed)
        assert encode_transport_parameter(ident, value) == wire
    try:
        parse_quic_transport_parameters(bytes.fromhex("0803406400"))
    except ValueError:
        pass
    else:
        raise AssertionError("a transport value with a trailing byte was accepted")
    payload = b"".join(
        [
            encode_transport_parameter(0x04, 15_728_640),
            encode_transport_parameter(0x05, 6_291_456),
            encode_transport_parameter(0x06, 6_291_456),
            encode_transport_parameter(0x07, 6_291_456),
            encode_transport_parameter(0x08, 100),
            encode_transport_parameter(0x09, 103),
            encode_transport_parameter(0x01, 30_000),
            encode_transport_parameter(27, 1),
        ]
    )
    parsed = parse_quic_transport_parameters(payload)
    assert parsed["initial_max_data"] == 15_728_640
    assert parsed["initial_max_stream_data"] == 6_291_456
    assert parsed["initial_max_streams_bidi"] == 100
    assert parsed["initial_max_streams_uni"] == 103
    assert parsed["max_idle_timeout_ms"] == 30_000
    assert "27" not in parsed


DNS_SNI_HOST = "aegis-profile-capture.invalid"
MAX_DNS_SNI_RECORD_BYTES = 64 * 1024


def parse_sni_extension(payload: bytes) -> str | None:
    if len(payload) < 2 or int.from_bytes(payload[:2], "big") != len(payload) - 2:
        raise ValueError("malformed SNI name list")
    names: list[str] = []
    offset = 2
    while offset < len(payload):
        if offset + 3 > len(payload):
            raise ValueError("truncated SNI name")
        kind = payload[offset]
        length = int.from_bytes(payload[offset + 1 : offset + 3], "big")
        offset += 3
        if not length or offset + length > len(payload):
            raise ValueError("invalid SNI name length")
        if kind == 0:
            try:
                names.append(payload[offset : offset + length].decode("ascii"))
            except UnicodeDecodeError as exc:
                raise ValueError("non-ASCII SNI hostname") from exc
        offset += length
    if len(names) > 1:
        raise ValueError("multiple SNI hostnames")
    return names[0] if names else None


def parse_client_hello(record: bytes) -> dict:
    if len(record) < 5 or record[0] != 22:
        raise ValueError("not a handshake record")
    record_len = struct.unpack(">H", record[3:5])[0]
    if len(record) != 5 + record_len:
        raise ValueError("incomplete TLS record")
    body = record[5:]
    if len(body) < 4 or body[0] != 1:
        raise ValueError("not a ClientHello")
    if int.from_bytes(body[1:4], "big") != len(body) - 4:
        raise ValueError("incomplete ClientHello")
    ch = body[4:]
    o = 2 + 32
    sid_len = ch[o]
    o += 1 + sid_len
    cs_len = struct.unpack(">H", ch[o : o + 2])[0]
    o += 2
    ciphers = [struct.unpack(">H", ch[o + i : o + i + 2])[0] for i in range(0, cs_len, 2)]
    o += cs_len
    comp_len = ch[o]
    o += 1 + comp_len
    ext_len = struct.unpack(">H", ch[o : o + 2])[0]
    o += 2
    end = o + ext_len
    extensions = []
    extension_records = []
    groups = []
    sigalgs = []
    alpn = []
    server_name = None
    seen_sni = False
    transport: dict[str, int] = {}
    transport_raw = None
    seen_transport = False
    if end != len(ch):
        raise ValueError("ClientHello extension length mismatch")
    while o + 4 <= end and o + 4 <= len(ch):
        et, el = struct.unpack(">HH", ch[o : o + 4])
        payload = ch[o + 4 : o + 4 + el]
        if len(payload) != el:
            raise ValueError("truncated ClientHello extension")
        extensions.append(et)
        extension_records.append((et, payload))
        if et == 0:
            if seen_sni:
                raise ValueError("multiple SNI extensions")
            seen_sni = True
            server_name = parse_sni_extension(payload)
        if et == 10 and len(payload) >= 2:
            glen = struct.unpack(">H", payload[:2])[0]
            groups = [
                struct.unpack(">H", payload[2 + i : 4 + i])[0] for i in range(0, glen, 2)
            ]
        if et == 13 and len(payload) >= 2:
            slen = struct.unpack(">H", payload[:2])[0]
            sigalgs = [
                struct.unpack(">H", payload[2 + i : 4 + i])[0] for i in range(0, slen, 2)
            ]
        if et == 16 and payload:
            i = 2
            while i < len(payload):
                n = payload[i]
                alpn.append(payload[i + 1 : i + 1 + n].decode("ascii", "replace"))
                i += 1 + n
        if et == 57:
            if seen_transport:
                raise ValueError("duplicate QUIC transport extension")
            seen_transport = True
            if payload:
                transport = parse_quic_transport_parameters(payload)
                transport_raw = payload
        o += 4 + el
    if o != end:
        raise ValueError("truncated ClientHello extension header")
    real = [c for c in ciphers if not GREASE(c)]
    return {
        "ciphers": real,
        "tls13": [TLS13[c] for c in real if c in TLS13],
        "tls12": [TLS12[c] for c in real if c in TLS12],
        "unknown_ciphers": [c for c in real if c not in TLS13 and c not in TLS12],
        "groups": [GROUPS.get(g, f"0x{g:04x}") for g in groups if not GREASE(g)],
        "group_ids": [g for g in groups if not GREASE(g)],
        "sigalgs": [f"0x{s:04x}" for s in sigalgs if not GREASE(s)],
        "extensions": extensions,
        "extension_records": extension_records,
        "alpn": alpn,
        "server_name": server_name,
        "transport": transport,
        "transport_raw": transport_raw,
        "grease": any(GREASE(v) for v in ciphers + extensions + groups),
    }


def read_tls_record(conn: socket.socket) -> bytes:
    header = b""
    while len(header) < 5:
        chunk = conn.recv(5 - len(header))
        if not chunk:
            break
        header += chunk
    if len(header) < 5:
        raise ValueError("short TLS record")
    need = struct.unpack(">H", header[3:5])[0]
    body = b""
    while len(body) < need:
        chunk = conn.recv(need - len(body))
        if not chunk:
            break
        body += chunk
    return header + body


def dns_sni_navigation(port: int) -> tuple[str, list[str]]:
    if not 1 <= port <= 65535:
        raise ValueError("DNS-SNI local listener port refused")
    return (
        f"https://{DNS_SNI_HOST}:{port}/",
        [
            f"--host-resolver-rules=MAP {DNS_SNI_HOST} 127.0.0.1",
            "--no-proxy-server",
        ],
    )


def _capture_tls_record(chrome: str, user_dir: str, hostname: str | None = None,
                        process_evidence: list[dict] | None = None,
                        executable_pin: tuple | None = None,
                        tuple_evidence: list[dict] | None = None) -> bytes:
    if hostname not in (None, DNS_SNI_HOST):
        raise ValueError("DNS-SNI capture hostname refused")
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    server.settimeout(20)
    port = server.getsockname()[1]
    holder: dict = {}

    def accept() -> None:
        try:
            conn, peer = server.accept()
            try:
                conn.settimeout(10)
                record = read_tls_record(conn)
                accepted_tuple = {"src_ip": peer[0], "src_port": peer[1],
                                  "dst_ip": "127.0.0.1", "dst_port": port}
            finally:
                conn.close()
            holder.update(record=record, tuple=accepted_tuple)
        except Exception:  # noqa: BLE001 - fixed refusal in the caller
            holder["error"] = True

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    if hostname is None:
        url = f"https://127.0.0.1:{port}/"
        extra_args = None
    else:
        # A reserved name must resolve only to the local listener. Disable
        # system proxy use so no CONNECT request can carry the name outward.
        url, extra_args = dns_sni_navigation(port)
    launch_chrome(chrome, user_dir, url, quic_port=None, extra_args=extra_args,
                  process_evidence=process_evidence, executable_pin=executable_pin,
                  evidence_stage="dns_sni" if hostname else "tcp")
    thread.join(timeout=25)
    server.close()
    if thread.is_alive():
        raise RuntimeError("chrome_tls_capture_worker_unfinished")
    if "record" not in holder:
        raise RuntimeError("chrome_tls_capture_worker_failed")
    if tuple_evidence is not None:
        tuple_evidence.append(holder["tuple"])
    return holder["record"]


def capture_tcp_hello(chrome: str, user_dir: str,
                      raw_records: list[bytes] | None = None,
                      process_evidence: list[dict] | None = None,
                      executable_pin: tuple | None = None,
                      tuple_evidence: list[dict] | None = None) -> dict:
    record = _capture_tls_record(chrome, user_dir, process_evidence=process_evidence,
                                 executable_pin=executable_pin,
                                 tuple_evidence=tuple_evidence)
    if raw_records is not None:
        raw_records.append(record)
    return parse_client_hello(record)


def capture_dns_sni_hello(chrome: str, user_dir: str,
                          process_evidence: list[dict] | None = None,
                          executable_pin: tuple | None = None) -> bytes:
    record = _capture_tls_record(chrome, user_dir, DNS_SNI_HOST,
                                 process_evidence, executable_pin)
    if parse_client_hello(record)["server_name"] != DNS_SNI_HOST:
        raise RuntimeError("Chrome DNS-SNI ClientHello did not name the local reference host")
    return record


def launch_chrome(
    chrome: str,
    user_dir: str,
    url: str,
    quic_port: int | None,
    extra_args: list[str] | None = None,
    process_evidence: list[dict] | None = None,
    executable_pin: tuple | None = None,
    evidence_stage: str | None = None,
) -> None:
    # Only a throwaway profile under the system temporary directory. A real
    # browser profile, or Chrome's macOS keychain item, must never be opened:
    # an earlier run without the mock keychain raised a keychain prompt.
    temp_root = Path(tempfile.gettempdir()).resolve()
    if not user_dir or not Path(user_dir).resolve().is_relative_to(temp_root):
        raise RuntimeError(f"refusing a Chrome user-data-dir outside {temp_root}")
    args = [
        chrome,
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--ignore-certificate-errors",
        "--allow-insecure-localhost",
        "--disable-background-networking",
        "--use-mock-keychain",
        "--password-store=basic",
        f"--user-data-dir={user_dir}",
        "--virtual-time-budget=8000",
        url,
    ]
    if extra_args:
        args[-1:-1] = extra_args
    if quic_port is not None:
        args.insert(-1, f"--origin-to-force-quic-on=127.0.0.1:{quic_port}")
        args.insert(-1, "--enable-quic")
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if process_evidence is not None:
            if executable_pin is None or evidence_stage not in {
                    "tcp", "h2", "quic", "fetch_post", "dns_sni"}:
                raise ValueError("Chrome process evidence request refused")
            snapshot = linux_process_provenance(proc.pid, executable_pin)
            snapshot["stage"] = evidence_stage
            process_evidence.append(snapshot)
        proc.wait(timeout=20)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
    except BaseException:
        proc.kill()
        proc.wait(timeout=5)
        raise


def make_cert(directory: Path) -> tuple[Path, Path]:
    key = directory / "key.pem"
    cert = directory / "cert.pem"
    openssl = os.environ.get("OPENSSL", "openssl")
    for candidate in ("/opt/homebrew/bin/openssl", "/usr/bin/openssl", "openssl"):
        if candidate == "openssl" or Path(candidate).exists():
            openssl = candidate
            break
    subprocess.check_call(
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert, key


def parse_h2_frames(data: bytes) -> list[dict]:
    magic = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    if data.startswith(magic):
        data = data[len(magic) :]
    frames = []
    o = 0
    while o + 9 <= len(data):
        length = int.from_bytes(data[o : o + 3], "big")
        kind = data[o + 3]
        flags = data[o + 4]
        stream = int.from_bytes(data[o + 5 : o + 9], "big")
        payload = data[o + 9 : o + 9 + length]
        if len(payload) < length:
            break
        item = {"type": kind, "flags": flags, "stream": stream, "payload": payload}
        if kind == 4:
            item["settings"] = [
                (struct.unpack(">H", payload[i : i + 2])[0], struct.unpack(">I", payload[i + 2 : i + 6])[0])
                for i in range(0, len(payload) - len(payload) % 6, 6)
            ]
        if kind == 8 and len(payload) == 4:
            item["increment"] = struct.unpack(">I", payload)[0] & 0x7FFFFFFF
        if kind == 1:
            item["priority"] = bool(flags & 0x20)
            if item["priority"] and len(payload) >= 5:
                dep = struct.unpack(">I", payload[:4])[0]
                item["exclusive"] = bool(dep & 0x80000000)
                item["dependency"] = dep & 0x7FFFFFFF
                item["weight"] = payload[4]
        frames.append(item)
        o += 9 + length
    return frames


def capture_h2(chrome: str, user_dir: str,
               process_evidence: list[dict] | None = None,
               executable_pin: tuple | None = None) -> dict:
    with tempfile.TemporaryDirectory(prefix="aegis-chrome-h2-") as tmp:
        cert, key = make_cert(Path(tmp))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        context.set_alpn_protocols(["h2"])
        raw = socket.socket()
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        raw.bind(("127.0.0.1", 0))
        raw.listen(1)
        raw.settimeout(20)
        port = raw.getsockname()[1]
        holder: dict = {}

        def accept() -> None:
            # Chrome may open and reset a probe connection before the one
            # that carries the HTTP/2 preface.
            deadline = time.time() + 18
            while time.time() < deadline and "bytes" not in holder:
                try:
                    raw.settimeout(max(0.5, deadline - time.time()))
                    conn, _ = raw.accept()
                    tls = context.wrap_socket(conn, server_side=True)
                    tls.settimeout(3)
                    blob = b""
                    while len(blob) < 256:
                        chunk = tls.recv(4096)
                        if not chunk:
                            break
                        blob += chunk
                        if b"PRI * HTTP/2.0" in blob and len(blob) > 40:
                            tls.settimeout(0.4)
                            try:
                                extra = tls.recv(8192)
                                if extra:
                                    blob += extra
                            except Exception:
                                pass
                            break
                    alpn = tls.selected_alpn_protocol()
                    tls.close()
                    if blob:
                        # Publish only after every readback/cleanup succeeds;
                        # a reset probe may retry, but cannot leave a positive.
                        holder.update(bytes=blob, alpn=alpn, preview=blob[:80])
                except Exception:  # noqa: BLE001 - retry, then fixed refusal
                    holder["error"] = True

        thread = threading.Thread(target=accept, daemon=True)
        thread.start()
        launch_chrome(chrome, user_dir, f"https://127.0.0.1:{port}/", quic_port=None,
                      process_evidence=process_evidence, executable_pin=executable_pin,
                      evidence_stage="h2")
        thread.join(timeout=25)
        raw.close()
        if thread.is_alive():
            raise RuntimeError("chrome_h2_capture_worker_unfinished")
    if "bytes" not in holder:
        raise RuntimeError("chrome_h2_capture_worker_failed")
    frames = parse_h2_frames(holder["bytes"])
    settings = next((frame["settings"] for frame in frames if frame["type"] == 4), [])
    window = next((frame.get("increment") for frame in frames if frame["type"] == 8 and frame["stream"] == 0), None)
    headers = next((frame for frame in frames if frame["type"] == 1), None)
    return {
        "alpn": holder.get("alpn"),
        "preview": holder.get("preview", b""),
        "settings": settings,
        "window_increment": window,
        "headers_priority": None
        if headers is None
        else {
            "present": headers.get("priority", False),
            "exclusive": headers.get("exclusive"),
            "dependency": headers.get("dependency"),
            "weight": headers.get("weight"),
            "flags": headers.get("flags"),
        },
        "frame_types": [frame["type"] for frame in frames],
    }


def netlog_header_name(line: str) -> str:
    """Chrome prints `:method: POST` and `content-length: 5`."""
    if line.startswith(":"):
        name, _, _ = line[1:].partition(":")
        return ":" + name
    name, _, _ = line.partition(":")
    return name.strip().lower()


def _h2_probe_frame(kind: int, flags: int, stream: int, payload: bytes = b"") -> bytes:
    return (len(payload).to_bytes(3, "big") + bytes((kind, flags))
            + stream.to_bytes(4, "big") + payload)


def _h2_probe_response(stream: int) -> bytes:
    # An unindexed, literal HPACK block needs no dynamic table or peer state.
    # It lets a cross-origin local fetch complete its CORS/PNA preflight.
    fields = (
        (b":status", b"204"),
        (b"access-control-allow-origin", b"null"),
        (b"access-control-allow-methods", b"POST, OPTIONS"),
        (b"access-control-allow-headers", b"content-type"),
        (b"access-control-allow-private-network", b"true"),
        (b"content-length", b"0"),
    )
    block = bytearray()
    for name, value in fields:
        if len(name) >= 127 or len(value) >= 127:
            raise RuntimeError("local H2 response header bound exceeded")
        block.extend((0, len(name)))
        block.extend(name)
        block.append(len(value))
        block.extend(value)
    return _h2_probe_frame(1, 0x05, stream, bytes(block))


def serve_h2_fetch_probe(tls, observed: list[dict] | None = None,
                         transcript: bytearray | None = None) -> int:
    """Answer bounded local H2 requests so Chrome can emit a real POST HEADERS."""
    preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    tls.sendall(_h2_probe_frame(4, 0, 0))
    buffer = bytearray()
    preface_seen = False
    headers_done: set[int] = set()
    streams_done: set[int] = set()
    responded: set[int] = set()
    continuation = None
    frames = 0
    while True:
        try:
            chunk = tls.recv(8192)
        except socket.timeout:
            break
        if not chunk:
            break
        if transcript is not None:
            if len(transcript) + len(chunk) > 64 * 1024:
                raise RuntimeError("local HTTP/2 private transcript bound exceeded")
            transcript.extend(chunk)
        buffer.extend(chunk)
        if len(buffer) > 64 * 1024:
            raise RuntimeError("local HTTP/2 probe byte bound exceeded")
        if not preface_seen:
            if not preface.startswith(buffer[:min(len(buffer), len(preface))]):
                raise RuntimeError("local HTTP/2 preface refused")
            if len(buffer) < len(preface):
                continue
            del buffer[:len(preface)]
            preface_seen = True
        while len(buffer) >= 9:
            size = int.from_bytes(buffer[:3], "big")
            if size > 16 * 1024:
                raise RuntimeError("local HTTP/2 frame bound exceeded")
            if len(buffer) < 9 + size:
                break
            kind, flags = buffer[3], buffer[4]
            stream = int.from_bytes(buffer[5:9], "big") & 0x7fffffff
            payload = bytes(buffer[9:9 + size])
            del buffer[:9 + size]
            frames += 1
            if frames > 64:
                raise RuntimeError("local HTTP/2 frame count exceeded")
            if continuation is not None and (kind != 9 or stream != continuation):
                raise RuntimeError("local HTTP/2 CONTINUATION missing")
            if kind == 4 and stream == 0 and not flags & 1:
                tls.sendall(_h2_probe_frame(4, 1, 0))
            elif kind == 1 and stream > 0:
                if stream in headers_done or stream in responded:
                    raise RuntimeError("local HTTP/2 duplicate HEADERS")
                if flags & 0x08:
                    # PADDED HEADERS shift the priority fields. A separate
                    # bounded parser is required before accepting that form.
                    raise RuntimeError("local HTTP/2 padded HEADERS refused")
                if observed is not None:
                    if len(observed) >= 8:
                        raise RuntimeError("local HTTP/2 HEADERS count exceeded")
                    observed.append({"stream_id": stream, "flags": flags,
                                     "payload_sha256": hashlib.sha256(payload).hexdigest(),
                                     "payload_len": len(payload),
                                     "priority": None if not flags & 0x20 else {
                                         "exclusive": bool(payload[0] & 0x80),
                                         "dependency": int.from_bytes(payload[:4], "big") & 0x7fffffff,
                                         "weight": payload[4] + 1,
                                     } if len(payload) >= 5 else None})
                    if flags & 0x20 and len(payload) < 5:
                        raise RuntimeError("local HTTP/2 HEADERS priority truncated")
                continuation = None if flags & 4 else stream
                if flags & 4:
                    headers_done.add(stream)
                if flags & 1:
                    streams_done.add(stream)
            elif kind == 9 and stream > 0 and continuation == stream:
                if flags & 4:
                    headers_done.add(stream)
                    continuation = None
            elif kind == 0 and stream > 0 and flags & 1:
                streams_done.add(stream)
            for ready in sorted(headers_done & streams_done - responded):
                if len(responded) >= 4:
                    raise RuntimeError("local HTTP/2 request count exceeded")
                tls.sendall(_h2_probe_response(ready))
                responded.add(ready)
    if not preface_seen:
        raise RuntimeError("local HTTP/2 preface missing")
    return len(responded)


def select_fetch_post_event(netlog: dict, authority: str) -> dict:
    """Accept one exact local H2 POST event, retaining its NetLog source."""
    event_type = (netlog.get("constants", {}).get("logEventTypes", {})
                  .get("HTTP2_SESSION_SEND_HEADERS"))
    if not isinstance(event_type, int) or not re.fullmatch(r"127\.0\.0\.1:[0-9]{1,5}", authority):
        raise RuntimeError("fetch POST netlog event or authority missing")
    chosen = []
    for event in netlog.get("events", []):
        if event.get("type") != event_type:
            continue
        params = event.get("params") or {}
        headers = params.get("headers")
        if not isinstance(headers, list) or not isinstance(params.get("weight"), int):
            continue
        pseudo = {}
        ordinary = []
        for line in headers:
            if not isinstance(line, str):
                raise RuntimeError("fetch POST netlog header shape refused")
            if line.startswith(":"):
                name, separator, value = line[1:].partition(":")
                key = ":" + name.strip().lower()
                if not separator or key in pseudo:
                    raise RuntimeError("fetch POST netlog pseudo header refused")
                pseudo[key] = value.strip()
            else:
                ordinary.append(netlog_header_name(line))
        if pseudo != {
            ":method": "POST",
            ":authority": authority,
            ":scheme": "https",
            ":path": "/aegis-header-probe",
        }:
            continue
        if "content-type" not in ordinary:
            raise RuntimeError("fetch POST content-type missing")
        chosen.append(event)
    if len(chosen) != 1:
        raise RuntimeError("fetch POST HEADERS missing or ambiguous in the netlog")
    return chosen[0]


def select_fetch_post_headers(netlog: dict, authority: str) -> dict:
    """Compatibility accessor for the selected event's HEADERS parameters."""
    return select_fetch_post_event(netlog, authority)["params"]


def read_private_netlog(path: Path) -> bytes:
    """Read one bounded Chrome NetLog through held, no-follow descriptors.

    The raw bytes can contain request details. They are used in memory for
    parsing and SHA binding, never printed or copied into a candidate marker.
    """
    directory = path.parent
    if (not path.is_absolute() or path.name != "netlog.json"
            or directory.resolve(strict=True) != directory):
        raise RuntimeError("fetch POST private NetLog path refused")
    before_dir = directory.lstat()
    if (not stat.S_ISDIR(before_dir.st_mode) or before_dir.st_uid != os.getuid()
            or stat.S_IMODE(before_dir.st_mode) != 0o700):
        raise RuntimeError("fetch POST private NetLog directory refused")
    identity = lambda row: (row.st_dev, row.st_ino, row.st_mode, row.st_uid,
                            row.st_nlink, row.st_size, row.st_mtime_ns, row.st_ctime_ns)
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY |
                           getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        if identity(os.fstat(directory_fd)) != identity(before_dir):
            raise RuntimeError("fetch POST private NetLog directory changed")
        named_before = os.stat(path.name, dir_fd=directory_fd, follow_symlinks=False)
        if (not stat.S_ISREG(named_before.st_mode)
                or named_before.st_uid != os.getuid()
                or stat.S_IMODE(named_before.st_mode) != 0o600
                or named_before.st_nlink != 1
                or not 0 < named_before.st_size <= 8 * 1024 * 1024):
            raise RuntimeError("fetch POST private NetLog file refused")
        fd = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK |
                     getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
                     dir_fd=directory_fd)
        try:
            held_before = os.fstat(fd)
            if identity(held_before) != identity(named_before):
                raise RuntimeError("fetch POST private NetLog changed before read")
            remaining = held_before.st_size
            payload = bytearray()
            while remaining:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    raise RuntimeError("fetch POST private NetLog short read")
                payload.extend(chunk)
                remaining -= len(chunk)
            if os.read(fd, 1):
                raise RuntimeError("fetch POST private NetLog grew")
            held_after = os.fstat(fd)
            named_after = os.stat(path.name, dir_fd=directory_fd, follow_symlinks=False)
            if (identity(held_before) != identity(held_after)
                    or identity(held_after) != identity(named_after)
                    or identity(os.fstat(directory_fd)) != identity(directory.lstat())):
                raise RuntimeError("fetch POST private NetLog changed during read")
            return bytes(payload)
        finally:
            os.close(fd)
    finally:
        os.close(directory_fd)


def canonical_private_fetch_dir(user_dir: str) -> Path:
    """Allow the platform temp alias, but no caller-controlled symlink below it."""
    requested = Path(user_dir)
    temp_alias = Path(tempfile.gettempdir())
    temp_root = temp_alias.resolve(strict=True)
    if not requested.is_absolute() or ".." in requested.parts:
        raise RuntimeError("fetch POST private directory path refused")
    if requested.is_relative_to(temp_alias):
        tail = requested.relative_to(temp_alias).parts
    elif requested.is_relative_to(temp_root):
        tail = requested.relative_to(temp_root).parts
    else:
        raise RuntimeError("fetch POST private directory path refused")
    if not 1 <= len(tail) <= 8:
        raise RuntimeError("fetch POST private directory path refused")
    root = temp_root
    for index, component in enumerate(tail):
        root /= component
        try:
            entry = root.lstat()
        except FileNotFoundError:
            if index != len(tail) - 1:
                raise RuntimeError("fetch POST private directory path refused") from None
            continue
        if (not stat.S_ISDIR(entry.st_mode) or entry.st_uid != os.getuid()
                or stat.S_IMODE(entry.st_mode) != 0o700):
            raise RuntimeError("fetch POST private directory path refused")
    root.mkdir(mode=0o700, exist_ok=True)
    entry = root.lstat()
    if (root.resolve(strict=True) != root or entry.st_uid != os.getuid()
            or not stat.S_ISDIR(entry.st_mode)
            or stat.S_IMODE(entry.st_mode) != 0o700):
        raise RuntimeError("fetch POST private directory refused")
    return root


def accepted_fetch_socket_tuple(conn: socket.socket) -> dict:
    """Record the accepted fetch TLS socket's actual TCP endpoints."""
    peer_ip, peer_port = conn.getpeername()[:2]
    local_ip, local_port = conn.getsockname()[:2]
    return validate_l4_tuple({"src_ip": peer_ip, "src_port": peer_port,
                              "dst_ip": local_ip, "dst_port": local_port})


def capture_fetch_post(chrome: str, user_dir: str,
                       process_evidence: list[dict] | None = None,
                       executable_pin: tuple | None = None,
                       retain_h2_r5: bool = False) -> dict:
    """Ordinary HTTP/2 header order of one fetch POST.

    QUIC is disabled so the request cannot move to HTTP/3. The page is a
    file. The POST goes to a local self-signed HTTP/2 server. The order is
    the HEADERS frame in the netlog, which carries `weight`.
    """
    root = canonical_private_fetch_dir(user_dir)
    user_dir = str(root)
    with tempfile.TemporaryDirectory(prefix="aegis-chrome-fetch-") as tmp:
        cert, key = make_cert(Path(tmp))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        context.set_alpn_protocols(["h2"])
        raw = socket.socket()
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        raw.bind(("127.0.0.1", 0))
        raw.listen(1)
        raw.settimeout(20)
        port = raw.getsockname()[1]
        holder: dict = {}

        def accept() -> None:
            deadline = time.time() + 18
            while time.time() < deadline and "responses" not in holder:
                try:
                    raw.settimeout(max(0.5, deadline - time.time()))
                    conn, _ = raw.accept()
                    accepted_tuple = accepted_fetch_socket_tuple(conn)
                    tls = context.wrap_socket(conn, server_side=True)
                    tls.settimeout(3)
                    try:
                        wire_headers: list[dict] = []
                        transcript = bytearray() if retain_h2_r5 else None
                        responses = serve_h2_fetch_probe(tls, wire_headers, transcript)
                        result = {}
                        if responses:
                            result.update(responses=responses, wire_headers=wire_headers)
                            if transcript is not None:
                                result.update(transcript=bytes(transcript),
                                              accepted_tuple=accepted_tuple)
                    finally:
                        tls.close()
                    holder.update(result)
                except Exception:  # noqa: BLE001 - retry, then fixed refusal
                    holder["error"] = True

        thread = threading.Thread(target=accept, daemon=True)
        thread.start()
        page = root / "post.html"
        page.write_text(
            "<!doctype html><meta charset=utf-8><script>"
            f"fetch('https://127.0.0.1:{port}/aegis-header-probe',"
            "{method:'POST',headers:{'content-type':'text/plain'},body:'probe'})"
            ".catch(function(){});</script>\n",
            encoding="utf-8",
        )
        log_path = root / "netlog.json"
        launch_chrome(
            chrome,
            user_dir,
            page.as_uri(),
            quic_port=None,
            extra_args=[
                "--disable-quic",
                f"--log-net-log={log_path}",
                "--net-log-capture-mode=IncludeSensitive",
            ],
            process_evidence=process_evidence, executable_pin=executable_pin,
            evidence_stage="fetch_post",
        )
        thread.join(timeout=25)
        raw.close()
        if thread.is_alive():
            raise RuntimeError("chrome_fetch_capture_worker_unfinished")
    if "responses" not in holder:
        raise RuntimeError("chrome_fetch_capture_worker_failed")
    netlog_bytes = read_private_netlog(log_path)
    data = json.loads(netlog_bytes)
    chosen_event = select_fetch_post_event(data, f"127.0.0.1:{port}")
    chosen = chosen_event["params"]
    names = [netlog_header_name(line) for line in chosen["headers"]]
    ordinary = [name for name in names if not name.startswith(":")]
    if not ordinary or "content-type" not in ordinary:
        raise RuntimeError(f"fetch POST header list is not a POST: {ordinary}")
    result = {
        "pseudo": [name for name in names if name.startswith(":")],
        "ordinary": ordinary,
        "weight": chosen.get("weight"),
        "exclusive": chosen.get("exclusive"),
        "dependency": chosen.get("parent_stream_id"),
        "stream_id": chosen.get("stream_id"),
        "wire_headers": holder.get("wire_headers", []),
        "netlog_sha256": hashlib.sha256(netlog_bytes).hexdigest(),
        "netlog_bytes": len(netlog_bytes),
    }
    if retain_h2_r5:
        transcript = holder.get("transcript")
        if not isinstance(transcript, bytes) or not 0 < len(transcript) <= 64 * 1024:
            raise RuntimeError("local H2 private transcript missing")
        result["netlog_raw_r5"] = netlog_bytes
        result["transcript_raw_r5"] = transcript
        result["accepted_tuple_r5"] = holder.get("accepted_tuple")
        source = chosen_event.get("source")
        if (not isinstance(source, dict) or type(source.get("id")) is not int
                or source["id"] <= 0):
            raise RuntimeError("fetch POST NetLog session source ID missing")
        result["netlog_source_id_r5"] = source["id"]
    return result


# --- QUIC Initial decryption (RFC 9001), pure Python AES-128-GCM ---

SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def xtime(value: int) -> int:
    return ((value << 1) ^ 0x1B) & 0xFF if value & 0x80 else (value << 1) & 0xFF


def expand_key(key: bytes) -> list[bytes]:
    words = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = words[i - 1][:]
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]
            temp = [SBOX[b] for b in temp]
            temp[0] ^= RCON[i // 4]
        words.append([a ^ b for a, b in zip(words[i - 4], temp)])
    rounds = []
    for r in range(11):
        block = []
        for word in words[r * 4 : r * 4 + 4]:
            block.extend(word)
        rounds.append(bytes(block))
    return rounds


def aes_encrypt_block(block: bytes, rounds: list[bytes]) -> bytes:
    state = [block[i] ^ rounds[0][i] for i in range(16)]
    for rnd in range(1, 10):
        state = [SBOX[b] for b in state]
        state = [
            state[0], state[5], state[10], state[15],
            state[4], state[9], state[14], state[3],
            state[8], state[13], state[2], state[7],
            state[12], state[1], state[6], state[11],
        ]
        mixed = []
        for col in range(4):
            s = state[col * 4 : col * 4 + 4]
            mixed.extend(
                [
                    xtime(s[0]) ^ xtime(s[1]) ^ s[1] ^ s[2] ^ s[3],
                    s[0] ^ xtime(s[1]) ^ xtime(s[2]) ^ s[2] ^ s[3],
                    s[0] ^ s[1] ^ xtime(s[2]) ^ xtime(s[3]) ^ s[3],
                    xtime(s[0]) ^ s[0] ^ s[1] ^ s[2] ^ xtime(s[3]),
                ]
            )
        state = [a ^ b for a, b in zip(mixed, rounds[rnd])]
    state = [SBOX[b] for b in state]
    state = [
        state[0], state[5], state[10], state[15],
        state[4], state[9], state[14], state[3],
        state[8], state[13], state[2], state[7],
        state[12], state[1], state[6], state[11],
    ]
    return bytes(a ^ b for a, b in zip(state, rounds[10]))


def ghash(h: bytes, aad: bytes, ct: bytes) -> bytes:
    rounds = expand_key(h)

    def mul(x: int, y: int) -> int:
        z = 0
        v = y
        for i in range(128):
            if x & (1 << (127 - i)):
                z ^= v
            v = (v >> 1) ^ (0xE1000000000000000000000000000000 if v & 1 else 0)
        return z

    h_int = int.from_bytes(aes_encrypt_block(b"\x00" * 16, rounds), "big")
    acc = 0
    for data in (aad, ct):
        padded = data + b"\x00" * ((16 - len(data) % 16) % 16)
        for i in range(0, len(padded), 16):
            acc = mul(acc ^ int.from_bytes(padded[i : i + 16], "big"), h_int)
    lengths = (len(aad) * 8 << 64) | (len(ct) * 8)
    acc = mul(acc ^ lengths, h_int)
    return acc.to_bytes(16, "big")


def aes_gcm_decrypt(key: bytes, iv: bytes, aad: bytes, blob: bytes) -> bytes | None:
    if len(blob) < 16 or len(iv) != 12:
        return None
    ct, tag = blob[:-16], blob[-16:]
    rounds = expand_key(key)
    # 96-bit IV: J0 is IV || 1, and the first counter block is inc32(J0).
    j0 = int.from_bytes(iv + b"\x00\x00\x00\x01", "big")
    stream = b""
    blocks = (len(ct) + 15) // 16
    for i in range(1, blocks + 1):
        stream += aes_encrypt_block((j0 + i).to_bytes(16, "big"), rounds)
    plain = bytes(a ^ b for a, b in zip(ct, stream))
    expected = bytes(a ^ b for a, b in zip(ghash(key, aad, ct), aes_encrypt_block(j0.to_bytes(16, "big"), rounds)))
    return plain if hmac.compare_digest(expected, tag) else None


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def hkdf_label(secret: bytes, label: bytes, length: int) -> bytes:
    full = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + b"\x00"
    return hkdf_expand(secret, info, length)


def read_varint(data: bytes, offset: int) -> tuple[int, int]:
    first = data[offset]
    prefix = first >> 6
    length = 1 << prefix
    raw = int.from_bytes(data[offset : offset + length], "big")
    return raw & ((1 << (8 * length - 2)) - 1), offset + length


def decrypt_quic_initial(packet: bytes) -> list[tuple[int, bytes]] | None:
    if len(packet) < 7 or packet[0] & 0x80 == 0 or packet[0] & 0x30 != 0:
        return None
    version = packet[1:5]
    if version != b"\x00\x00\x00\x01":
        return None
    offset = 5
    dcid_len = packet[offset]
    offset += 1
    dcid = packet[offset : offset + dcid_len]
    offset += dcid_len
    scid_len = packet[offset]
    offset += 1 + scid_len
    token_len, offset = read_varint(packet, offset)
    offset += token_len
    _length, offset = read_varint(packet, offset)
    pn_offset = offset
    salt = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
    initial = hmac.new(salt, dcid, hashlib.sha256).digest()
    client = hkdf_label(initial, b"client in", 32)
    key = hkdf_label(client, b"quic key", 16)
    iv = hkdf_label(client, b"quic iv", 12)
    hp = hkdf_label(client, b"quic hp", 16)
    sample = packet[pn_offset + 4 : pn_offset + 20]
    if len(sample) < 16:
        return None
    mask = aes_encrypt_block(sample, expand_key(hp))
    first = packet[0] ^ (mask[0] & 0x0F)
    pn_len = (first & 0x03) + 1
    pn = bytes(packet[pn_offset + i] ^ mask[1 + i] for i in range(pn_len))
    packet_number = int.from_bytes(pn, "big")
    header = bytes([first]) + packet[1:pn_offset] + pn
    payload = packet[pn_offset + pn_len :]
    nonce = (int.from_bytes(iv, "big") ^ packet_number).to_bytes(12, "big")
    plain = aes_gcm_decrypt(key, nonce, header, payload)
    if plain is None:
        return None
    # CRYPTO frames inside the plaintext. A Chrome Initial splits the
    # ClientHello across packets because the ML-KEM key share is large.
    cursor = 0
    chunks = []
    while cursor < len(plain):
        frame_type = plain[cursor]
        cursor += 1
        if frame_type in (0x00, 0x01):
            continue
        if frame_type == 0x06:
            offset_value, cursor = read_varint(plain, cursor)
            length, cursor = read_varint(plain, cursor)
            chunks.append((offset_value, plain[cursor : cursor + length]))
            cursor += length
            continue
        break
    return chunks or None


def quic_initial_connection_ids(packet: bytes) -> tuple[bytes, bytes] | None:
    """Read both on-wire CIDs from a version-1 client Initial header."""
    if len(packet) < 7 or packet[0] & 0xF0 != 0xC0 or packet[1:5] != b"\x00\x00\x00\x01":
        return None
    dcid_len = packet[5]
    if dcid_len > 20 or 6 + dcid_len >= len(packet):
        return None
    scid_at = 6 + dcid_len
    scid_len = packet[scid_at]
    if scid_len > 20 or scid_at + 1 + scid_len > len(packet):
        return None
    return packet[6:scid_at], packet[scid_at + 1:scid_at + 1 + scid_len]


def encode_initial_datagrams(datagrams: list[bytes]) -> bytes:
    """Encode exact UDP L4 payloads, never claiming they include IP headers."""
    if not 0 < len(datagrams) <= MAX_INITIAL_DATAGRAMS:
        raise ValueError("QUIC Initial evidence count refused")
    if any(not 0 < len(packet) <= MAX_INITIAL_DATAGRAM_BYTES for packet in datagrams):
        raise ValueError("QUIC Initial datagram size refused")
    encoded = b"".join(len(packet).to_bytes(2, "big") + packet for packet in datagrams)
    if len(encoded) > MAX_INITIAL_EVIDENCE_BYTES:
        raise ValueError("QUIC Initial evidence aggregate size refused")
    return encoded


class InitialPayloadCollector:
    """Retain only one loopback QUIC connection's contributing Initial payloads."""

    def __init__(self) -> None:
        self.cids: tuple[bytes, bytes] | None = None
        self.source: tuple[str, int] | None = None
        self.datagrams: list[bytes] = []

    def add(self, packet: bytes, source: tuple[str, int]) -> None:
        cids = quic_initial_connection_ids(packet)
        if cids is None or source[0] != "127.0.0.1" or not 1 <= source[1] <= 65535:
            raise ValueError("QUIC Initial loopback header refused")
        if self.cids is not None and cids != self.cids:
            raise ValueError("QUIC Initial connection changed during capture")
        if self.source is not None and source != self.source:
            raise ValueError("QUIC Initial source tuple changed during capture")
        encoded = encode_initial_datagrams([*self.datagrams, packet])
        if len(encoded) > MAX_INITIAL_EVIDENCE_BYTES:
            raise ValueError("QUIC Initial evidence overflow")
        self.cids = cids
        self.source = source
        self.datagrams.append(packet)


def validate_candidate_l4(tcp_record: bytes, initial_datagrams: list[bytes] | tuple[bytes, ...],
                          quic_tp_raw: bytes) -> tuple[bytes, bytes]:
    """Reparse retained L4 bytes before treating them as field evidence."""
    if not 0 < len(tcp_record) <= MAX_DNS_SNI_RECORD_BYTES:
        raise ValueError("TCP ClientHello L4 payload size refused")
    parse_client_hello(tcp_record)
    encoded = encode_initial_datagrams(list(initial_datagrams))
    cids = None
    chunks: list[tuple[int, bytes]] = []
    for packet in initial_datagrams:
        current = quic_initial_connection_ids(packet)
        if current is None or cids is not None and current != cids:
            raise ValueError("retained QUIC Initial CID mismatch")
        cids = current
        piece = decrypt_quic_initial(packet)
        if not piece:
            raise ValueError("retained QUIC Initial decrypt refused")
        chunks.extend(piece)
    body = assemble_client_hello(chunks)
    if body is None:
        raise ValueError("retained QUIC Initial ClientHello incomplete")
    record = bytes([22, 3, 1]) + len(body).to_bytes(2, "big") + body
    parsed = parse_client_hello(record)
    if parsed.get("transport_raw") != quic_tp_raw:
        raise ValueError("retained QUIC Initial transport parameters mismatch")
    return tcp_record, encoded


def validate_l4_tuple(value: dict) -> dict:
    if (not isinstance(value, dict)
            or set(value) != {"src_ip", "src_port", "dst_ip", "dst_port"}
            or value["src_ip"] != "127.0.0.1" or value["dst_ip"] != "127.0.0.1"
            or not all(isinstance(value[key], int) and 1 <= value[key] <= 65535
                       for key in ("src_port", "dst_port"))):
        raise ValueError("Chrome L4 loopback tuple refused")
    return value.copy()


def validate_process_evidence(rows: list[dict], executable_sha256: str) -> bytes:
    stages = [row.get("stage") for row in rows]
    if stages not in (["tcp", "h2", "quic", "fetch_post", "dns_sni"],
                      ["tcp", "h2", "quic", "quic", "fetch_post", "dns_sni"]):
        raise ValueError("Chrome launched-process stage evidence incomplete")
    expected_keys = {"pid", "starttime_ticks", "exe_dev", "exe_inode", "exe_sha256",
                     "netns_inode", "cgroup", "apparmor_label", "uid", "stage"}
    if any(set(row) != expected_keys for row in rows):
        raise ValueError("Chrome launched-process identity fields missing")
    netns = rows[0]["netns_inode"]
    cgroup = rows[0]["cgroup"]
    uid = rows[0]["uid"]
    if (not isinstance(netns, int) or netns <= 0 or not isinstance(uid, int)
            or not isinstance(cgroup, str) or not cgroup):
        raise ValueError("Chrome launched-process namespace evidence refused")
    identities: set[tuple[int, int]] = set()
    for row in rows:
        pair = (row["pid"], row["starttime_ticks"])
        if (not all(isinstance(value, int) and value > 0 for value in pair)
                or pair in identities or row["netns_inode"] != netns
                or row["cgroup"] != cgroup or row["uid"] != uid
                or row["exe_sha256"] != executable_sha256
                or not isinstance(row["exe_inode"], int) or row["exe_inode"] <= 0
                or not isinstance(row["exe_dev"], int) or row["exe_dev"] <= 0
                or not isinstance(row["apparmor_label"], str)
                or not row["apparmor_label"]):
            raise ValueError("Chrome launched-process identity mismatch")
        identities.add(pair)
    manifest = {"schema": "aegis_chrome_process_evidence_v1", "qualified": False,
                "launches": rows}
    payload = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if len(payload) > 16384:
        raise ValueError("Chrome process evidence size refused")
    return payload


def assemble_client_hello(chunks: list[tuple[int, bytes]]) -> bytes | None:
    occupied: dict[int, int] = {}
    end = 0
    for offset, data in chunks:
        for index, byte in enumerate(data):
            occupied[offset + index] = byte
        end = max(end, offset + len(data))
    if end < 4 or any(index not in occupied for index in range(end)):
        return None
    blob = bytes(occupied[index] for index in range(end))
    if blob[0] != 1:
        return None
    hello_len = int.from_bytes(blob[1:4], "big")
    if len(blob) < 4 + hello_len:
        return None
    return blob[: 4 + hello_len]


def capture_quic(chrome: str, user_dir: str,
                 process_evidence: list[dict] | None = None,
                 executable_pin: tuple | None = None) -> dict | None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.5)
    port = sock.getsockname()[1]
    chunks: list[tuple[int, bytes]] = []
    selected_cids = None
    selected_source = None
    invalid_cid = False
    invalid_source = False
    raw_initials = InitialPayloadCollector()
    evidence_error: ValueError | None = None
    worker_failed = False

    def listen_classified() -> None:
        nonlocal selected_cids, selected_source, invalid_cid, invalid_source, evidence_error
        deadline = time.time() + 18
        while time.time() < deadline and len(chunks) < 32:
            try:
                data, source = sock.recvfrom(65535)
            except socket.timeout:
                if assemble_client_hello(chunks) is not None:
                    return
                continue
            cids = quic_initial_connection_ids(data)
            if cids is None:
                continue
            piece = decrypt_quic_initial(data)
            if piece:
                if selected_cids is None:
                    selected_cids = cids
                    selected_source = source
                elif selected_cids != cids:
                    invalid_cid = True
                    return
                elif selected_source != source:
                    invalid_source = True
                    return
                try:
                    raw_initials.add(data, source)
                except ValueError as exc:
                    evidence_error = exc
                    return
                chunks.extend(piece)
                if assemble_client_hello(chunks) is not None:
                    return

    def listen() -> None:
        nonlocal worker_failed
        try:
            listen_classified()
        except Exception:
            # A broken decoder/socket is not evidence that Chrome sent no
            # QUIC. Latch refusal before any diagnostic or partial result use.
            worker_failed = True

    thread = threading.Thread(target=listen, daemon=True)
    thread.start()
    launch_chrome(chrome, user_dir, f"https://127.0.0.1:{port}/", quic_port=port,
                  process_evidence=process_evidence, executable_pin=executable_pin,
                  evidence_stage="quic")
    thread.join(timeout=20)
    sock.close()
    if thread.is_alive():
        raise RuntimeError("chrome_quic_capture_worker_unfinished")
    if worker_failed:
        raise RuntimeError("chrome_quic_capture_worker_failed")
    if invalid_cid:
        raise RuntimeError("Chrome QUIC Initial connection changed during capture")
    if invalid_source:
        raise RuntimeError("Chrome QUIC Initial source tuple changed during capture")
    if evidence_error is not None:
        raise RuntimeError("Chrome QUIC Initial evidence refused") from evidence_error
    body = assemble_client_hello(chunks)
    if body is None:
        return None
    # Wrap as a TLS record so the TCP parser can reuse the handshake body.
    record = bytes([22, 3, 1]) + len(body).to_bytes(2, "big") + body
    parsed = parse_client_hello(record)
    parsed["grease_extensions"] = any(GREASE(item) for item in parsed["extensions"])
    parsed["initial_source_cid"] = selected_cids[1] if selected_cids is not None else None
    parsed["raw_initial_datagrams"] = tuple(raw_initials.datagrams)
    parsed["raw_initial_tuple"] = {"src_ip": selected_source[0],
                                    "src_port": selected_source[1],
                                    "dst_ip": "127.0.0.1", "dst_port": port}
    return parsed


def quoted_list(values: list[str]) -> str:
    return "[" + ", ".join(f'"{item}"' for item in values) + "]"


def hex_list(values: list[str]) -> str:
    return "[" + ", ".join(f'"{item}"' for item in values) + "]"


def replace_array(text: str, key: str, rendered: str) -> str:
    pattern = re.compile(rf"(?m)^({re.escape(key)}\s*=\s*)\[[^\]]*\]")
    if not pattern.search(text):
        raise RuntimeError(f"profile is missing {key}")
    return pattern.sub(rf"\1{rendered}", text, count=1)


def section_array(text: str, section: str, key: str, rendered: str) -> str:
    """Replace key = [...] inside one [section] block."""
    match = re.search(rf"(?m)^\[{re.escape(section)}\]\s*$", text)
    if not match:
        raise RuntimeError(f"missing [{section}]")
    start = match.end()
    nxt = re.search(r"(?m)^\[", text[start:])
    end = start + nxt.start() if nxt else len(text)
    block = text[start:end]
    updated = replace_array(block, key, rendered)
    return text[:start] + updated + text[end:]


def load_profile_text() -> str:
    return PROFILE.read_text()


def profile_value(text: str, key: str) -> str | None:
    match = re.search(rf'(?m)^{re.escape(key)}\s*=\s*"([^"]*)"', text)
    return match.group(1) if match else None


def measured_version_drift(text: str, measured_version: str) -> bool:
    """A new captured build needs review even if its wire fields are unchanged."""
    return profile_value(text, "measured_chrome") != measured_version


def profile_int(text: str, key: str) -> int | None:
    match = re.search(rf"(?m)^{re.escape(key)}\s*=\s*(\d+)", text)
    return int(match.group(1)) if match else None


def _open_private_capture_directory(directory: Path) -> int:
    """Pin an existing empty 0700 output directory without following its name."""
    if not directory.is_absolute() or ".." in directory.parts:
        raise ValueError("isolated capture directory must be an absolute canonical path")
    before = os.lstat(directory)
    if not stat.S_ISDIR(before.st_mode) or before.st_uid != os.getuid():
        raise ValueError("isolated capture directory must be owned by this user")
    if stat.S_IMODE(before.st_mode) != 0o700:
        raise ValueError("isolated capture directory must have mode 0700")
    resolved = directory.resolve(strict=True)
    if resolved != directory:
        raise ValueError("isolated capture directory must be canonical without symlink parents")
    if resolved.is_relative_to(ROOT.resolve()):
        raise ValueError("isolated capture directory must be outside the source tree")
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(directory, flags)
    try:
        opened = os.fstat(descriptor)
        if (
            (opened.st_dev, opened.st_ino, opened.st_uid, stat.S_IMODE(opened.st_mode))
            != (before.st_dev, before.st_ino, before.st_uid, stat.S_IMODE(before.st_mode))
            or not stat.S_ISDIR(opened.st_mode)
        ):
            raise ValueError("isolated capture directory changed while opening")
        if os.listdir(descriptor):
            raise ValueError("isolated capture directory must be empty")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _write_exclusive_capture_file(directory_fd: int, name: str, payload: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(name, flags, 0o600, dir_fd=directory_fd)
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_uid != os.getuid()
            or stat.S_IMODE(opened.st_mode) != 0o600
            or opened.st_nlink != 1
        ):
            raise ValueError("isolated capture file identity refused")
        with os.fdopen(descriptor, "wb", closefd=False) as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
    finally:
        os.close(descriptor)


def _opaque_bodies_from_record(record: bytes) -> dict[int, bytes]:
    parsed = parse_client_hello(record)
    if parsed["server_name"] != DNS_SNI_HOST:
        raise ValueError("future Chrome DNS-SNI capture hostname mismatch")
    bodies: dict[int, bytes] = {}
    for ident, body in parsed["extension_records"]:
        if ident in bodies:
            raise ValueError("future Chrome TLS extension duplicated")
        bodies[ident] = body
    return bodies


def require_modelled_extensions(records: object, native: frozenset[int],
                                opaque: set[int], label: str) -> dict[int, bytes]:
    if not isinstance(records, list) or not records or opaque & native:
        raise RuntimeError(f"future Chrome {label} TLS extension evidence incomplete")
    observed: dict[int, bytes] = {}
    for row in records:
        if (not isinstance(row, tuple) or len(row) != 2 or
                type(row[0]) is not int or not 0 <= row[0] <= 65535 or
                not isinstance(row[1], bytes)):
            raise RuntimeError(f"future Chrome {label} TLS extension evidence malformed")
        ident, body = row
        if ident in observed:
            raise RuntimeError(f"future Chrome {label} TLS extension duplicated")
        if not GREASE(ident) and ident not in native and ident not in opaque:
            raise RuntimeError(f"future Chrome unmodelled {label} TLS extension")
        observed[ident] = body
    return observed


def _future_evidence_matches_profile(
    profile_text: str, dns_sni_record: bytes, quic_tp_raw: bytes,
) -> None:
    if not 0 < len(dns_sni_record) <= MAX_DNS_SNI_RECORD_BYTES:
        raise ValueError("future Chrome DNS-SNI capture incomplete")
    bodies = _opaque_bodies_from_record(dns_sni_record)
    recipe = complete_quic_recipe(quic_tp_raw)
    profile = tomllib.loads(profile_text)
    opaque = profile["tls"].get("opaque_extensions", [])
    if not opaque:
        raise ValueError("future Chrome opaque TLS capture incomplete")
    for item in opaque:
        ident = int(item["id"], 16)
        if ident not in bodies or bytes.fromhex(item["body"]) != bodies[ident]:
            raise ValueError("future Chrome opaque TLS capture mismatch")
    if profile["quic"]["transport"] != recipe:
        raise ValueError("future Chrome QUIC transport capture mismatch")


def _future_observed_fields_match(profile: dict, tcp: dict, dns: dict, quic: dict) -> None:
    """Bind fields visible in these hellos; retain unmeasured release gates."""
    for label, hello in (("TCP", tcp), ("DNS", dns), ("QUIC", quic)):
        if hello.get("unknown_ciphers") != []:
            raise RuntimeError(f"future Chrome observed {label} unknown cipher refusal")
    fields = (
        ("tls", "tls13_ciphers", "tls13", tcp),
        ("tls", "tls12_ciphers", "tls12", tcp),
        ("tls", "groups", "groups", tcp),
        ("tls", "signature_algorithms", "sigalgs", tcp),
        ("tls", "alpn_h2_http11", "alpn", tcp),
        ("quic", "tls13_ciphers", "tls13", quic),
        ("quic", "groups", "groups", quic),
        ("quic", "signature_algorithms", "sigalgs", quic),
        ("quic", "alpn", "alpn", quic),
    )
    for section, profile_key, observed_key, hello in fields:
        value = hello.get(observed_key)
        if (type(value) is not list or not value or
                profile[section].get(profile_key) != value):
            raise RuntimeError(
                f"future Chrome observed {section} {profile_key} mismatch")
    for key in ("tls13", "tls12", "groups", "sigalgs", "alpn"):
        if dns.get(key) != tcp.get(key):
            raise RuntimeError(f"future Chrome observed TCP/DNS {key} mismatch")

    def extension_presence(hello, ident):
        return any(extension_id == ident
                   for extension_id, _ in hello["extension_records"])

    def compression_algorithms(hello):
        bodies = [body for ident, body in hello["extension_records"] if ident == 27]
        if not bodies:
            return []
        if len(bodies) != 1:
            raise RuntimeError("future Chrome observed cert compression mismatch")
        body = bodies[0]
        names = {1: "zlib", 2: "brotli", 3: "zstd"}
        if (not body or body[0] == 0 or body[0] % 2 or
                len(body) != body[0] + 1):
            raise RuntimeError("future Chrome observed cert compression mismatch")
        values = [int.from_bytes(body[index:index + 2], "big")
                  for index in range(1, len(body), 2)]
        if len(values) != len(set(values)) or any(value not in names for value in values):
            raise RuntimeError("future Chrome observed cert compression mismatch")
        return [names[value] for value in values]

    for section, hellos in (("tls", (tcp, dns)), ("quic", (quic,))):
        for hello in hellos:
            observations = {
                "grease": bool(hello.get("grease")) or (
                    section == "quic" and bool(hello.get("grease_extensions"))),
                "ech_grease": extension_presence(hello, 0xFE0D),
                "ocsp_stapling": extension_presence(hello, 5),
                "signed_cert_timestamps": extension_presence(hello, 18),
                "alps_new_codepoint": extension_presence(hello, 0x44CD),
            }
            for key, observed in observations.items():
                if type(hello.get("grease")) is not bool and key == "grease":
                    raise RuntimeError(f"future Chrome observed {section} grease mismatch")
                if profile[section].get(key) is not observed:
                    raise RuntimeError(f"future Chrome observed {section} {key} mismatch")
            if profile[section].get("cert_compression") != compression_algorithms(hello):
                raise RuntimeError(
                    f"future Chrome observed {section} cert_compression mismatch")

    # A changed common TCP extension order proves permutation is in use.
    # Equal order in two samples cannot prove that the policy is disabled.
    def common_order(hello):
        return [ident for ident, _ in hello["extension_records"]
                if ident != 0 and not GREASE(ident)]
    ip_order, dns_order = common_order(tcp), common_order(dns)
    if (set(ip_order) == set(dns_order) and ip_order != dns_order and
            profile["tls"].get("permute_extensions") is not True):
        raise RuntimeError("future Chrome observed TLS extension permutation mismatch")


def future_profile_from_capture(
    text: str, tcp: dict, dns_sni_record: bytes, quic: dict,
) -> tuple[str, bytes]:
    """Replace inherited fields with this exact browser's private wire bytes."""
    bodies = _opaque_bodies_from_record(dns_sni_record)
    template = tomllib.loads(text)
    opaque = template["tls"].get("opaque_extensions", [])
    if not opaque or not isinstance(quic.get("transport_raw"), bytes):
        raise RuntimeError("future Chrome capture incomplete: own opaque/QUIC bytes missing")
    opaque_ids = {int(item["id"], 16) for item in opaque}
    tcp_records = tcp.get("extension_records")
    tcp_bodies = require_modelled_extensions(
        tcp_records, MODELLED_TCP_EXTENSIONS, opaque_ids, "TCP")
    dns = parse_client_hello(dns_sni_record)
    dns_bodies = require_modelled_extensions(
        dns["extension_records"],
        MODELLED_TCP_EXTENSIONS, opaque_ids, "DNS")
    quic_bodies = require_modelled_extensions(
        quic.get("extension_records"), MODELLED_QUIC_EXTENSIONS,
        opaque_ids, "QUIC")
    _future_observed_fields_match(template, tcp, dns, quic)
    for item in opaque:
        ident = int(item["id"], 16)
        if ident not in bodies or tcp_bodies.get(ident) != bodies[ident]:
            raise RuntimeError("future Chrome capture incomplete: own opaque TLS body missing")
        if dns_bodies.get(ident) != bodies[ident] or quic_bodies.get(ident) != bodies[ident]:
            raise RuntimeError("future Chrome QUIC opaque TLS body mismatch")
    raw_tp = quic["transport_raw"]
    try:
        recipe = complete_quic_recipe(raw_tp)
    except ValueError as exc:
        raise RuntimeError("future Chrome capture incomplete: own QUIC recipe missing") from exc
    basic = parse_quic_transport_parameters(raw_tp)
    if (not isinstance(quic.get("initial_source_cid"), bytes)
            or quic["initial_source_cid"] != quic_initial_source_cid_from_tp(raw_tp)):
        raise RuntimeError("future Chrome capture incomplete: QUIC header/TP source CID disagrees")
    if any(quic.get("transport", {}).get(key) != basic.get(key) for key in (
        "initial_max_data", "initial_max_stream_data", "initial_max_streams_bidi",
        "initial_max_streams_uni", "max_idle_timeout_ms",
    )):
        raise RuntimeError("future Chrome capture incomplete: QUIC evidence disagrees")
    blocks = re.split(r"(?=^\[\[tls\.opaque_extensions\]\])", text, flags=re.MULTILINE)
    changed = 0
    for index, block in enumerate(blocks):
        if not block.startswith("[[tls.opaque_extensions]]"):
            continue
        found = re.search(r'(?m)^id\s*=\s*"(0x[0-9a-fA-F]+)"', block)
        if found is None:
            raise RuntimeError("future Chrome opaque TLS template malformed")
        ident = int(found.group(1), 16)
        blocks[index], count = re.subn(
            r'(?m)^(body\s*=\s*)"[0-9a-fA-F]*"',
            lambda match: match.group(1) + '"' + bodies[ident].hex() + '"',
            block, count=1,
        )
        if count != 1:
            raise RuntimeError("future Chrome opaque TLS template malformed")
        changed += 1
    if changed != len(opaque):
        raise RuntimeError("future Chrome opaque TLS template count changed")
    text = "".join(blocks)
    rendered = []
    for key, value in recipe.items():
        if isinstance(value, bool):
            scalar = "true" if value else "false"
        elif isinstance(value, int):
            scalar = str(value)
        else:
            scalar = json.dumps(value)
        rendered.append(f"{key} = {scalar}")
    text, count = re.subn(
        r"(?ms)^\[quic\.transport\]\s*.*?(?=^\[http2\]|\Z)",
        "[quic.transport]\n" + "\n".join(rendered) + "\n\n", text, count=1,
    )
    if count != 1:
        raise RuntimeError("future Chrome QUIC template section missing")
    _future_evidence_matches_profile(text, dns_sni_record, raw_tp)
    return text, raw_tp


def write_isolated_capture(
    directory: Path,
    profile_text: str,
    preface: bytes,
    measured_version: str,
    host_os: str,
    host_os_release: str,
    template_sha256: str,
    chrome_executable_sha256: str,
    directory_fd: int | None = None,
    dns_sni_record: bytes | None = None,
    quic_tp_raw: bytes | None = None,
    tcp_l4_record: bytes | None = None,
    quic_initial_datagrams: list[bytes] | tuple[bytes, ...] | None = None,
    process_evidence: list[dict] | None = None,
    tcp_l4_tuple: dict | None = None,
    quic_l4_tuple: dict | None = None,
    h2_netlog_raw_r5: bytes | None = None,
    h2_transcript_raw_r5: bytes | None = None,
    h2_stream_id_r5: int | None = None,
    h2_tcp_tuple_r5: dict | None = None,
    h2_netlog_source_id_r5: int | None = None,
) -> None:
    """Write an explicitly unqualified candidate without touching the release profile."""
    if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", measured_version):
        raise ValueError("measured Chrome version must be exact")
    if not re.fullmatch(r"[a-z0-9_-]{1,32}", host_os):
        raise ValueError("host OS label refused")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", host_os_release):
        raise ValueError("host OS release refused")
    if not re.fullmatch(r"[0-9a-f]{64}", template_sha256):
        raise ValueError("source template digest refused")
    source_bytes = PROFILE.read_bytes()
    if hashlib.sha256(source_bytes).hexdigest() != template_sha256:
        raise ValueError("source template changed during capture")
    if not re.fullmatch(r"[0-9a-f]{64}", chrome_executable_sha256):
        raise ValueError("Chrome executable digest refused")
    versions = re.findall(r'(?m)^measured_chrome\s*=\s*"([^"]*)"', profile_text)
    if versions != [measured_version]:
        raise ValueError("candidate profile version does not match measured Chrome version")
    profile_bytes = profile_text.encode("utf-8")
    if not 0 < len(profile_bytes) <= MAX_ISOLATED_PROFILE_BYTES:
        raise ValueError("isolated profile size refused")
    if not 0 < len(preface) <= MAX_ISOLATED_PREFACE_BYTES:
        raise ValueError("isolated H2 preface size refused")
    fixture_bytes = preface.hex().encode("ascii") + b"\n"
    source_version = profile_value(source_bytes.decode("utf-8"), "measured_chrome")
    future = measured_version != source_version
    if future:
        if dns_sni_record is None or quic_tp_raw is None:
            raise ValueError("future Chrome capture incomplete: own DNS-SNI/QUIC bytes missing")
        _future_evidence_matches_profile(profile_text, dns_sni_record, quic_tp_raw)
    field_bytes = None
    if future and host_os.startswith("linux-"):
        if (tcp_l4_record is None or quic_initial_datagrams is None
                or process_evidence is None or quic_tp_raw is None
                or tcp_l4_tuple is None or quic_l4_tuple is None):
            raise ValueError("Linux Chrome field evidence incomplete")
        tcp_bytes, initial_bytes = validate_candidate_l4(
            tcp_l4_record, quic_initial_datagrams, quic_tp_raw)
        process_bytes = validate_process_evidence(process_evidence, chrome_executable_sha256)
        tcp_l4_tuple = validate_l4_tuple(tcp_l4_tuple)
        quic_l4_tuple = validate_l4_tuple(quic_l4_tuple)
        field_bytes = (tcp_bytes, initial_bytes, process_bytes)
    metadata = {
        "schema": "aegis_chrome_capture_candidate_v1",
        "chrome_version": measured_version,
        "host_os": host_os,
        "host_os_release": host_os_release,
        "qualified": False,
        "capture_scope": ["loopback_ip_tcp_clienthello", "h2_fetch_post", "quic_initial"]
        + (["loopback_dns_sni_tcp_clienthello", "quic_initial_transport_parameters_classified"]
           if future else []),
        "not_captured": [
            "completed_h3", "webrtc_dtls_ice_rtp",
            "inherited_unmeasured_chrome_157_fields",
        ] + (["installed_quic_endpoint_wire_parity"] if future else
             ["dns_sni_tcp_clienthello", "inherited_unmeasured_opaque_tls_extension_bodies"]),
        "profile_sha256": hashlib.sha256(profile_bytes).hexdigest(),
        "h2_preface_sha256": hashlib.sha256(fixture_bytes).hexdigest(),
        "template_sha256": template_sha256,
        "chrome_executable_sha256": chrome_executable_sha256,
    }
    if future:
        metadata["dns_sni_clienthello_sha256"] = hashlib.sha256(dns_sni_record).hexdigest()
        metadata["quic_transport_parameters_sha256"] = hashlib.sha256(quic_tp_raw).hexdigest()
        metadata["policy_knobs_inferred_from_wire_presence"] = [
            "apply", "version_information_grease", "grease_quic_bit",
            "retain_active_connection_id_limit", "retain_min_ack_delay",
            "retain_google_initial_rtt", "max_ack_delay_present",
        ]
    if field_bytes is not None:
        tcp_bytes, initial_bytes, process_bytes = field_bytes
        metadata["capture_scope"] += ["tcp_clienthello_l4_payload",
                                      "quic_initial_udp_l4_payloads",
                                      "launched_process_provenance"]
        metadata["not_captured"] += ["independent_loopback_ip_pcap"]
        metadata["tcp_clienthello_l4_sha256"] = hashlib.sha256(tcp_bytes).hexdigest()
        metadata["quic_initial_l4_sha256"] = hashlib.sha256(initial_bytes).hexdigest()
        metadata["process_provenance_sha256"] = hashlib.sha256(process_bytes).hexdigest()
        metadata["tcp_clienthello_l4_tuple"] = tcp_l4_tuple
        metadata["quic_initial_l4_tuple"] = quic_l4_tuple
    r5_enabled = any(value is not None for value in
                     (h2_netlog_raw_r5, h2_transcript_raw_r5,
                      h2_stream_id_r5, h2_tcp_tuple_r5,
                      h2_netlog_source_id_r5))
    if r5_enabled:
        if (field_bytes is None or not isinstance(h2_netlog_raw_r5, bytes)
                or not 0 < len(h2_netlog_raw_r5) <= 8 * 1024 * 1024
                or not isinstance(h2_transcript_raw_r5, bytes)
                or not 0 < len(h2_transcript_raw_r5) <= 64 * 1024
                or type(h2_stream_id_r5) is not int
                or h2_stream_id_r5 <= 0 or h2_stream_id_r5 % 2 != 1
                or h2_tcp_tuple_r5 is None
                or type(h2_netlog_source_id_r5) is not int
                or h2_netlog_source_id_r5 <= 0):
            raise ValueError("private H2 r5 evidence incomplete")
        h2_tcp_tuple_r5 = validate_l4_tuple(h2_tcp_tuple_r5)
        metadata["capture_scope"] += ["h2_private_netlog_r5", "h2_tls_plaintext_r5"]
        metadata["h2_netlog_raw_r5_sha256"] = hashlib.sha256(h2_netlog_raw_r5).hexdigest()
        metadata["h2_transcript_raw_r5_sha256"] = hashlib.sha256(h2_transcript_raw_r5).hexdigest()
        metadata["h2_stream_id_r5"] = h2_stream_id_r5
        metadata["h2_tcp_tuple_r5"] = h2_tcp_tuple_r5
        metadata["h2_netlog_source_id_r5"] = h2_netlog_source_id_r5
    record = (json.dumps(metadata, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if len(record) > 4096:
        raise ValueError("isolated capture metadata size refused")
    owns_descriptor = directory_fd is None
    if directory_fd is None:
        directory_fd = _open_private_capture_directory(directory)
    try:
        if directory.resolve(strict=True) != directory or directory.is_relative_to(ROOT.resolve()):
            raise ValueError("isolated capture directory changed to an unsafe path")
        opened = os.fstat(directory_fd)
        current = os.lstat(directory)
        if (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
            raise ValueError("isolated capture directory name changed before writing")
        if (
            not stat.S_ISDIR(opened.st_mode)
            or opened.st_uid != os.getuid()
            or stat.S_IMODE(opened.st_mode) != 0o700
            or os.listdir(directory_fd)
        ):
            raise ValueError("isolated capture directory changed before writing")
        _write_exclusive_capture_file(directory_fd, "candidate-profile.toml", profile_bytes)
        _write_exclusive_capture_file(directory_fd, "h2-connection-preface.hex", fixture_bytes)
        if future:
            _write_exclusive_capture_file(directory_fd, "dns-sni-clienthello.bin", dns_sni_record)
            _write_exclusive_capture_file(directory_fd, "quic-transport-parameters.bin", quic_tp_raw)
        if field_bytes is not None:
            _write_exclusive_capture_file(directory_fd, "tcp-clienthello-l4.bin", field_bytes[0])
            _write_exclusive_capture_file(directory_fd, "quic-initial-l4.bin", field_bytes[1])
            _write_exclusive_capture_file(directory_fd, "process-provenance.json", field_bytes[2])
        if r5_enabled:
            _write_exclusive_capture_file(directory_fd, "h2-netlog-raw-r5.json", h2_netlog_raw_r5)
            _write_exclusive_capture_file(directory_fd, "h2-client-transcript-r5.bin",
                                          h2_transcript_raw_r5)
        if hashlib.sha256(PROFILE.read_bytes()).hexdigest() != template_sha256:
            raise ValueError("source template changed before completion marker")
        # The final file is a completion marker; partial attempts stay intact.
        _write_exclusive_capture_file(directory_fd, "capture-metadata.json", record)
        os.fsync(directory_fd)
        after = os.lstat(directory)
        opened = os.fstat(directory_fd)
        if (after.st_dev, after.st_ino) != (opened.st_dev, opened.st_ino):
            raise ValueError("isolated capture directory name changed")
    finally:
        if owns_descriptor:
            os.close(directory_fd)


def write_dns_sni_capture(
    directory: Path,
    measured_version: str,
    hostname: str,
    record: bytes,
    chrome_executable_sha256: str,
    directory_fd: int | None = None,
) -> None:
    """Store one bounded DNS-SNI record privately, without release admission."""
    if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", measured_version):
        raise ValueError("measured Chrome version must be exact")
    if hostname != DNS_SNI_HOST or not 0 < len(record) <= MAX_DNS_SNI_RECORD_BYTES:
        raise ValueError("DNS-SNI capture input refused")
    if not re.fullmatch(r"[0-9a-f]{64}", chrome_executable_sha256):
        raise ValueError("Chrome executable digest refused")
    parsed = parse_client_hello(record)
    if parsed["server_name"] != hostname:
        raise ValueError("DNS-SNI capture hostname mismatch")
    metadata = {
        "schema": "aegis_chrome_dns_sni_candidate_v1",
        "chrome_version": measured_version,
        "host_os": {"darwin": "macos", "win32": "windows"}.get(sys.platform, sys.platform)
        + "-" + platform.machine().lower(),
        "host_os_release": platform.mac_ver()[0] if sys.platform == "darwin" else platform.release(),
        "server_name": hostname,
        "clienthello_sha256": hashlib.sha256(record).hexdigest(),
        "chrome_executable_sha256": chrome_executable_sha256,
        "qualified": False,
        "capture_scope": ["loopback_dns_sni_tcp_clienthello"],
        "not_captured": ["completed_h3", "webrtc_dtls_ice_rtp", "installed_wire_acceptance"],
    }
    marker = (json.dumps(metadata, sort_keys=True, separators=(",", ":")) + "\n").encode()
    owns_descriptor = directory_fd is None
    if directory_fd is None:
        directory_fd = _open_private_capture_directory(directory)
    try:
        if directory.resolve(strict=True) != directory or directory.is_relative_to(ROOT.resolve()):
            raise ValueError("DNS-SNI capture directory changed")
        opened = os.fstat(directory_fd)
        current = os.lstat(directory)
        if (
            (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino)
            or opened.st_uid != os.getuid()
            or stat.S_IMODE(opened.st_mode) != 0o700
            or os.listdir(directory_fd)
        ):
            raise ValueError("DNS-SNI capture directory identity refused")
        _write_exclusive_capture_file(directory_fd, "dns-sni-clienthello.bin", record)
        # Written last so a partial attempt is never a completed candidate.
        _write_exclusive_capture_file(directory_fd, "dns-sni-metadata.json", marker)
        os.fsync(directory_fd)
        after = os.lstat(directory)
        opened = os.fstat(directory_fd)
        if (after.st_dev, after.st_ino) != (opened.st_dev, opened.st_ino):
            raise ValueError("DNS-SNI capture directory changed after writing")
    finally:
        if owns_descriptor:
            os.close(directory_fd)


def require_linux_loopback_only_network() -> None:
    """A private Linux candidate must have no interface that can reach a peer.

    Chrome can start background update traffic despite its background-networking
    switch. A fresh network namespace with only `lo` makes that traffic unable
    to leave the host while keeping the local reference listeners usable.
    """
    try:
        interfaces = socket.if_nameindex()
    except OSError as exc:
        raise RuntimeError("Linux candidate requires a loopback-only network") from exc
    if len(interfaces) != 1 or interfaces[0][0] <= 0 or interfaces[0][1] != "lo":
        raise RuntimeError("Linux candidate requires a loopback-only network")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="update the profile when it drifted")
    parser.add_argument("--chrome", default=None, help="Chrome binary to measure")
    parser.add_argument("--require-chrome", action="store_true")
    parser.add_argument("--h2-wire-r5", action="store_true",
                        help="retain bounded private raw H2 evidence in a fresh Linux field candidate")
    parser.add_argument(
        "--dns-sni-only", action="store_true",
        help="capture one private, unqualified loopback DNS-SNI ClientHello",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        help="write an unqualified candidate to an existing empty private directory outside Git",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="check the QUIC transport parser and exit",
    )
    args = parser.parse_args()
    if args.h2_wire_r5 and (args.output_dir is None or not args.require_chrome
                           or not args.chrome or not args.write
                           or platform.system() != "Linux" or args.dns_sni_only
                           or args.self_test):
        parser.error("--h2-wire-r5 requires Linux --chrome --output-dir --require-chrome --write")
    if args.dns_sni_only:
        if (
            args.output_dir is None or not args.require_chrome or not args.chrome
            or args.write or args.self_test
        ):
            parser.error("--dns-sni-only requires --chrome, --output-dir and --require-chrome without --write")
    elif args.output_dir is not None:
        if not args.write or not args.require_chrome or args.self_test:
            parser.error("--output-dir requires --write and --require-chrome without --self-test")
    if args.self_test:
        self_test_quic_transport()
        print("OK: quic transport parser")
        return 0
    if args.output_dir is not None and platform.system() == "Linux":
        require_linux_loopback_only_network()
    # Keep the destination pinned throughout browser capture. The writer checks
    # that the same directory is still named by --output-dir before any output.
    directory_fd = _open_private_capture_directory(args.output_dir) if args.output_dir else None
    try:
        if args.dns_sni_only:
            return _dns_sni_main(args, directory_fd)
        return _capture_main(args, directory_fd)
    finally:
        if directory_fd is not None:
            os.close(directory_fd)


def _dns_sni_main(args: argparse.Namespace, directory_fd: int | None) -> int:
    if not Path(args.chrome).is_file() or not os.access(args.chrome, os.X_OK):
        raise RuntimeError("explicit Chrome for Testing binary is unavailable")
    binary = find_chrome(args.chrome)
    linux_cft_layout = (
        platform.system() == "Linux"
        and platform.machine().lower() in ("x86_64", "amd64")
        and Path(binary).name == "chrome"
        and Path(binary).parent.name == "chrome-linux64"
    )
    if binary != args.chrome or not (
        Path(binary).name == "Google Chrome for Testing" or linux_cft_layout
    ):
        raise RuntimeError("explicit Chrome for Testing binary is required")
    executable_pin = chrome_executable_pin(binary)
    version = chrome_version(binary)
    with tempfile.TemporaryDirectory(prefix="aegis-chrome-dns-sni-") as user_dir:
        record = capture_dns_sni_hello(binary, user_dir + "/dns-sni")
    require_same_chrome_executable(binary, executable_pin)
    if platform.system() == "Linux":
        require_linux_loopback_only_network()
    write_dns_sni_capture(
        args.output_dir, version, DNS_SNI_HOST, record, executable_pin[0], directory_fd
    )
    print(f"wrote unqualified local DNS-SNI reference for Chrome {version}")
    return 0


def _capture_main(args: argparse.Namespace, directory_fd: int | None) -> int:
    binary = find_chrome(args.chrome)
    if not binary:
        print("SKIP: Chrome is not installed")
        return 1 if args.require_chrome else 0
    executable_pin = chrome_executable_pin(binary) if args.output_dir is not None else None
    version = chrome_version(binary)
    major = version.split(".", 1)[0]
    template_bytes = PROFILE.read_bytes()
    source_version = profile_value(template_bytes.decode("utf-8"), "measured_chrome")
    future = version != source_version
    collect_field = bool(args.output_dir is not None and future and sys.platform == "linux")
    process_evidence: list[dict] | None = [] if collect_field else None
    tcp_l4_records: list[bytes] | None = [] if collect_field else None
    tcp_l4_tuples: list[dict] | None = [] if collect_field else None
    if future and args.write and args.output_dir is None:
        raise RuntimeError("future Chrome cannot overwrite the release profile")
    print(f"chrome {version} at {binary}")
    with tempfile.TemporaryDirectory(prefix="aegis-chrome-profile-") as user_dir:
        tcp = capture_tcp_hello(binary, user_dir + "/tcp", tcp_l4_records,
                                process_evidence, executable_pin, tcp_l4_tuples)
        try:
            h2 = capture_h2(binary, user_dir + "/h2", process_evidence, executable_pin)
        except RuntimeError as exc:
            print(f"h2 local preface not observed ({exc})")
            h2 = {
                "alpn": None,
                "preview": b"",
                "settings": [],
                "window_increment": None,
                "headers_priority": None,
                "frame_types": [],
            }
        quic = capture_quic(binary, user_dir + "/quic", process_evidence, executable_pin)
        if quic is not None and not quic.get("transport"):
            print("quic transport parameters missed; measuring again")
            again = capture_quic(binary, user_dir + "/quic-repeat",
                                 process_evidence, executable_pin)
            if again is not None and again.get("transport"):
                quic = again
        fetch_post = capture_fetch_post(binary, user_dir + "/fetch",
                                        process_evidence, executable_pin,
                                        retain_h2_r5=args.h2_wire_r5)
        dns_sni_record = (
            capture_dns_sni_hello(binary, user_dir + "/dns-sni",
                                  process_evidence, executable_pin)
            if future and args.output_dir is not None else None
        )
    print("tcp ciphers", tcp["tls13"], tcp["tls12"])
    print("tcp groups", tcp["groups"])
    print("tcp sigalgs", " ".join(tcp["sigalgs"]))
    print("tcp alpn", tcp["alpn"], "grease", tcp["grease"])
    print(
        "h2 settings",
        [(SETTING_NAMES.get(i, i), v) for i, v in h2["settings"]],
        "window",
        h2["window_increment"],
        "priority",
        h2["headers_priority"],
        "alpn",
        h2["alpn"],
        "preview",
        h2.get("preview"),
    )
    if fetch_post is not None:
        print(
            "fetch POST headers",
            fetch_post["ordinary"],
            "weight",
            fetch_post["weight"],
            "exclusive",
            fetch_post["exclusive"],
            "dependency",
            fetch_post["dependency"],
        )
    if quic is not None and (not quic["sigalgs"] or quic["alpn"] != ["h3"]):
        print("quic capture incomplete", "alpn", quic["alpn"], "sigalgs", quic["sigalgs"])
        quic = None
    if quic is None:
        print("quic capture missed")
    else:
        print("quic groups", quic["groups"])
        print("quic sigalgs", " ".join(quic["sigalgs"]))
        print("quic grease", quic["grease"], "ext grease", quic["grease_extensions"])
        print("quic alpn", quic["alpn"])
        print("quic transport", quic.get("transport") or {})
    if args.output_dir is not None:
        # Keep the exact bytes loaded before browser launch bound to output.
        text = template_bytes.decode("utf-8")
    else:
        text = load_profile_text()
    drift = []
    pinned_major = str(profile_int(text, "major") or "")
    if pinned_major != major:
        drift.append(f"user-agent major {pinned_major} -> {major}")
    if measured_version_drift(text, version):
        drift.append(f"measured Chrome build {profile_value(text, 'measured_chrome')} -> {version}")
    # Compare the TLS lists currently in the file by their rendered form.
    def current_array(section: str, key: str) -> str:
        match = re.search(rf"(?ms)^\[{section}\].*?^{key}\s*=\s*(\[[^\]]*\])", text)
        return re.sub(r"\s+", "", match.group(1)) if match else ""

    wanted_tls13 = quoted_list(tcp["tls13"])
    wanted_tls12 = quoted_list(tcp["tls12"])
    wanted_groups = quoted_list(tcp["groups"])
    wanted_sigs = hex_list(tcp["sigalgs"])
    if current_array("tls", "tls13_ciphers") != re.sub(r"\s+", "", wanted_tls13):
        drift.append("tcp tls1.3 ciphers")
    if current_array("tls", "tls12_ciphers") != re.sub(r"\s+", "", wanted_tls12):
        drift.append("tcp tls1.2 ciphers")
    if current_array("tls", "groups") != re.sub(r"\s+", "", wanted_groups):
        drift.append("tcp groups")
    if current_array("tls", "signature_algorithms") != re.sub(r"\s+", "", wanted_sigs):
        drift.append("tcp signature algorithms")
    window = h2["window_increment"]
    if window is not None and profile_int(text, "connection_window_increment") != window:
        drift.append(f"http2 window {profile_int(text, 'connection_window_increment')} -> {window}")
    if h2["settings"]:
        current_settings = re.findall(
            r"(?ms)^\[\[http2\.settings\]\]\s*^id\s*=\s*(\d+)\s*^value\s*=\s*(\d+)",
            text,
        )
        wanted_settings = [(str(sid), str(value)) for sid, value in h2["settings"]]
        if current_settings != wanted_settings:
            drift.append(f"http2 settings {current_settings} -> {wanted_settings}")
    wire_weight = None
    if fetch_post is not None:
        wanted_headers = quoted_list(fetch_post["ordinary"])
        if current_array("http2", "header_order") != re.sub(r"\s+", "", wanted_headers):
            drift.append("http2 ordinary header order")
        netlog_weight = fetch_post["weight"]
        if not isinstance(netlog_weight, int) or not 1 <= netlog_weight <= 256:
            raise RuntimeError(f"fetch POST netlog weight {netlog_weight} is not 1..256")
        wire_weight = netlog_weight - 1
        if profile_int(text, "weight") != wire_weight:
            drift.append(
                f"http2 headers priority weight {profile_int(text, 'weight')} -> {wire_weight}"
            )
        if fetch_post["exclusive"] is not True or fetch_post["dependency"] != 0:
            drift.append(
                f"http2 headers priority exclusive={fetch_post['exclusive']} dependency={fetch_post['dependency']}"
            )
    if quic is not None and quic["sigalgs"]:
        qgroups = quoted_list(quic["groups"])
        qsigs = hex_list(quic["sigalgs"])
        if current_array("quic", "groups") != re.sub(r"\s+", "", qgroups):
            drift.append("quic groups")
        if current_array("quic", "signature_algorithms") != re.sub(r"\s+", "", qsigs):
            drift.append("quic signature algorithms")
        for key in (
            "initial_max_data",
            "initial_max_stream_data",
            "initial_max_streams_bidi",
            "initial_max_streams_uni",
            "max_idle_timeout_ms",
        ):
            measured = (quic.get("transport") or {}).get(key)
            pinned = profile_int(text, key)
            if measured is not None and measured != pinned:
                drift.append(f"quic {key} {pinned} -> {measured}")
    # Missing observations are neither a match nor measured drift. In
    # particular, a weekly read-only run must not turn a missed QUIC capture
    # or H2/POST failure into a green report. Keep candidate custody/field
    # validation below separate; this does not qualify any browser identity.
    if args.output_dir is None and (
        h2.get("alpn") != "h2"
        or not h2["settings"]
        or type(window) is not int
        or fetch_post is None
        or quic is None
        or not quic.get("transport")
        or any(type(quic.get("transport", {}).get(key)) is not int for key in (
            "initial_max_data", "initial_max_stream_data", "initial_max_streams_bidi",
            "initial_max_streams_uni", "max_idle_timeout_ms",
        ))
    ):
        raise RuntimeError("Chrome capture incomplete: TCP/H2/QUIC/POST observations required")
    if not drift and args.output_dir is None:
        print("OK: profile matches this Chrome")
        return 0
    if drift:
        print("DRIFT:")
        for item in drift:
            print(" -", item)
    else:
        print("MATCH: writing a separate unqualified capture candidate")
    if not args.write:
        return 2
    if args.output_dir is not None and (
        not h2["settings"]
        or not isinstance(window, int)
        or quic is None
        or not quic.get("transport")
        or fetch_post is None
    ):
        raise RuntimeError("isolated capture is incomplete; no candidate was written")
    today = time.strftime("%Y-%m-%d")
    text = re.sub(r'(?m)^measured_chrome\s*=\s*"[^"]*"', f'measured_chrome = "{version}"', text, count=1)
    text = re.sub(r'(?m)^measured_on\s*=\s*"[^"]*"', f'measured_on = "{today}"', text, count=1)
    text = re.sub(r"(?m)^major\s*=\s*\d+", f"major = {major}", text, count=1)
    text = re.sub(r"Chrome/\d+\.0\.0\.0", f"Chrome/{major}.0.0.0", text)
    text = section_array(text, "tls", "tls13_ciphers", wanted_tls13)
    text = section_array(text, "tls", "tls12_ciphers", wanted_tls12)
    text = section_array(text, "tls", "groups", wanted_groups)
    text = section_array(text, "tls", "signature_algorithms", wanted_sigs)
    if window is not None:
        text = re.sub(
            r"(?m)^(connection_window_increment\s*=\s*)\d+",
            rf"\g<1>{window}",
            text,
            count=1,
        )
    if fetch_post is not None:
        text = section_array(text, "http2", "header_order", quoted_list(fetch_post["ordinary"]))
        text = re.sub(
            r"(?m)^(weight\s*=\s*)\d+",
            rf"\g<1>{wire_weight}",
            text,
            count=1,
        )
    if quic is not None:
        for key in (
            "initial_max_data",
            "initial_max_stream_data",
            "initial_max_streams_bidi",
            "initial_max_streams_uni",
            "max_idle_timeout_ms",
        ):
            measured = (quic.get("transport") or {}).get(key)
            if isinstance(measured, int):
                text = re.sub(
                    rf"(?m)^({key}\s*=\s*)\d+",
                    rf"\g<1>{measured}",
                    text,
                    count=1,
                )
        text = section_array(text, "quic", "groups", quoted_list(quic["groups"]))
        text = section_array(text, "quic", "signature_algorithms", hex_list(quic["sigalgs"]))
        text = section_array(text, "quic", "tls13_ciphers", quoted_list(quic["tls13"]))
        grease = "true" if quic["grease"] or quic["grease_extensions"] else "false"
        # Only the cipher/extension/group GREASE bit. ECH grease is separate.
        text = re.sub(
            r"(?ms)(\[quic\][^\[]*?^grease\s*=\s*)(true|false)",
            rf"\g<1>{grease}",
            text,
            count=1,
        )
    # HTTP/2 settings: rewrite the [[http2.settings]] tables when the list changed.
    if h2["settings"]:
        block = "\n".join(
            f"[[http2.settings]]\nid = {sid}\nvalue = {value}\n" for sid, value in h2["settings"]
        )
        text = re.sub(r"(?ms)^\[\[http2\.settings\]\].*\Z", block, text, count=1)
    if args.output_dir is not None:
        assert executable_pin is not None
        require_same_chrome_executable(binary, executable_pin)
        if platform.system() == "Linux":
            require_linux_loopback_only_network()
        quic_tp_raw = None
        if future:
            assert quic is not None
            text, quic_tp_raw = future_profile_from_capture(
                text, tcp, dns_sni_record, quic,
            )
        preface = h2_preface(h2["settings"], window)
        host_system = {"darwin": "macos", "win32": "windows"}.get(sys.platform, sys.platform)
        host_os = f"{host_system}-{platform.machine().lower()}"
        host_os_release = (platform.mac_ver()[0] if sys.platform == "darwin" else platform.release())
        write_isolated_capture(
            args.output_dir, text, preface, version, host_os, host_os_release,
            hashlib.sha256(template_bytes).hexdigest(), executable_pin[0], directory_fd,
            dns_sni_record, quic_tp_raw,
            tcp_l4_records[0] if tcp_l4_records and len(tcp_l4_records) == 1 else None,
            quic.get("raw_initial_datagrams") if quic is not None else None,
            process_evidence,
            tcp_l4_tuples[0] if tcp_l4_tuples and len(tcp_l4_tuples) == 1 else None,
            quic.get("raw_initial_tuple") if quic is not None else None,
            fetch_post.get("netlog_raw_r5") if fetch_post is not None else None,
            fetch_post.get("transcript_raw_r5") if fetch_post is not None else None,
            fetch_post.get("stream_id") if args.h2_wire_r5 and fetch_post is not None else None,
            fetch_post.get("accepted_tuple_r5") if args.h2_wire_r5 and fetch_post is not None else None,
            fetch_post.get("netlog_source_id_r5") if args.h2_wire_r5 and fetch_post is not None else None,
        )
        print("wrote unqualified isolated Chrome capture candidate")
    else:
        PROFILE.write_text(text)
        if h2["settings"]:
            preface = h2_preface(h2["settings"], window or 0)
            PREFACE_FIXTURE.write_text(preface.hex() + "\n")
        print(f"wrote {PROFILE.relative_to(ROOT)}")
    return 2


def h2_preface(settings: list[tuple[int, int]], window: int) -> bytes:
    def frame(kind: int, payload: bytes) -> bytes:
        return len(payload).to_bytes(3, "big") + bytes([kind, 0]) + (0).to_bytes(4, "big") + payload

    payload = b"".join(sid.to_bytes(2, "big") + value.to_bytes(4, "big") for sid, value in settings)
    out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, payload)
    if window:
        out += frame(8, window.to_bytes(4, "big"))
    return out


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
