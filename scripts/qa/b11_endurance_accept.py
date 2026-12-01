#!/usr/bin/env python3
"""Mechanical B-11 24-hour evidence gate; never an owner acceptance decision."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys


def _load_gate():
    path = Path(__file__).with_name("b11_package_gate.py")
    spec = importlib.util.spec_from_file_location("b11_package_gate", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GATE = _load_gate()


DAY_NS = 86_400_000_000_000
HEX64 = re.compile(r"[0-9a-f]{64}\Z")


def require(ok: bool, reason: str) -> None:
    if not ok:
        raise ValueError(reason)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path: Path, limit: int = 1 << 20) -> dict:
    with path.open("rb") as source:
        raw = source.read(limit + 1)
    require(0 < len(raw) <= limit, "JSON receipt bound")
    value = json.loads(raw)
    require(type(value) is dict, "JSON receipt object required")
    return value


def validate_identity(identity: dict) -> None:
    keys = {"schema", "source_commit", "release_manifest_sha256",
            "client_artifact_sha256", "operator_artifact_sha256",
            "installed_executable_sha256", "installed_config_sha256",
            "platform", "features", "target_networks",
            "observer_capture_filter"}
    require(set(identity) == keys and
            identity["schema"] == "aegis_b11_candidate_identity_v1" and
            type(identity["source_commit"]) is str and
            re.fullmatch(r"[0-9a-f]{40}", identity["source_commit"]) is not None and
            all(type(identity[key]) is str and HEX64.fullmatch(identity[key])
                for key in keys if key.endswith("_sha256")) and
            type(identity["platform"]) is str and
            identity["platform"].startswith("linux-") and
            type(identity["features"]) is list and
            bool(identity["features"]) and
            all(type(feature) is str and feature for feature in identity["features"]) and
            type(identity["target_networks"]) is list and
            bool(identity["target_networks"]) and
            all(type(network) is str and network for network in identity["target_networks"]) and
            type(identity["observer_capture_filter"]) is str and
            bool(identity["observer_capture_filter"]),
            "candidate identity incomplete")


def rows(path: Path, expected_sha: str):
    require(sha256_file(path) == expected_sha, "raw sample SHA mismatch")
    with path.open("r", encoding="ascii") as source:
        for line in source:
            require(0 < len(line) <= 8192, "raw sample line bound")
            value = json.loads(line)
            require(type(value) is dict and
                    type(value.get("monotonic_ns")) is int,
                    "raw sample shape")
            yield value


def validate(args: argparse.Namespace) -> dict:
    identity = read_json(args.identity, 16384)
    validate_identity(identity)
    admission = GATE.bind_linux(read_json(args.package_admission, 16384), identity)
    identity_sha = sha256_file(args.identity)
    soak = read_json(args.soak)
    observer = read_json(args.observer)
    post = read_json(args.post_stop)
    require(all(value.get("identity_file_sha256") == identity_sha
                for value in (soak, observer, post)), "candidate identity chain changed")
    require(soak.get("artifact") == "linux-operator-mode-soak-live" and
            soak.get("schema_version") == 2 and
            soak.get("duration_seconds", 0) >= 86400 and
            soak.get("watch_pid_start_ticks") is not None and
            soak.get("watch_executable_sha256") == identity["installed_executable_sha256"] and
            soak.get("installed_config_sha256") == identity["installed_config_sha256"] and
            soak.get("watch_unit") is not None,
            "soak source, installed image or duration missing")
    start, end = soak.get("monotonic_start_ns"), soak.get("monotonic_end_ns")
    require(type(start) is int and type(end) is int and end - start >= DAY_NS,
            "soak monotonic interval under 24 hours")
    results = soak.get("results", {})
    require(type(results) is dict and
            results.get("requests_total", 0) > 0 and
            results.get("requests_total") == results.get("requests_ok", 0) +
            results.get("requests_fail", 0) and
            results.get("success_rate", 0) >= 0.95 and
            results.get("systemd_restarts_delta") == 0 and
            results.get("process_crashed") is False and
            results.get("identity_changed") is False and
            re.fullmatch(r"[23][0-9][0-9]", str(results.get("connectivity_at_end_http"))) is not None,
            "soak traffic or process threshold failed")
    profile = soak.get("live_profile")
    require(profile in ("full-wide-tun", "wide-redirect-safe") and
            type(results.get("live_tun_routes")) is int and
            type(results.get("live_tun_ifaces")) is int,
            "soak live profile missing")
    if profile == "full-wide-tun":
        require(results["live_tun_routes"] >= 1 and
                results["live_tun_ifaces"] == 1,
                "live FullTun route or interface missing")
    else:
        require(results["live_tun_routes"] == results["live_tun_ifaces"] == 0,
                "Redirect had a TUN route or interface")
    previous = None
    first_tick = None
    request_count = 0
    success_count = 0
    for row in rows(args.soak_raw, soak.get("raw_samples_sha256")):
        tick = row["monotonic_ns"]
        require(start <= tick <= end and (previous is None or
                previous < tick <= previous + 30_000_000_000),
                "soak raw monotonic gap or order")
        previous = tick
        if first_tick is None:
            first_tick = tick
        request_count += 1
        success_count += bool(re.fullmatch(r"[23][0-9][0-9]",
                                           str(row.get("http_code"))))
    require(request_count == results["requests_total"] and
            success_count == results["requests_ok"] and
            previous is not None and end - previous <= 30_000_000_000,
            "soak raw samples differ from summary")
    require(first_tick is not None and first_tick - start <= 30_000_000_000,
            "soak started without a raw request sample")
    require(observer.get("schema") == "aegis_b11_independent_observer_v1" and
            observer.get("scope") == "separate_same_host_netns_and_cgroup_header_capture" and
            observer.get("complete") is True and
            observer.get("packet_count", 0) > 0 and
            observer.get("worker_pid") == soak["watch_pid"] and
            observer.get("worker_pid_start_ticks") == soak["watch_pid_start_ticks"] and
            observer.get("observer_netns_ino") != observer.get("worker_netns_ino") and
            observer.get("observer_cgroup") != observer.get("worker_cgroup"),
            "independent observer identity or capture missing")
    require(observer.get("capture_filter") == identity["observer_capture_filter"],
            "independent capture filter changed")
    observer_start = observer.get("monotonic_start_ns")
    observer_end = observer.get("monotonic_end_ns")
    require(type(observer_start) is int and type(observer_end) is int and
            observer_start <= start and observer_end >= end and
            observer_end - observer_start >= DAY_NS,
            "independent observer did not cover entire soak")
    interval = observer.get("sample_interval_seconds")
    require(type(interval) is int and 1 <= interval <= 30,
            "observer heartbeat interval invalid")
    heartbeats = []
    packets = 0
    packet_ticks = []
    last_tick = None
    for row in rows(args.observer_raw, observer.get("raw_sha256")):
        tick = row["monotonic_ns"]
        require(observer_start <= tick <= observer_end and
                (last_tick is None or tick >= last_tick),
                "observer raw monotonic order")
        last_tick = tick
        if row.get("kind") == "heartbeat":
            heartbeats.append(tick)
        elif row.get("kind") == "packet_header":
            require(type(row.get("header")) is str and row["header"],
                    "observer packet header missing")
            packets += 1
            packet_ticks.append(tick)
        else:
            require(False, "observer raw kind invalid")
    allowance = (interval + 5) * 1_000_000_000
    require(packets == observer["packet_count"] and
            len(heartbeats) == observer.get("heartbeat_count") and
            heartbeats and heartbeats[0] - observer_start <= allowance and
            observer_end - heartbeats[-1] <= allowance and
            all(b - a <= allowance for a, b in zip(heartbeats, heartbeats[1:])),
            "independent capture or heartbeat gap")
    require(packet_ticks and packet_ticks[0] - start <= 300_000_000_000 and
            end - packet_ticks[-1] <= 300_000_000_000 and
            all(b - a <= 300_000_000_000 for a, b in
                zip(packet_ticks, packet_ticks[1:])),
            "independent capture had a five-minute blind interval")
    require(post.get("schema") == "aegis_b11_post_stop_v1" and
            post.get("unit") == soak["watch_unit"] and
            post.get("clean") is True and
            type(post.get("monotonic_ns")) is int and
            post["monotonic_ns"] > end and
            all(post.get(key) == 0 for key in
                ("tun_link_count", "tun_route_count",
                 "numeric_capture_grant_count", "name_capture_grant_count")) and
            post.get("capture_receipt_present") is False and
            post.get("main_receipt_present") is False,
            "post-Stop cleanup incomplete")
    return {"schema": "aegis_b11_mechanical_review_v1",
            "mechanical_checks_passed": True, "owner_acceptance": False,
            "source_commit": identity["source_commit"],
            "identity_file_sha256": identity_sha,
            "soak_sha256": sha256_file(args.soak),
            "observer_sha256": sha256_file(args.observer),
            "post_stop_sha256": sha256_file(args.post_stop),
            "soak_duration_ns": end - start,
            "observer_duration_ns": observer_end - observer_start,
            "requests": request_count, "observed_packet_headers": packets,
            "package_family": admission["family"],
            "package_revision": admission["package_revision"],
            "package_sha256": admission["package_sha256"]}


def main() -> int:
    parser = argparse.ArgumentParser()
    for name in ("identity", "soak", "soak-raw", "observer", "observer-raw",
                 "post-stop", "package-admission", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    result = validate(args)
    fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as out:
        json.dump(result, out, sort_keys=True, separators=(",", ":"))
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())
    return 0


if __name__ == "__main__":
    sys.exit(main())
