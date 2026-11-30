#!/usr/bin/env python3
"""Offline policy-recovery ordering contract; no systemd or network required."""
import configparser
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1] / "packaging/systemd"
NAMES = (
    "aegis-enrollment-authority.service",
    "aegis-enrollment-policy-stage.service",
    "aegis-enrollment-policy-publish.service",
    "aegis-device-policy-sync.service",
    "aegis-device-policy-health.service",
)
units = {}
for name in NAMES:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.read_string((ROOT / name).read_text())
    units[name] = parser

# Recovery/refresh is an offline producer, not a request to a live authority or
# relay. Do not introduce the tempting authority -> stage -> relay boot cycle.
for name in NAMES:
    unit = units[name]["Unit"]
    for key in ("Requires", "Wants", "BindsTo", "After", "Before"):
        for target in unit.get(key, "").split():
            assert target not in NAMES, (name, key, target)
            if target.startswith("aegis-server"):
                assert (name, key, target) == (
                    "aegis-device-policy-health.service", "After", "aegis-server.service"
                ), (name, key, target)

stage = units["aegis-enrollment-policy-stage.service"]
assert stage["Unit"]["OnSuccess"] == "aegis-enrollment-policy-publish.service"
assert stage["Service"]["User"] == "aegis-enrollment"
assert "authority-refresh-export" in stage["Service"]["ExecStart"]
assert "--ttl-secs 900" in stage["Service"]["ExecStart"]
assert "publish-staged" in units["aegis-enrollment-policy-publish.service"]["Service"]["ExecStart"]
assert "device-policy sync" in units["aegis-device-policy-sync.service"]["Service"]["ExecStart"]
print("PASS: offline refresh -> publish; independent producers, health after relay, no boot dependency cycle")
