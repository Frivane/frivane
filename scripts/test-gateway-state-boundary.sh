#!/usr/bin/env bash
# Real metadata CLI + real gateway parser; no networking or root services.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
python3 -I -B - "$ROOT" <<'PY'
import importlib.util
import sys
import tempfile
from pathlib import Path
from unittest import mock

root = Path(sys.argv[1])
path = root / "scripts/lib/aegis_gateway_control.py"
spec = importlib.util.spec_from_file_location("aegis_gateway_control", path)
gw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gw)

def files(directory, localnet, rp):
    directory.mkdir(parents=True, exist_ok=True)
    local = directory / "route_localnet"
    filt = directory / "rp_filter"
    local.write_text(localnet)
    filt.write_text(rp)
    return {"eth0.route_localnet": local, "eth0.rp_filter": filt}

def cfg():
    return {"lan": [{"interface": "eth0"}], "status": "closed"}

with tempfile.TemporaryDirectory(prefix="aegis-gateway-state-") as temp:
    root_dir = Path(temp)
    state = root_dir / "state.json"
    legal = files(root_dir / "legal", "0\n", "1\n")
    calls = []
    with mock.patch.object(gw, "sysctl_paths", return_value=legal), \
         mock.patch.object(gw, "route_readback", return_value=("", "")), \
         mock.patch.object(gw, "run", side_effect=lambda *args: calls.append(args)):
        gw.prepare_route(cfg(), state)
    assert legal["eth0.route_localnet"].read_text() == "1\n"
    assert legal["eth0.rp_filter"].read_text() == "2\n"
    assert calls, "legal baseline did not reach route installation"
    saved = gw.json.loads(state.read_text())["sysctl_baseline"]
    assert saved == {"eth0.route_localnet": "0", "eth0.rp_filter": "1"}

    bad = files(root_dir / "bad", "9\n", "1\n")
    with mock.patch.object(gw, "sysctl_paths", return_value=bad), \
         mock.patch.object(gw, "route_readback", return_value=("", "")), \
         mock.patch.object(gw, "run", side_effect=AssertionError("ip ran")):
        try:
            gw.prepare_route(cfg(), root_dir / "bad-state.json")
        except gw.Refused as error:
            assert "unexpected forwarding sysctl baseline" in str(error), error
        else:
            raise SystemExit("illegal sysctl baseline accepted")

    incomplete = cfg()
    incomplete["sysctl_baseline"] = {"eth0.route_localnet": "0"}
    with mock.patch.object(gw, "sysctl_paths", return_value=legal), \
         mock.patch.object(gw, "route_readback", return_value=("", "")):
        try:
            gw.restore_route(incomplete)
        except gw.Refused as error:
            assert "journal incomplete" in str(error), error
        else:
            raise SystemExit("incomplete sysctl journal accepted")

    foreign = files(root_dir / "foreign", "0\n", "0\n")
    drifted = cfg()
    drifted["sysctl_baseline"] = {"eth0.route_localnet": "0", "eth0.rp_filter": "1"}
    with mock.patch.object(gw, "sysctl_paths", return_value=foreign), \
         mock.patch.object(gw, "route_readback", return_value=("", "")):
        try:
            gw.restore_route(drifted)
        except gw.Refused as error:
            assert "foreign sysctl change" in str(error), error
        else:
            raise SystemExit("foreign sysctl change accepted")

    link = root_dir / "link"
    link.symlink_to(legal["eth0.rp_filter"])
    linked = {"eth0.route_localnet": legal["eth0.route_localnet"], "eth0.rp_filter": link}
    with mock.patch.object(gw, "sysctl_paths", return_value=linked), \
         mock.patch.object(gw, "route_readback", return_value=("", "")):
        try:
            gw.prepare_route(cfg(), root_dir / "link-state.json")
        except gw.Refused as error:
            assert "symlink" in str(error), error
        else:
            raise SystemExit("symlink sysctl path accepted")

print("PASS: gateway restore requires trusted bounded state, exact keys/interface, legal values")
PY
