#!/usr/bin/env bash
# A failed gateway state write must not change sysctl or install a route.
# The old shell setup_ap() writer is gone; this drives the controller that
# writes the journal before either mutation.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
if grep -q '^setup_ap() {$' "$ROOT/scripts/aegis-rpi-gateway.sh"; then
    echo 'FAIL: setup_ap returned; extract that function instead of the controller' >&2
    exit 1
fi
python3 -I -B - "$ROOT" <<'PY'
import importlib.util
import sys
import tempfile
from pathlib import Path
from unittest import mock

root = Path(sys.argv[1])
spec = importlib.util.spec_from_file_location(
    "aegis_gateway_control", root / "scripts/lib/aegis_gateway_control.py")
gw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gw)

with tempfile.TemporaryDirectory(prefix="aegis-gateway-metadata-") as temp:
    base = Path(temp)
    local = base / "route_localnet"
    filt = base / "rp_filter"
    local.write_text("0\n")
    filt.write_text("1\n")
    paths = {"eth0.route_localnet": local, "eth0.rp_filter": filt}
    state_dir = base / "state"
    state_dir.mkdir(mode=0o755)
    state_dir.chmod(0o555)
    calls = []
    try:
        with mock.patch.object(gw, "sysctl_paths", return_value=paths), \
             mock.patch.object(gw, "route_readback", return_value=("", "")), \
             mock.patch.object(gw, "run", side_effect=lambda *args: calls.append(args)):
            try:
                gw.prepare_route({"lan": [{"interface": "eth0"}], "status": "closed"},
                                 state_dir / "state.json")
            except PermissionError:
                pass
            else:
                raise SystemExit("failed metadata write reported success")
    finally:
        state_dir.chmod(0o755)
    if calls:
        raise SystemExit("failed metadata write still installed a route")
    if local.read_text() != "0\n" or filt.read_text() != "1\n":
        raise SystemExit("failed metadata write changed sysctl")
    if (state_dir / "state.json").exists():
        raise SystemExit("failed metadata write left a journal")

print("PASS: failed gateway metadata write cannot change network/services or report success")
PY
