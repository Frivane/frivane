#!/usr/bin/env python3
"""The relay path plan precedes the explicit reinstall purge (audit finding 8).

Runs the actual `install_server_role` and `extract_toml_string` from
install.sh under /bin/bash with recording stubs for every side effect. The
path plan, purge, binary installation and first write are stubs; no build,
purge, installation or service runs. Synthetic credential only.
"""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

TOKEN = "0123456789abcdef" * 4  # Synthetic accepted-format input.


def fail(reason):
    raise SystemExit("FAIL: " + reason)


def complete_function(source, name):
    start = re.search(r"^" + re.escape(name) + r"\(\) \{\n", source, re.M)
    if start is None:
        fail("actual function declaration " + name)
    following = re.search(r"^[A-Za-z_][A-Za-z0-9_]*\(\) \{\n", source[start.end():], re.M)
    limit = start.end() + following.start() if following else len(source)
    end = source.rfind("\n}\n", start.end(), limit)
    if end < start.end():
        fail("complete closing brace " + name)
    return source[start.start():end + 2] + "\n"


HOOKS = r'''
event() { printf '%s\n' "$1" >> "$FIXTURE_EVENTS"; }
resolve_existing_install_choice() { printf '%s\n' "$FIXTURE_CHOICE"; }
apply_existing_install_choice() {
  event "apply:$1:$2"
  if [[ "$2" == reinstall ]]; then
    rm -f -- "$CONFIG_DIR/aegis-server.toml" "$PREFIX/bin/aegis-server"
  fi
}
install_binary() { event "install_binary:${4:-install}"; }
choose_server_install_paths() {
  local present=0
  [[ -f "$2" ]] && present=1
  event "plan:config_present=${present}:origin=${4:-supplied}"
  if [[ "$FIXTURE_PLAN" == refuse ]]; then
    echo "stub relay path plan refusal" >&2
    return 1
  fi
  printf 'mode=fresh\nwebsocket_path=/live/00\ngrpc_path=/n00.v1.Stream/Open\nwebsocket_path_pool=[]\ngrpc_path_pool=[]\n'
}
ensure_dir() { mkdir -p -- "$1"; }
# The first installation write: the planned configuration, else the manifest.
write_server_config() { event first_write; exit 86; }
install_atomic_write() { event first_write; exit 86; }
random_token() { printf '%s' "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"; }
host_from_address() { printf '192.0.2.9\n'; }
port_from_address() { printf '8443\n'; }
current_user_name() { printf 'fixture\n'; }
current_group_name() { printf 'fixture\n'; }
install_manifest_path_for_role() { printf '%s/install.json\n' "$2"; }
command_not_found_handle() { event "unexpected:$1"; return 99; }
install_server_role
'''

READER = """#!/bin/bash
case "$1 $2" in
  "installer-secret version") echo installer-secret-v1 ;;
  "installer-secret read-token") printf '%s' '""" + TOKEN + """' ;;
  *) exit 97 ;;
esac
"""

CONFIG = b'listen = "0.0.0.0:8443"\nauth_token = \'' + TOKEN.encode() + b'\'\n\n[transport]\nwebsocket_path = "/socket"\n'
BINARY = b"previously installed relay binary\n"

# name, existing choice, FORCE, credential file, plan, expected exit, events
CASES = (
    ("reinstall_plan_refusal_purges_nothing", "reinstall", "0", False, "refuse", 1,
     ["install_binary:preflight", "plan:config_present=1:origin=rotated"]),
    ("reinstall_kept_credential_plans_before_purge", "reinstall", "0", True, "ok", 86,
     ["install_binary:preflight", "plan:config_present=1:origin=supplied",
      "apply:server:reinstall", "first_write"]),
    ("reinstall_rotated_credential_plans_before_purge", "reinstall", "0", False, "ok", 86,
     ["install_binary:preflight", "plan:config_present=1:origin=rotated",
      "apply:server:reinstall", "first_write"]),
    ("forced_upgrade_plan_refusal_changes_nothing", "upgrade", "1", True, "refuse", 1,
     ["install_binary:preflight", "plan:config_present=1:origin=supplied"]),
    ("forced_upgrade_plans_then_writes", "upgrade", "1", True, "ok", 86,
     ["install_binary:preflight", "plan:config_present=1:origin=supplied",
      "apply:server:upgrade", "first_write"]),
)


def main():
    root = Path(os.environ.get("AEGIS_TEST_INSTALLER_ROOT") or Path(__file__).resolve().parents[1])
    source = (root / "install.sh").read_text()
    # extract_toml_string exists only in older installers; include it so they
    # run unchanged.
    older = "\nextract_toml_string() {\n" in source
    body = ((complete_function(source, "extract_toml_string") if older else "") +
            complete_function(source, "install_server_role"))
    failures = []
    with tempfile.TemporaryDirectory(prefix="aegis-reinstall-path-order-") as temporary:
        work = Path(temporary)
        entry = work / "entry.sh"
        entry.write_text("set -euo pipefail\n" + body + HOOKS)
        for name, choice, force, credential, plan, code, expected in CASES:
            case = work / name
            for directory in ("package/bin", "prefix/bin", "config", "state", "env", "units"):
                (case / directory).mkdir(parents=True)
            reader = case / "package/bin/aegis-server"
            reader.write_text(READER)
            reader.chmod(0o700)
            config = case / "config/aegis-server.toml"
            config.write_bytes(CONFIG)
            config.chmod(0o600)
            binary = case / "prefix/bin/aegis-server"
            binary.write_bytes(BINARY)
            token_file = case / "token"
            token_file.write_text(TOKEN)
            token_file.chmod(0o600)
            events = case / "events"
            env = {key: os.environ[key] for key in ("PATH", "LANG", "LC_ALL") if key in os.environ}
            env.update(
                PREFIX=str(case / "prefix"), CONFIG_DIR=str(case / "config"),
                STATE_DIR=str(case / "state"), SYSTEMD_DIR=str(case / "units"),
                ENV_DIR=str(case / "env"), FORCE=force, AUTH_TOKEN="",
                AUTH_TOKEN_FILE=str(token_file) if credential else "",
                RELAY_ADDRESS="192.0.2.9:8443", SERVER_NAME="relay.example",
                LISTEN_ADDR="0.0.0.0:8443", LISTEN_ADDR_EXPLICIT="1",
                BUNDLE_OUT="", BUNDLE_ARCHIVE_OUT="", SOURCE_LAYOUT="0",
                ROOT=str(case / "package"), FIXTURE_CHOICE=choice, FIXTURE_PLAN=plan,
                FIXTURE_EVENTS=str(events))
            result = subprocess.run(["/bin/bash", str(entry)], env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=60)
            observed = events.read_text().splitlines() if events.exists() else []
            problems = []
            if result.returncode != code:
                problems.append(f"exit {result.returncode} != {code}")
            if observed != expected:
                problems.append(f"events {observed} != {expected}")
            if plan == "refuse":
                if not config.exists() or config.read_bytes() != CONFIG:
                    problems.append("existing configuration changed before the refusal")
                if not binary.exists() or binary.read_bytes() != BINARY:
                    problems.append("installed relay binary changed before the refusal")
                if b"stub relay path plan refusal" not in result.stderr:
                    problems.append("refusal not reported")
            status = "FAIL" if problems else "PASS"
            print(f"REINSTALL_PATH_ORDER case={name} status={status}" +
                  ("" if not problems else " " + "; ".join(problems)), flush=True)
            if problems:
                failures.append(name)
    if failures:
        fail(", ".join(failures))
    print("PASS: relay path plan precedes the reinstall purge and every installation write")
    return 0


if __name__ == "__main__":
    sys.exit(main())
