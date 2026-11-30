#!/usr/bin/env python3
"""Server install credential/path matrix through the real loader (finding 8).

Runs the actual `install_server_role`, `choose_server_install_paths`,
`random_token`, `write_server_config` and `server_install_path_pair_valid`
from install.sh under /bin/bash with the actual compiled server reader
(AEGIS_TEST_SECRET_READER). Purge, binary installation and everything after
the first binary install are recording stubs; a fake `openssl` on PATH
supplies or withholds entropy. Synthetic credentials only. A missing reader
is an environment error, never a skip.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

SAME = "0123456789abcdef" * 4
OTHER = "fedcba9876543210" * 4
GENERATED = "13579bdf02468ace" * 4
PREVIOUS = ('websocket_path = "/socket"\ngrpc_path = "/rpc.Tunnel/Open"\n'
            'websocket_path_pool = ["/ws", "/realtime/connect", "/aegis/ws"]\n'
            'grpc_path_pool = ["/cdn.tunnel.v1.Session/Open", "/grpc.gateway.v1.Proxy/Connect", '
            '"/aegis.tunnel.v1.TunnelService/Open"]\n')
HEAD = 'listen = "0.0.0.0:8443"\ncert = "c.pem"\nkey = "k.pem"\n'
CONFIGS = {
    "double": HEAD + f'auth_token = "{SAME}"\n\n[transport]\n' + PREVIOUS,
    # Valid TOML a line-oriented reader would miss: quoted key and a
    # multi-line literal string.
    "quoted": HEAD + f"\"auth_token\" = '''{SAME}'''\n\n[transport]\n" + PREVIOUS,
    "duplicate": HEAD + f'auth_token = "{SAME}"\nauth_token = "{OTHER}"\n\n[transport]\n' + PREVIOUS,
    "malformed": HEAD + f'auth_token = "{SAME}"\n\n[transport\n' + PREVIOUS,
    # A valid relay from before neutral primaries that accepts only branded
    # mounts: no neutral pair can be issued for it unchanged.
    "branded": HEAD + f'auth_token = "{SAME}"\n\n[transport]\n'
               'websocket_path = "/aegis/ws"\ngrpc_path = "/aegis.tunnel.v1.TunnelService/Open"\n'
               'websocket_path_pool = []\ngrpc_path_pool = []\n',
}
REFUSED = ["preflight"]


def done(token, write, mode, choice):
    return ["preflight", f"apply:{choice}", "manifest",
            f"install_binary:token={token}:write={write}:mode={mode}"]


# name, config, choice, FORCE, credential file, entropy, fail, exit, events,
# then the expected configuration afterwards: None (absent), "unchanged", or
# (credential, keeps the old mounts).
CASES = (
    ("first_install_generated", None, "none", "0", None, "ok", "", 98,
     done(GENERATED, 1, "fresh", "none"), (GENERATED, False)),
    ("first_install_supplied", None, "none", "0", SAME, "ok", "", 98,
     done(SAME, 1, "fresh", "none"), (SAME, False)),
    ("first_install_entropy_failure", None, "none", "0", None, "fail", "", 1, REFUSED, None),
    ("upgrade_same_supplied", "double", "upgrade", "0", SAME, "ok", "", 98,
     done(SAME, 0, "keep", "upgrade"), "unchanged"),
    ("upgrade_kept_quoted_toml", "quoted", "upgrade", "0", None, "ok", "", 98,
     done(SAME, 0, "keep", "upgrade"), "unchanged"),
    ("upgrade_different_supplied", "double", "upgrade", "0", OTHER, "ok", "", 1, REFUSED, "unchanged"),
    ("upgrade_duplicate_key", "duplicate", "upgrade", "0", None, "ok", "", 1, REFUSED, "unchanged"),
    ("upgrade_malformed", "malformed", "upgrade", "0", None, "ok", "", 1, REFUSED, "unchanged"),
    ("upgrade_malformed_supplied", "malformed", "upgrade", "0", SAME, "ok", "", 1, REFUSED, "unchanged"),
    # Kept unchanged, a branded-only relay has no neutral pair to issue: the
    # refusal must precede every change, not wait for the bundle renderer.
    ("upgrade_branded_only_same_supplied", "branded", "upgrade", "0", SAME, "ok", "", 1, REFUSED, "unchanged"),
    ("upgrade_branded_only_kept", "branded", "upgrade", "0", None, "ok", "", 1, REFUSED, "unchanged"),
    # --force with the kept credential migrates it: fresh neutral pair, the
    # branded mounts stay as explicit compatibility entries.
    ("force_branded_only_same_supplied", "branded", "upgrade", "1", SAME, "ok", "", 98,
     done(SAME, 1, "migrate", "upgrade"), (SAME, True)),
    ("reinstall_branded_only_same_supplied", "branded", "reinstall", "0", SAME, "ok", "", 98,
     done(SAME, 1, "migrate", "reinstall"), (SAME, True)),
    ("force_same_supplied", "double", "upgrade", "1", SAME, "ok", "", 98,
     done(SAME, 1, "migrate", "upgrade"), (SAME, True)),
    ("force_quoted_same_supplied", "quoted", "upgrade", "1", SAME, "ok", "", 98,
     done(SAME, 1, "migrate", "upgrade"), (SAME, True)),
    ("force_different_supplied", "double", "upgrade", "1", OTHER, "ok", "", 98,
     done(OTHER, 1, "fresh", "upgrade"), (OTHER, False)),
    ("force_generated", "double", "upgrade", "1", None, "ok", "", 98,
     done(GENERATED, 1, "fresh", "upgrade"), (GENERATED, False)),
    ("force_entropy_failure", "double", "upgrade", "1", None, "fail", "", 1, REFUSED, "unchanged"),
    ("force_duplicate_key", "duplicate", "upgrade", "1", SAME, "ok", "", 1, REFUSED, "unchanged"),
    ("force_malformed", "malformed", "upgrade", "1", SAME, "ok", "", 1, REFUSED, "unchanged"),
    ("reinstall_same_supplied", "double", "reinstall", "0", SAME, "ok", "", 98,
     done(SAME, 1, "migrate", "reinstall"), (SAME, True)),
    ("reinstall_different_supplied", "double", "reinstall", "0", OTHER, "ok", "", 98,
     done(OTHER, 1, "fresh", "reinstall"), (OTHER, False)),
    ("reinstall_generated", "double", "reinstall", "0", None, "ok", "", 98,
     done(GENERATED, 1, "fresh", "reinstall"), (GENERATED, False)),
    ("reinstall_entropy_failure", "double", "reinstall", "0", None, "fail", "", 1, REFUSED, "unchanged"),
    ("reinstall_malformed", "malformed", "reinstall", "0", SAME, "ok", "", 1, REFUSED, "unchanged"),
    ("reinstall_duplicate_key", "duplicate", "reinstall", "0", SAME, "ok", "", 1, REFUSED, "unchanged"),
    # A step after the purge fails: the purge stays, the planned configuration
    # (written first) remains, and a rerun with --force and the same
    # credential plans the same compatibility mounts from it.
    ("reinstall_post_purge_failure", "double", "reinstall", "0", SAME, "ok", "install_binary", 1,
     done(SAME, 1, "migrate", "reinstall"), (SAME, True)),
)


def fail(reason):
    raise SystemExit("FAIL: " + reason)


def function(source, name, required=True):
    match = re.search(r"^" + re.escape(name) + r"\(\) \{\n.*?^\}\n", source, re.M | re.S)
    if match is None:
        if required:
            fail("actual installer function " + name)
        return ""
    return match[0]


HOOKS = r'''
event() { printf '%s\n' "$1" >> "$FIXTURE_EVENTS"; }
resolve_existing_install_choice() { printf '%s\n' "$FIXTURE_CHOICE"; }
apply_existing_install_choice() {
  event "apply:$2"
  if [[ "$2" == reinstall ]]; then
    rm -f -- "$CONFIG_DIR/aegis-server.toml" "$PREFIX/bin/aegis-server"
  fi
}
ensure_dir() { mkdir -p -- "$1"; }
install_atomic_write() { event manifest; }
install_binary() {
  if [[ "${4:-}" == preflight ]]; then
    event preflight
    return 0
  fi
  event "install_binary:token=${AUTH_TOKEN}:write=${write_config:-?}:mode=${path_mode:-}"
  if [[ "$FIXTURE_FAIL" == install_binary ]]; then
    echo "stub post-purge failure" >&2
    return 1
  fi
  exit 98
}
host_from_address() { printf '192.0.2.9\n'; }
port_from_address() { printf '8443\n'; }
current_user_name() { printf 'fixture\n'; }
current_group_name() { printf 'fixture\n'; }
install_manifest_path_for_role() { printf '%s/install.json\n' "$2"; }
command_not_found_handle() { event "unexpected:$1"; return 99; }
install_server_role
'''


def reader_view(reader, config):
    """The configuration as the real loader sees it: credential and pools."""
    kept = subprocess.run([str(reader), "--config", str(config), "installer-paths", "plan", "--keep"],
                          input=b"", capture_output=True, timeout=20)
    if kept.returncode != 0:
        return None
    fields = dict(line.split("=", 1) for line in kept.stdout.decode().splitlines())
    migrated = subprocess.run([str(reader), "--config", str(config), "installer-paths", "migrate"],
                              capture_output=True, timeout=20)
    pools = dict(line.split("=", 1) for line in migrated.stdout.decode().splitlines())
    return fields.get("credential"), "/aegis/ws" in pools.get("websocket_path_pool", "")


def main():
    selected = os.environ.get("AEGIS_TEST_SECRET_READER")
    if not selected:
        fail("INVALID actual compiled server reader required (AEGIS_TEST_SECRET_READER)")
    reader = Path(selected).resolve(strict=True)
    root = Path(os.environ.get("AEGIS_TEST_INSTALLER_ROOT") or Path(__file__).resolve().parents[1])
    source = (root / "install.sh").read_text()
    body = "".join(function(source, name) for name in (
        "random_token", "write_server_config", "server_install_path_pair_valid",
        "choose_server_install_paths", "install_server_role"))
    # Present only in older installers; included so they run unchanged.
    body += function(source, "extract_toml_string", required=False)
    failures = []
    with tempfile.TemporaryDirectory(prefix="aegis-server-credential-matrix-") as temporary:
        work = Path(temporary)
        entry = work / "entry.sh"
        entry.write_text("set -euo pipefail\n" + body + HOOKS)
        for case in CASES:
            name, config_kind, choice, force, credential, entropy, failure, code, expected, after = case
            directory = work / name
            for sub in ("package/bin", "prefix/bin", "config", "state", "env", "units", "fakebin"):
                (directory / sub).mkdir(parents=True)
            shutil.copyfile(reader, directory / "package/bin/aegis-server")
            (directory / "package/bin/aegis-server").chmod(0o700)
            openssl = directory / "fakebin/openssl"
            openssl.write_text("#!/bin/bash\n" + (f"printf '%s\\n' {GENERATED}\n" if entropy == "ok"
                                                  else "echo 'stub entropy failure' >&2\nexit 1\n"))
            openssl.chmod(0o700)
            config = directory / "config/aegis-server.toml"
            original = None
            if config_kind is not None:
                original = CONFIGS[config_kind].encode()
                fd = os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(original)
            binary = directory / "prefix/bin/aegis-server"
            binary.write_bytes(b"previously installed relay binary\n")
            token_file = directory / "token"
            if credential is not None:
                fd = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as stream:
                    stream.write(credential)
            events = directory / "events"

            def run(choice, force, failure):
                env = {"PATH": str(directory / "fakebin") + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"),
                       "LANG": "C", "HOME": str(directory)}
                env.update(
                    PREFIX=str(directory / "prefix"), CONFIG_DIR=str(directory / "config"),
                    STATE_DIR=str(directory / "state"), SYSTEMD_DIR=str(directory / "units"),
                    ENV_DIR=str(directory / "env"), FORCE=force, AUTH_TOKEN="",
                    AUTH_TOKEN_FILE=str(token_file) if credential is not None else "",
                    RELAY_ADDRESS="192.0.2.9:8443", SERVER_NAME="relay.example",
                    LISTEN_ADDR="0.0.0.0:8443", LISTEN_ADDR_EXPLICIT="1",
                    BUNDLE_OUT="", BUNDLE_ARCHIVE_OUT="", SOURCE_LAYOUT="0",
                    ROOT=str(directory / "package"), FIXTURE_CHOICE=choice,
                    FIXTURE_FAIL=failure, FIXTURE_EVENTS=str(events))
                events.unlink(missing_ok=True)
                result = subprocess.run(["/bin/bash", str(entry)], env=env, stdin=subprocess.DEVNULL,
                                        capture_output=True, timeout=120)
                observed = events.read_text().splitlines() if events.exists() else []
                return result, observed

            result, observed = run(choice, force, failure)
            problems = []
            if result.returncode != code:
                problems.append(f"exit {result.returncode} != {code}")
            if observed != expected:
                problems.append(f"events {observed} != {expected}")
            if after is None:
                if config.exists():
                    problems.append("a configuration was written")
            elif after == "unchanged":
                if not config.exists() or config.read_bytes() != original:
                    problems.append("existing configuration changed")
                if code != 98 and binary.read_bytes() != b"previously installed relay binary\n":
                    problems.append("installed relay binary changed before the refusal")
            else:
                view = reader_view(reader, config) if config.exists() else None
                if view != after:
                    problems.append(f"configuration {view} != {after}")
            if failure:
                if binary.exists():
                    problems.append("post-purge failure: purge did not happen")
                # Recovery: rerun with --force and the same credential.
                rerun, rerun_events = run("upgrade", "1", "")
                wanted = done(SAME, 1, "migrate", "upgrade")
                if rerun.returncode != 98 or rerun_events != wanted:
                    problems.append(f"rerun {rerun.returncode} {rerun_events} != 98 {wanted}")
                view = reader_view(reader, config) if config.exists() else None
                if view != (SAME, True):
                    problems.append(f"rerun configuration {view}")
            status = "FAIL" if problems else "PASS"
            print(f"CREDENTIAL_MATRIX case={name} status={status}" +
                  ("" if not problems else " " + "; ".join(problems)), flush=True)
            if problems:
                failures.append(name)
    if failures:
        fail(f"{len(failures)}/{len(CASES)}: " + ", ".join(failures))
    print(f"PASS: {len(CASES)} server install credential/path cases through the real loader before any change")
    return 0


if __name__ == "__main__":
    sys.exit(main())
