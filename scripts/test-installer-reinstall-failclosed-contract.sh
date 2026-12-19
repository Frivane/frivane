#!/usr/bin/env bash
# Actual installer functions with only private temporary paths and purge stubs.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
python3 - "${ROOT}" <<'PY'
import os
import hashlib
import importlib.util
import json
import stat
import shutil
import re
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(sys.argv[1])
source = (root / "install.sh").read_text()
def actual_server_reader():
    selected = os.environ.get("AEGIS_TEST_SECRET_READER")
    if selected:
        reader = Path(selected).resolve(strict=True)
    else:
        assert all(os.environ.get(key) for key in ("RUNNER_TEMP", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA")), "INVALID actual prebuilt server required"
        spec = importlib.util.spec_from_file_location("local_copy_mode_fixture", root / "scripts/test-installer-secret-local-copy-mode-contract.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        prebuild = Path(os.environ["RUNNER_TEMP"]) / f"installer-source-prebuild-{os.environ['GITHUB_RUN_ID']}-{os.environ['GITHUB_RUN_ATTEMPT']}"
        client = module.retained_prebuild_client(prebuild, root, os.environ["GITHUB_SHA"])
        bundle = client.parent.parent
        manifest = json.loads((bundle / "bundle.manifest.json").read_text())
        entry = manifest["binaries"]["aegis-server"]
        assert entry["path"] == "bin/aegis-server" and entry["path"] in manifest["files"], "INVALID server manifest role"
        reader = bundle / entry["path"]
        assert stat.S_ISREG(reader.lstat().st_mode) and module.digest(reader) == entry["sha256"], "INVALID server manifest digest"
    assert reader.is_file() and os.access(reader, os.X_OK), "INVALID actual compiled server reader required"
    return reader


reader = actual_server_reader()


def function(name):
    match = re.search(r'^' + name + r'\(\) \{\n.*?^\}', source, re.M | re.S)
    assert match, name
    return match[0] + "\n"


actual = "".join(function(name) for name in (
    "apply_existing_install_choice", "handle_existing_install", "stage_auto_install_lock_acquire",
    "install_manifest_path_for_role", "install_atomic_write",
    "client_config_boundary_tree", "prepare_client_config_boundary",
    "install_client_role", "install_server_role",
    # The client role refuses an explicit no-bundle profile over an existing
    # configuration before any purge or overwrite (F20 D2); run it for real.
    "preflight_client_config_without_bundle",
    # The server role plans its relay paths with the actual reader before
    # the reinstall purge (audit finding 8); no configuration exists here.
    "choose_server_install_paths",
))
stubs = '''
resolve_existing_install_choice() { printf '%s' "$CHOICE"; }
device_socks_reinstall_admit() {
  [[ "$1" == /var/lib/aegis-identity/client && "$2" == /etc/aegis/client ]] || return 2
  printf 'admit\n' >> "$RETAIN_TRACE"
  return "${ADMIT_STATUS:-0}"
}
default_client_helper_dir() { printf '%s/helpers' "$PREFIX"; }
host_from_address() { printf fixture.invalid; }
current_user_name() { printf fixture-user; }
current_group_name() { printf fixture-group; }
mutation_checkpoint() { printf overwrite >> "$MUTATION"; exit 98; }
deactivate_existing_wide_boot_units() { mutation_checkpoint; }
# The server role's first post-purge write is its planned configuration.
ensure_dir() { mutation_checkpoint; }
install_binary() {
  if [[ "${4:-}" == "preflight" ]]; then
    printf preflight >> "$PREFLIGHT"
    return 0
  fi
  mutation_checkpoint
}
resolve_downloaded_bundle() { printf download >> "$DOWNLOAD"; exit 97; }
command_not_found_handle() { printf 'unexpected fixture command: %s\n' "$1" >&2; exit 96; }
trap 'printf "%s" "$FORCE" > "$FORCE_RESULT"' EXIT
'''
purge_stub = '''#!/bin/bash
if [[ "${2:-}" == --preflight-only ]]; then
  printf 'preflight\n' >> "$RETAIN_TRACE"
  exit "${PREFLIGHT_STATUS:-0}"
fi
printf 'arg=%s\n' "$@" > "$PURGE_LOG"
printf 'preserve=%s\ntmp=%s\n' "$AEGIS_PURGE_PRESERVE_PATH" "$AEGIS_PURGE_TMPDIR" >> "$PURGE_LOG"
exit "$PURGE_STATUS"
'''

with tempfile.TemporaryDirectory(prefix="aegis-reinstall-failclosed-") as temp:
    work = Path(temp)
    package = work / "package"
    (package / "scripts").mkdir(parents=True)
    (package / "bin").mkdir(mode=0o700)
    # Relocate every dpkg input in the extracted function. Absolute production
    # commands cannot be shadowed through PATH; no host package state is read.
    dpkg = work / "dpkg"
    dpkg.mkdir()
    for name in ("lock-frontend", "lock"):
        (dpkg / name).touch(mode=0o600)
    query = work / "dpkg-query"
    query.write_text("#!/bin/bash\nprintf '%s' \"$DPKG_STATE\"\nexit \"$DPKG_STATUS\"\n")
    query.chmod(0o755)
    install_lock, retain_trace = work / "install.lock", work / "retain.trace"
    actual = actual.replace("/usr/bin/dpkg-query", str(query))
    actual = actual.replace("/var/lib/dpkg", str(dpkg))
    actual = actual.replace("/run/aegis-auto-install.lock", str(install_lock))
    # The fixture owns only its private lock. Keep every metadata check, with
    # the test UID/GID in place of production root ownership.
    actual = actual.replace("st_uid==0", f"st_uid=={os.geteuid()}")
    actual = actual.replace("st_gid==0", f"st_gid=={os.getegid()}")
    (package / "scripts/lib").mkdir()
    coordinator = package / "scripts/lib/aegis_installer_auto_v2.py"
    coordinator.write_text('''import os
from pathlib import Path
import sys

def main(argv):
    operation = argv[0]
    options = dict(zip(argv[1::2], argv[2::2]))
    for flag, name in (("--frontend-fd", "lock-frontend"), ("--database-fd", "lock")):
        fd = int(options[flag])
        assert os.path.samestat(os.fstat(fd), (Path(os.environ["FIXTURE_DPKG"]) / name).stat())
    lock = Path(os.environ["FIXTURE_INSTALL_LOCK"])
    if operation == "lock-socks-package":
        assert not lock.exists(), "dpkg admission must precede opening InstallLock"
    else:
        assert operation == "prepare-socks-package"
        assert os.path.samestat(os.fstat(int(options["--install-fd"])), lock.stat())
        assert options["--installer"] == str(Path(os.environ["ROOT"]) / "install.sh")
        assert options["--candidate"] == os.environ["PREFLIGHT_CLIENT_BINARY"]
    with open(os.environ["RETAIN_TRACE"], "a") as trace:
        trace.write(operation + "\\n")
    return int(os.environ.get("COORDINATOR_STATUS", "0")) if operation == os.environ.get("REFUSE_OPERATION") else 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
''')
    reader_digest = hashlib.sha256(reader.read_bytes()).hexdigest()
    reader_copy = package / "bin/aegis-server"
    shutil.copyfile(reader, reader_copy)
    reader_copy.chmod(0o700)
    assert reader_digest == hashlib.sha256(reader_copy.read_bytes()).hexdigest() == hashlib.sha256(reader.read_bytes()).hexdigest(), "INVALID reader copy custody"
    version = subprocess.run([str(reader_copy), "installer-secret", "version"],
                             capture_output=True, text=True, timeout=5)
    assert version.returncode == 0 and version.stdout.strip() == "installer-secret-v1", "INVALID actual reader protocol"
    bundle = work / "validated bundle"
    bundle.mkdir()
    (bundle / "aegis-client.toml").write_text('mode = "relay"\n')
    (bundle / "ca.pem").write_text("fixture CA\n")
    config = work / "config"
    config.mkdir()
    sentinel = config / "aegis.toml"
    sentinel.write_text("old installation sentinel\n")
    helper = package / "scripts/purge-installed-aegis.sh"
    purge_log, mutation = work / "purge.log", work / "mutation"
    preflight, download, force_result = work / "preflight", work / "download", work / "force"
    env = {**os.environ, "DPKG_STATE": "dpkg-query: no packages found matching frivane-client", "DPKG_STATUS": "1",
           "FIXTURE_DPKG": str(dpkg), "FIXTURE_INSTALL_LOCK": str(install_lock), "RETAIN_TRACE": str(retain_trace),
           "ROOT": str(package), "TMPDIR": str(work), "PREFIX": str(work / "prefix"),
           "CONFIG_DIR": str(config), "STATE_DIR": str(work / "state"), "LOG_DIR": str(work / "logs"),
           "SYSTEMD_DIR": str(work / "units"), "ENV_DIR": str(work / "env"), "BUNDLE_PATH": str(bundle),
           "BUNDLE_URL": "", "BUNDLE_URL_FILE": "", "AUTH_TOKEN": "fixture", "AUTH_TOKEN_FILE": "",
           "SOURCE_LAYOUT": "0", "RELAY_ADDRESS": "fixture.invalid:443",
           "DEVICE_ID": "", "DEVICE_CERTIFICATE": "", "DEVICE_IDENTITY_DIR": "", "DEVICE_BUNDLE": "0",
           "STAGE_AUTO_DEVICE_GUARD": "0", "STAGE_AUTO_OWNER_RECEIPT": "",
           "PRODUCT_MODE": "socks-only",
           "PREFLIGHT_CLIENT_BINARY": "/fixture/abi-preflight-only-client",
           "AEGIS_INSTALL_TEST_FORCE_STATE_MANIFEST": "1",
           "SERVER_NAME": "fixture.invalid", "LISTEN_ADDR_EXPLICIT": "1", "LISTEN_ADDR": "127.0.0.1:443",
           "BUNDLE_OUT": str(work / "server-bundle"), "BUNDLE_ARCHIVE_OUT": str(work / "server-bundle.tar.gz"),
           "PURGE_LOG": str(purge_log), "MUTATION": str(mutation), "PREFLIGHT": str(preflight),
           "DOWNLOAD": str(download), "FORCE_RESULT": str(force_result)}
    entries = {
        "apply": 'apply_existing_install_choice client "$CHOICE" "$BUNDLE_PATH"',
        "handle": 'handle_existing_install server "$CONFIG_DIR"',
        "client": "install_client_role",
        "server": "install_server_role",
    }

    def run(entry, mode, initial_force="0", conditional=False):
        for path in (purge_log, mutation, preflight, download, force_result, helper):
            path.unlink(missing_ok=True)
        if mode != "missing":
            helper.write_text(purge_stub)
            helper.chmod(0o644 if mode == "not-executable" else 0o755)
        call = entries[entry]
        if conditional:
            call = 'if ' + call + '; then status=0; else status=$?; fi\nexit "$status"'
        else:
            call += '\nstatus=$?\nexit "$status"'
        result = subprocess.run(
            ["/bin/bash", "-c", ("set -e\n" if conditional else "set +e\n") + "set -u\n" + actual + stubs + call],
            env={**env, "FORCE": initial_force, "CHOICE": "cancel" if mode == "cancel" else "reinstall",
                 "PURGE_STATUS": "37" if mode == "failed" else "0"},
            capture_output=True, text=True, timeout=5,
        )
        expected = 37 if mode == "failed" else 1 if mode in ("missing", "not-executable") else 0
        if mode == "success" and entry in ("client", "server"):
            expected = 98  # First post-purge mutation is a terminating stub.
        assert result.returncode == expected, (entry, mode, result.returncode, result.stderr)
        assert force_result.read_text() == ("1" if mode == "success" else initial_force)
        assert mutation.exists() == (mode == "success" and entry in ("client", "server"))
        assert not download.exists(), "cancel consumed one-time input or local bundle unexpectedly downloaded"
        assert sentinel.read_text() == "old installation sentinel\n"
        assert (bundle / "aegis-client.toml").is_file() and (bundle / "ca.pem").is_file()
        if mode in ("failed", "success"):
            role = "server" if entry in ("server", "handle") else "client"
            preserve = "" if entry in ("server", "handle") else str(bundle.resolve() if entry == "client" else bundle)
            assert purge_log.read_text().splitlines() == [
                'arg=' + role, 'arg=--force', 'preserve=' + preserve,
                'tmp=' + str(work),
            ], (entry, mode, purge_log.read_text())
        else:
            assert not purge_log.exists(), "missing helper or cancel ran purge"
        if mode == "failed":
            assert "Partial purge changes are not rolled back" in result.stderr
        if mode == "cancel":
            assert not preflight.exists(), "cancel reached binary preflight"

    for entry in entries:
        for conditional in (False, True):
            for mode in ("failed", "missing", "not-executable", "success", "cancel"):
                run(entry, mode, conditional=conditional)
            # Explicit --force must not bypass a failed/missing reinstall purge.
            for mode in ("failed", "missing"):
                run(entry, mode, initial_force="1", conditional=conditional)

    for path in (purge_log, mutation, preflight, download):
        path.unlink(missing_ok=True)

    helper.write_text(purge_stub)
    helper.chmod(0o755)
    retained = subprocess.run(
        ["/bin/bash", "-c", "set -eu\n" + actual + stubs +
         'apply_existing_install_choice client reinstall "$BUNDLE_PATH" retain'],
        env={**env, "FORCE": "0", "CHOICE": "reinstall", "PURGE_STATUS": "0"},
        capture_output=True, text=True, timeout=5,
    )
    assert retained.returncode == 0, retained.stderr
    assert purge_log.read_text().splitlines() == [
        'arg=client', 'arg=--force', 'arg=--retain-device-identity',
        'preserve=' + str(bundle), 'tmp=' + str(work),
    ]
    assert not retain_trace.exists() and not install_lock.exists()
    assert force_result.read_text() == "1"
    # A registered package follows admission/preflight/handoff without purge.
    # Refusal at each gate must stop the later gates and leave FORCE unset.
    cases = [({}, ["lock-socks-package", "admit", "preflight", "prepare-socks-package"]),
             ({"REFUSE_OPERATION": "lock-socks-package", "COORDINATOR_STATUS": "37"}, ["lock-socks-package"]),
             ({"ADMIT_STATUS": "37"}, ["lock-socks-package", "admit"]),
             ({"PREFLIGHT_STATUS": "37"}, ["lock-socks-package", "admit", "preflight"]),
             ({"REFUSE_OPERATION": "prepare-socks-package", "COORDINATOR_STATUS": "37"},
              ["lock-socks-package", "admit", "preflight", "prepare-socks-package"])]
    for refusal, expected_trace in cases:
        for path in (purge_log, retain_trace, install_lock):
            path.unlink(missing_ok=True)
        registered = subprocess.run(
            ["/bin/bash", "-c", "set -eu\n" + actual + stubs +
             'if apply_existing_install_choice client reinstall "$BUNDLE_PATH" retain; then exit 0; else exit $?; fi'],
            env={**env, "FORCE": "0", "CHOICE": "reinstall", "PURGE_STATUS": "0",
                 "DPKG_STATE": "install ok installed", "DPKG_STATUS": "0",
                 "DEVICE_IDENTITY_DIR": "/var/lib/aegis-identity/client", **refusal},
            capture_output=True, text=True, timeout=10)
        assert registered.returncode == (1 if refusal else 0), registered.stderr
        assert retain_trace.read_text().splitlines() == expected_trace
        assert force_result.read_text() == ("0" if refusal else "1")
        assert not purge_log.exists() and not mutation.exists() and not download.exists()
        assert sentinel.read_text() == "old installation sentinel\n"
    # Ambiguous or broken package-query results must never fall through to purge.
    for state, status in (("deinstall ok config-files", "0"), ("fixture query failure", "2")):
        retain_trace.unlink(missing_ok=True)
        ambiguous = subprocess.run(
            ["/bin/bash", "-c", "set -eu\n" + actual + stubs +
             'apply_existing_install_choice client reinstall "$BUNDLE_PATH" retain'],
            env={**env, "FORCE": "0", "DPKG_STATE": state, "DPKG_STATUS": status},
            capture_output=True, text=True, timeout=5)
        assert ambiguous.returncode == 1 and force_result.read_text() == "0", ambiguous.stderr
        assert not purge_log.exists() and not retain_trace.exists()
    refused = subprocess.run(
        ["/bin/bash", "-c", "set -eu\n" + actual + stubs +
         'apply_existing_install_choice server reinstall "" retain'],
        env={**env, "FORCE": "0", "CHOICE": "reinstall", "PURGE_STATUS": "0"},
        capture_output=True, text=True, timeout=5,
    )
    assert refused.returncode == 2 and not purge_log.exists(), refused.stderr

    result = subprocess.run(
        ["/bin/bash", "-c", "set -eu\n" + actual + stubs + "install_client_role"],
        env={**env, "FORCE": "1", "CHOICE": "reinstall", "PURGE_STATUS": "0",
             "AUTO_PROFILE": "1", "BUNDLE_PATH": "", "LOG_DIR": "/var/log/aegis-client"},
        capture_output=True, text=True, timeout=5,
    )
    assert result.returncode == 1, result.stderr
    assert 'fresh automatic reinstall requires --bundle or --bundle-url-file' in result.stderr
    assert not purge_log.exists() and not mutation.exists()
    assert sentinel.read_text() == "old installation sentinel\n"

    # An explicit (non-AUTO) profile without a bundle over an existing config
    # is refused by the actual preflight before purge, binary preflight,
    # download or overwrite, with and without errexit.
    for conditional in (False, True):
        for path in (purge_log, mutation, preflight, download):
            path.unlink(missing_ok=True)
        call = "install_client_role"
        if conditional:
            call = 'if ' + call + '; then status=0; else status=$?; fi\nexit "$status"'
        else:
            call += '\nstatus=$?\nexit "$status"'
        refused = subprocess.run(
            ["/bin/bash", "-c", ("set -e\n" if conditional else "set +e\n") + "set -u\n" + actual + stubs + call],
            env={**env, "FORCE": "0", "CHOICE": "upgrade", "PURGE_STATUS": "0",
                 "AUTO_PROFILE": "0", "BUNDLE_PATH": ""},
            capture_output=True, text=True, timeout=5,
        )
        assert refused.returncode == 1, (conditional, refused.returncode, refused.stderr)
        assert "an explicit --profile without --bundle would replace it with the example configuration" in refused.stderr, refused.stderr
        assert "Existing installation has not been changed." in refused.stderr, refused.stderr
        assert not purge_log.exists() and not mutation.exists(), "no-bundle refusal purged or overwrote"
        assert not preflight.exists() and not download.exists(), "no-bundle refusal reached binary preflight or download"
        assert force_result.read_text() == "0"
        assert sentinel.read_text() == "old installation sentinel\n"
    print("PASS: actual apply/handle/client/server fail closed without errexit; failed/missing purge stops overwrite; successful FORCE/preserve env and cancel retained; explicit no-bundle profile over an existing config refused before any change")
PY
