#!/usr/bin/env bash
# F20 inert installer fixture: renders the experimental privilege-separated
# full-wide TUN profile into a temporary systemd directory. Account, ownership,
# systemd and capture commands are stubbed and every mutation path is confined
# to the fixture. The client binary is a fixture stand-in for
# `aegis-client profile capture-units`; the Rust renderer itself is tested in
# aegis-capture-privsep and aegis-client. Native systemd, routes and leak
# capture remain the Linux acceptance gate.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
FIXTURE="$(mktemp -d)"
FIXTURE="$(cd "${FIXTURE}" && pwd -P)"
trap 'rm -rf -- "${FIXTURE}"' EXIT
export FIXTURE ROOT

# A function absent from install.sh becomes a failing placeholder, so every
# other case still runs and the absent behavior fails by itself.
extract() {
  local name="$1" body
  body="$(sed -n "/^${name}() {\$/,/^}\$/p" "${ROOT}/install.sh")"
  if [[ -n "${body}" ]]; then
    printf '%s\n' "${body}"
  else
    printf '%s() { echo "install.sh lacks %s" >&2; return 97; }\n' "${name}" "${name}"
  fi
}

{
  extract install_client_dedicated_uid_dropin \
    | sed 's/\[\[ ${EUID} -eq 0 \]\] || return 0/: # fixture simulates the root-only branch/'
  extract install_client_capture_privsep
  extract remove_client_capture_privsep
  extract render_client_capture_privsep_units
  extract refresh_client_capture_privsep
  extract render_legacy_tun_guard_client_dropin
  # Older generations rendered from source templates through this helper.
  extract render_template
  # Stage 3 (D2): the way back to the root TUN profile.
  extract install_client_ipv6_tun_dropin
  extract remove_client_dedicated_uid_dropin
  extract restore_client_root_runtime_ownership \
    | sed 's/\[\[ ${EUID} -eq 0 \]\] || return 0/: # fixture simulates the root-only branch/'
  extract preflight_client_config_without_bundle
} > "${FIXTURE}/functions.sh"
sed -n '/^  normalize_auto_limited_config "${config_path}"$/,/^  activate_systemd_unit "aegis-client.service"$/p' \
  "${ROOT}/install.sh" > "${FIXTURE}/boundary.sh"
sed -n '/^activate_wide_capture() {$/,/^}$/p' "${ROOT}/install.sh" > "${FIXTURE}/activate.sh"

python3 - <<'PY'
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(os.environ["ROOT"])
FIXTURE = Path(os.environ["FIXTURE"])
INSTALL = (ROOT / "install.sh").read_text()
FUNCTIONS = (FIXTURE / "functions.sh").read_text()
BOUNDARY = (FIXTURE / "boundary.sh").read_text()
ACTIVATE = (FIXTURE / "activate.sh").read_text()
LIST_KEYS = {"AmbientCapabilities", "CapabilityBoundingSet", "ReadWritePaths",
             "Requires", "After", "PartOf", "Environment", "SystemCallFilter"}
START = "# F20 (experimental, opt-in): split"
END = "# F20 selection checks end."


def selection_block():
    """The early F20 selection checks; an older install.sh ends at its first fi."""
    start = INSTALL.index(START)
    end = INSTALL.find(END, start)
    if end >= 0:
        return INSTALL[start:end]
    return INSTALL[start:INSTALL.index("\nfi\n", start) + 4]


# Fixture stand-in for `aegis-client profile capture-units`: excludes come from
# "<config>.excludes"; "<config>.refuse" makes it fail like a refused config.
STUB = r'''#!/usr/bin/env python3
import json, os, sys
argv = sys.argv[1:]
with open(os.environ["CLIENT_ARGV_LOG"], "a") as log:
    log.write(json.dumps(argv) + "\n")
assert argv[:2] == ["profile", "capture-units"], argv
values = dict(zip(argv[2::2], argv[3::2]))
assert argv[-1] == "--json", argv
config = values["--config"]
if os.path.exists(config + ".refuse"):
    sys.exit(1)
excludes = []
if os.path.exists(config + ".excludes"):
    excludes = [line.strip() for line in open(config + ".excludes") if line.strip()]
owner = open(os.environ["OWNER_TEMPLATE"]).read()
worker = open(os.environ["WORKER_TEMPLATE"]).read()
flags = "".join(" --exclude-v6 " + address for address in excludes)
owner = owner.replace("--ifname aegis-tun0\n", "--ifname aegis-tun0" + flags + "\n", 1)
for needle, value in (("__AEGIS_CLIENT_BIN__", values["--client-bin"]),
                      ("__AEGIS_CAPTURE_WORKER_USER__", values["--worker-user"]),
                      ("__AEGIS_CAPTURE_WORKER_GROUP__", values["--worker-user"]),
                      ("__AEGIS_CLIENT_STATE_DIR__", values["--state-dir"]),
                      ("__AEGIS_CLIENT_EVENTS_DIR__", values["--events-dir"])):
    owner = owner.replace(needle, value)
    worker = worker.replace(needle, value)
print(json.dumps({"schema": "aegis_client_capture_units_v1", "excludes": excludes,
                  "owner_unit": owner, "worker_dropin": worker}))
'''

STUBS = r"""
assert_fixture_path() { [[ "$1" == "${CASE}/"* ]] || { echo "unexpected path $1" >&2; return 90; }; }
record() { printf '%s\n' "$1" >> "${CASE}/order"; }
require_role_dependencies() { :; }
resolve_wide_client_service_user() { [[ "${FAILURE:-}" != resolver ]] || return 37; printf 'fixture-service'; }
ensure_dir() { assert_fixture_path "$1" || return 90; mkdir -p "$1"; }
install_text_file() { assert_fixture_path "$1" || return 90; record "write:${1##*/}"; printf '%s\n' "$3" > "$1"; }
install_atomic_write() { assert_fixture_path "$1" || return 90; record "rewrite:${1##*/}"; cat > "$1"; }
chown() { for arg in "$@"; do [[ "$arg" != /* ]] || assert_fixture_path "$arg" || return 90; done; }
chmod() { for arg in "$@"; do [[ "$arg" != /* ]] || assert_fixture_path "$arg" || return 90; done; }
mkdir() { for arg in "$@"; do [[ "$arg" != /* ]] || assert_fixture_path "$arg" || return 90; done; command mkdir "$@"; }
rm() { for arg in "$@"; do [[ "$arg" != /* ]] || assert_fixture_path "$arg" || return 90; done; record "rm"; command rm "$@"; }
systemd_activation_requested() { [[ "${LIVE:-0}" == 1 ]]; }
systemctl() { record "systemctl $*"; }
command_not_found_handle() { printf 'unexpected fixture command: %s\n' "$1" >&2; return 90; }
"""


def parse(*texts):
    merged = {}
    for text in texts:
        section = None
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line[0] in "#;":
                continue
            if line.startswith("["):
                section = line[1:-1]
                continue
            key, _, value = line.partition("=")
            values = merged.setdefault(section, {})
            if key in LIST_KEYS:
                values[key] = [] if value == "" else values.get(key, []) + [value]
            else:
                values[key] = value
    return merged


def words(entries):
    return {word for entry in entries for word in entry.split()}


class Fixture:
    def __init__(self):
        # The whole fixture tree is removed by the shell trap.
        self.case = Path(tempfile.mkdtemp(prefix="case-", dir=FIXTURE))
        self.systemd = self.case / "systemd"
        (self.systemd / "aegis-client.service.d").mkdir(parents=True)
        for name in ("config", "state", "log"):
            (self.case / name).mkdir()
        self.config = self.case / "config/aegis.toml"
        self.config.write_text("synthetic\n")
        (self.case / "config/ca.pem").write_text("synthetic public CA\n")
        self.client = self.case / "aegis-client"
        self.client.write_text(STUB)
        self.client.chmod(0o755)
        self.argv_log = self.case / "client-argv.jsonl"

    def excludes(self, *addresses):
        Path(str(self.config) + ".excludes").write_text("".join(a + "\n" for a in addresses))

    def run(self, call, **env):
        merged = {**os.environ, "CASE": str(self.case), "SYSTEMD_DIR": str(self.systemd),
                  "ROOT": str(ROOT), "CLIENT_ARGV_LOG": str(self.argv_log),
                  "OWNER_TEMPLATE": str(ROOT / "packaging/systemd/aegis-client-capture.service"),
                  "WORKER_TEMPLATE": str(ROOT / "packaging/systemd/aegis-client-privsep-worker.conf"),
                  **env}
        script = ("set -eu\nF20_RENDER_ARGS=()\n"
                  'F20_CANONICAL_SYSTEMD_DIR="${CANONICAL:-$SYSTEMD_DIR}"\n'
                  + FUNCTIONS + STUBS + call + "\n")
        return subprocess.run(["/bin/bash", "-c", script], env=merged,
                              capture_output=True, text=True, timeout=20)

    def install(self, **env):
        c = self.case
        return self.run(f'install_client_capture_privsep "{self.client}" "{self.config}" '
                        f'"{c}/config/ca.pem" "{c}/state" "{c}/log/runtime-events.jsonl"', **env)

    def owner(self):
        return (self.systemd / "aegis-client-capture.service").read_text()

    def worker(self):
        return (self.systemd / "aegis-client.service.d/15-capture-privsep.conf").read_text()

    def order(self):
        path = self.case / "order"
        return path.read_text().splitlines() if path.exists() else []

    def client_calls(self):
        if not self.argv_log.exists():
            return []
        return [json.loads(line) for line in self.argv_log.read_text().splitlines()]


def exec_start(unit):
    lines = [l[len("ExecStart="):] for l in unit.splitlines() if l.startswith("ExecStart=")]
    assert len(lines) == 1, unit
    return lines[0]


class Render(unittest.TestCase):
    def test_privsep_profile_renders_owner_and_capability_free_worker(self):
        f = Fixture()
        (f.systemd / "aegis-client.service.d/20-ipv6-tun.conf").write_text("legacy root TUN\n")
        result = f.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        helper, worker = f.owner(), f.worker()
        dedicated = (f.systemd / "aegis-client.service.d/10-dedicated-uid.conf").read_text()
        self.assertNotIn("__AEGIS_", helper + worker)
        self.assertFalse((f.systemd / "aegis-client.service.d/20-ipv6-tun.conf").exists())
        owner = parse(helper)["Service"]
        self.assertEqual(owner["User"], "root")
        self.assertEqual(owner["Group"], "fixture-service")
        self.assertEqual(owner["ExecStart"], f"{f.client} capture-helper serve "
                         "--worker-user fixture-service --ifname aegis-tun0")
        base = (ROOT / "packaging/systemd/aegis-client.service").read_text()
        merged = parse(base, dedicated, worker)["Service"]
        self.assertEqual(merged["User"], "fixture-service")
        self.assertEqual(words(merged["CapabilityBoundingSet"]), {"CAP_NET_BIND_SERVICE"})
        self.assertEqual(words(merged["AmbientCapabilities"]), {"CAP_NET_BIND_SERVICE"})
        self.assertEqual(merged["ReadWritePaths"], [f"{f.case}/state {f.case}/log"])
        order = f.order()
        # The unprivileged worker profile exists before the privileged owner.
        self.assertLess(order.index("write:10-dedicated-uid.conf"),
                        order.index("write:aegis-client-capture.service"))

    def test_literal_ipv6_relay_endpoints_become_owner_excludes(self):
        """NO-GO (a): the owner pins the literal IPv6 relay/MASQUE endpoints."""
        f = Fixture()
        f.excludes("2001:db8::10", "2001:db8::20")
        result = f.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(exec_start(f.owner()),
                         f"{f.client} capture-helper serve --worker-user fixture-service "
                         "--ifname aegis-tun0 --exclude-v6 2001:db8::10 --exclude-v6 2001:db8::20")
        calls = f.client_calls()
        self.assertEqual(len(calls), 1, calls)
        self.assertEqual(calls[0], ["profile", "capture-units", "--config", str(f.config),
                                    "--client-bin", str(f.client),
                                    "--worker-user", "fixture-service",
                                    "--state-dir", f"{f.case}/state",
                                    "--events-dir", f"{f.case}/log", "--json"])

    def test_refused_rendering_writes_no_owner(self):
        f = Fixture()
        Path(str(f.config) + ".refuse").write_text("")
        result = f.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((f.systemd / "aegis-client-capture.service").exists())
        self.assertFalse((f.systemd / "aegis-client.service.d/15-capture-privsep.conf").exists())

    def test_noncanonical_systemd_dir_never_receives_the_split(self):
        """NO-GO r2: markers outside the canonical directory are invisible to
        PID 1 and to the enrolled-path guard; refuse before any write."""
        f = Fixture()
        result = f.install(CANONICAL="/etc/systemd/system")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((f.systemd / "aegis-client-capture.service").exists())
        self.assertFalse((f.systemd / "aegis-client.service.d/15-capture-privsep.conf").exists())
        self.assertFalse((f.systemd / "aegis-client.service.d/10-dedicated-uid.conf").exists())
        self.assertEqual(f.client_calls(), [])

    def test_failed_worker_account_never_installs_the_privileged_owner(self):
        f = Fixture()
        result = f.install(FAILURE="resolver")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((f.systemd / "aegis-client-capture.service").exists())
        self.assertFalse((f.systemd / "aegis-client.service.d/15-capture-privsep.conf").exists())


class Refresh(unittest.TestCase):
    def test_final_configuration_endpoints_refresh_and_restart_the_owner(self):
        """NO-GO (a): a MASQUE literal set during capture activation is pinned too."""
        f = Fixture()
        f.excludes("2001:db8::10")
        script = (f'install_client_capture_privsep "{f.client}" "{f.config}" "{f.case}/config/ca.pem" '
                  f'"{f.case}/state" "{f.case}/log/runtime-events.jsonl"\n'
                  f'printf "%s\\n" 2001:db8::10 2001:db8::20 > "{f.config}.excludes"\n'
                  'refresh_client_capture_privsep\n')
        result = f.run(script, LIVE="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(exec_start(f.owner()).endswith(
            "--exclude-v6 2001:db8::10 --exclude-v6 2001:db8::20"))
        order = f.order()
        self.assertIn("rewrite:aegis-client-capture.service", order)
        self.assertLess(order.index("systemctl daemon-reload"),
                        order.index("systemctl restart aegis-client-capture.service"))

    def test_unchanged_configuration_does_not_restart_the_owner(self):
        f = Fixture()
        f.excludes("2001:db8::10")
        script = (f'install_client_capture_privsep "{f.client}" "{f.config}" "{f.case}/config/ca.pem" '
                  f'"{f.case}/state" "{f.case}/log/runtime-events.jsonl"\n'
                  'refresh_client_capture_privsep\n')
        result = f.run(script, LIVE="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(any(line.startswith("systemctl") for line in f.order()), f.order())

    def test_refresh_without_a_prepared_owner_is_refused(self):
        f = Fixture()
        result = f.run("refresh_client_capture_privsep", LIVE="1")
        self.assertNotEqual(result.returncode, 0)

    def test_capture_activation_refreshes_before_the_client_restart(self):
        refresh = ACTIVATE.find("refresh_client_capture_privsep")
        restart = ACTIVATE.find("restart_systemd_unit_checked aegis-client.service")
        self.assertGreater(refresh, 0, "activate_wide_capture never refreshes the owner")
        self.assertLess(refresh, restart)
        for setter in ("set_client_config_masque", "set_client_config_wide",
                       "pin_relay_server_to_resolved_ipv4"):
            self.assertLess(ACTIVATE.index(setter), refresh, setter)


class Removal(unittest.TestCase):
    def test_removal_stops_owner_before_deleting_its_files(self):
        f = Fixture()
        self.assertEqual(f.install().returncode, 0)
        (f.case / "order").unlink()
        result = f.run("remove_client_capture_privsep", LIVE="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((f.systemd / "aegis-client-capture.service").exists())
        self.assertFalse((f.systemd / "aegis-client.service.d/15-capture-privsep.conf").exists())
        order = f.order()
        self.assertEqual(order[0], "systemctl stop aegis-client-capture.service")
        self.assertIn("rm", order)

    def test_removal_without_privsep_is_a_noop(self):
        f = Fixture()
        result = f.run("remove_client_capture_privsep", LIVE="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(f.order(), [])


class Selection(unittest.TestCase):
    def check(self, expected, privsep="1", role="client", product="full-wide-tun", auto="0",
              resume="0", device_id="", bundle=None, record=False, systemd_dir="",
              alt_record=False, search_record=None, active=None, live=True,
              systemctl_mode="ok"):
        with tempfile.TemporaryDirectory(dir=FIXTURE) as temp:
            temp = Path(temp)
            canonical = temp / "etc-systemd-system"
            alternate = temp / "alt-systemd"
            # Stand-ins for the systemd unit search path below /etc.
            search = {name: temp / name for name in ("run-systemd-system", "usr-lib-systemd-system",
                                                     "lib-systemd-system", "run-systemd-transient")}
            for directory, present in ((canonical, record), (alternate, alt_record),
                                       *((path, search_record == name) for name, path in search.items())):
                (directory / "aegis-client.service.d").mkdir(parents=True)
                if present:
                    (directory / "aegis-client.service.d/15-capture-privsep.conf").write_text("installed\n")
                    (directory / "aegis-client-capture.service").write_text("installed\n")
            # A systemctl stand-in reporting what PID 1 has loaded.
            bindir = temp / "bin"
            bindir.mkdir()
            live_systemd = temp / "live-systemd"
            if live:
                live_systemd.mkdir()
            facts = {"Environment": "", "DropInPaths": "", "LoadState": "not-found"}
            facts.update(active or {})
            stub = bindir / "systemctl"
            stub.write_text("#!/bin/sh\n"
                            "[ \"$1\" = show ] || exit 1\n"
                            "[ \"${AEGIS_SYSTEMCTL_MODE:-ok}\" = fail ] && exit 1\n"
                            "for arg; do case $arg in\n"
                            + "".join("  %s) printf '%%s\\n' %s ;;\n" % (key, shlex.quote(value))
                                      for key, value in facts.items())
                            + "esac; done\n")
            stub.chmod(0o755)
            timeout_stub = bindir / "timeout"
            timeout_stub.write_text("#!/bin/sh\n"
                                    "[ \"$1\" = 5s ] || exit 97\n"
                                    "shift\n"
                                    "[ \"${AEGIS_SYSTEMCTL_MODE:-ok}\" = timeout ] && exit 124\n"
                                    "exec \"$@\"\n")
            timeout_stub.chmod(0o755)
            selected = {"": "", "canonical": str(canonical), "canonical/": str(canonical) + "/",
                        "alternate": str(alternate)}[systemd_dir]
            bundle_path = ""
            if bundle is not None:
                bundle_path = str(temp / "bundle")
                (temp / "bundle").mkdir()
                if bundle == "device":
                    (temp / "bundle/bundle.json").write_text("{}\n")
            # Older generations spelled the canonical directory literally.
            block = (selection_block()
                     .replace("/etc/systemd/system", str(canonical))
                     .replace("/run/systemd/system", str(live_systemd)))
            script = ("set -eu\nROLE=%s\nPRODUCT_MODE=%s\nAUTO_PROFILE=%s\nCLIENT_PRIVSEP=%s\n"
                      "RESUME_ENROLLED_RESIDUE=%s\nDEVICE_ID=%s\nBUNDLE_PATH=%s\nSYSTEMD_DIR=%s\n"
                      "F20_CANONICAL_SYSTEMD_DIR=%s\nF20_UNIT_SEARCH_DIRS=(%s)\n"
                      % (role, product, auto, privsep, resume, shlex.quote(device_id),
                         shlex.quote(bundle_path), shlex.quote(selected),
                         shlex.quote(str(canonical)),
                         " ".join(shlex.quote(str(path)) for path in
                                  (canonical, *search.values())))) + block + "\nexit 0\n"
            env = {**os.environ, "PATH": f"{bindir}:/usr/bin:/bin",
                   "AEGIS_SYSTEMCTL_MODE": systemctl_mode}
            result = subprocess.run(["/bin/bash", "-c", script], capture_output=True,
                                    text=True, timeout=5, env=env)
            self.assertEqual(result.returncode, expected,
                             (privsep, role, product, auto, resume, device_id, bundle, record,
                              systemd_dir, alt_record, search_record, active, result.stderr))
            return result.stderr

    def test_only_manual_full_wide_tun_client_is_admitted(self):
        self.check(0)
        self.check(0, bundle="shared")
        for kwargs in ({"product": "full-wide-hybrid-geneva"}, {"product": "wide-redirect-safe"},
                       {"product": "auto", "auto": "1"}, {"auto": "1"},
                       {"role": "server"}):
            self.check(2, **kwargs)

    def test_enrolled_device_installs_refuse_the_split(self):
        """The enrolled identity custody requires the root runtime: never ignore the flag."""
        for kwargs in ({"device_id": "t54linux1"}, {"bundle": "device"}, {"resume": "1"}):
            stderr = self.check(2, **kwargs)
            self.assertIn("enrolled", stderr)

    def test_package_resume_never_silently_reverts_an_installed_split(self):
        """NO-GO (b): the four-argument package resume refuses while the split is installed."""
        stderr = self.check(2, privsep="0", resume="1", record=True)
        self.assertIn("--client-privsep", stderr)
        self.check(2, privsep="0", device_id="t54linux1", record=True)
        self.check(2, privsep="0", bundle="device", record=True)
        # Without an installed split the package resume is unchanged.
        self.check(0, privsep="0", resume="1")
        # A non-enrolled run without the flag remains the explicit way back.
        self.check(0, privsep="0", record=True)

    def test_split_requires_the_canonical_systemd_directory(self):
        """NO-GO r2: --systemd-dir elsewhere is refused before any mutation."""
        self.check(0, systemd_dir="")
        self.check(0, systemd_dir="canonical")
        for selected in ("alternate", "canonical/"):
            stderr = self.check(2, systemd_dir=selected)
            self.assertIn("--systemd-dir", stderr)

    def test_enrolled_path_sees_markers_in_the_selected_directory_too(self):
        """NO-GO r2: markers in a selected non-canonical directory still refuse
        the enrolled path and the package resume; never a silent root fallback."""
        for kwargs in ({"resume": "1"}, {"device_id": "t54linux1"}, {"bundle": "device"}):
            self.check(2, privsep="0", systemd_dir="alternate", alt_record=True, **kwargs)
            self.check(2, privsep="0", systemd_dir="alternate", record=True, **kwargs)
        self.check(0, privsep="0", resume="1", systemd_dir="alternate")

    def test_default_dir_resume_finds_markers_on_the_whole_unit_search_path(self):
        """NO-GO r3: an empty SYSTEMD_DIR resume must also see /run, /usr/lib
        and /lib (where an earlier --systemd-dir build could have written)."""
        for name in ("run-systemd-system", "usr-lib-systemd-system", "lib-systemd-system",
                     "run-systemd-transient"):
            for kwargs in ({"resume": "1"}, {"device_id": "t54linux1"}, {"bundle": "device"}):
                self.check(2, privsep="0", search_record=name, **kwargs)
        self.check(0, privsep="0", resume="1")

    def test_default_dir_resume_refuses_what_systemd_has_loaded(self):
        """NO-GO r3: the units PID 1 actually loaded are authoritative."""
        for active in ({"Environment": "LANG=C AEGIS_CAPTURE_GRANT_SOCKET=/run/aegis-client-capture/tun.sock"},
                       {"DropInPaths": "/etc/systemd/system.control/aegis-client.service.d/15-capture-privsep.conf"},
                       {"LoadState": "loaded"}):
            stderr = self.check(2, privsep="0", resume="1", active=active)
            self.assertIn("--client-privsep", stderr)
        self.check(0, privsep="0", resume="1",
                   active={"Environment": "LANG=C", "DropInPaths": "/etc/systemd/system/aegis-client.service.d/30-device-egress-guard.conf",
                           "LoadState": "not-found"})

    def test_live_pid1_readback_failure_refuses_resume(self):
        """An unreadable unit state cannot silently replace a prior split."""
        for mode in ("fail", "timeout"):
            stderr = self.check(2, privsep="0", resume="1", systemctl_mode=mode)
            self.assertIn("cannot verify", stderr)
        stderr = self.check(2, privsep="0", resume="1",
                            active={"LoadState": ""})
        self.assertIn("cannot verify", stderr)
        self.check(0, privsep="0", resume="1", live=False, systemctl_mode="fail")

    def test_option_and_usage_exist(self):
        self.assertIn("    --client-privsep)\n      CLIENT_PRIVSEP=1\n", INSTALL)
        self.assertIn("  --client-privsep ", INSTALL)
        self.assertEqual(INSTALL.count("\nCLIENT_PRIVSEP=0"), 1)

    def test_package_entrypoint_still_admits_exactly_four_arguments(self):
        self.assertIn('"${#AEGIS_INSTALL_ORIGINAL_ARGS[@]}" == 4', INSTALL)


class Boundary(unittest.TestCase):
    STUBS = r"""
record() { printf '%s\n' "$1" >> "${CASE}/order"; }
normalize_auto_limited_config() { record normalize; }
install_client_capture_privsep() { record privsep-install; }
remove_client_capture_privsep() { record privsep-remove; }
install_client_ipv6_tun_dropin() { record tun-root-dropin; }
install_client_dedicated_uid_dropin() { record dedicated; }
remove_client_dedicated_uid_dropin() { record root-profile; }
remove_wide_cgroup_rebind_dropin() { record cgroup-rebind-remove; }
install_client_service_assets() { record assets; }
begin_explicit_capture_window() { record window; }
activate_systemd_unit() { record activate; }
command_not_found_handle() { printf 'unexpected fixture command: %s\n' "$1" >&2; return 90; }
"""

    def run_mode(self, mode, privsep):
        with tempfile.TemporaryDirectory(prefix="boundary-", dir=FIXTURE) as temp:
            wrapper = ('boundary() {\n  local config_path=c ca_path=a state_dir=s '
                       'runtime_events_path=/dev/null bin_path=b\n' + BOUNDARY + '}\n')
            env = {**os.environ, "CASE": temp, "OPERATOR_MODE": mode}
            if privsep is not None:
                env["CLIENT_PRIVSEP"] = privsep
            result = subprocess.run(["/bin/bash", "-c", "set -eu\n" + self.STUBS + wrapper + "boundary\n"],
                                    env=env, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            return (Path(temp) / "order").read_text().splitlines()

    def test_privsep_tun_replaces_the_root_tun_dropin(self):
        order = self.run_mode("client-ipv6-tun-smoltcp", "1")
        self.assertIn("privsep-install", order)
        self.assertNotIn("tun-root-dropin", order)
        self.assertNotIn("privsep-remove", order)
        self.assertLess(order.index("privsep-install"), order.index("assets"))

    def test_legacy_tun_and_other_profiles_remove_a_previous_owner(self):
        order = self.run_mode("client-ipv6-tun-smoltcp", "0")
        self.assertIn("tun-root-dropin", order)
        self.assertNotIn("privsep-install", order)
        self.assertLess(order.index("privsep-remove"), order.index("assets"))
        for mode in ("client-wide-redirect", "client-wide-tproxy"):
            order = self.run_mode(mode, None)
            self.assertIn("privsep-remove", order, mode)
            self.assertNotIn("privsep-install", order, mode)


GUARD_SETUP = "/usr/local/lib/aegis/helpers/setup-wide-linux-redirect.sh"
GUARD_STATE = "/var/lib/aegis-install/client/legacy-tun-guard.conf"


class LegacyTunGuard(unittest.TestCase):
    """Stage 2 (native guest, 14 Nov): the armed full-wide TUN guard drop-in ran
    its root-only hooks as the F20 worker, so every worker start after the
    guard was armed failed with "legacy TUN guard requires root"."""

    def render(self, fixture, privsep):
        return fixture.run(f'render_legacy_tun_guard_client_dropin "{GUARD_SETUP}" "{GUARD_STATE}"',
                           CLIENT_PRIVSEP=privsep)

    def test_privsep_guard_hooks_run_privileged_outside_the_worker(self):
        f = Fixture()
        installed = f.install()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        guard = self.render(f, "1")
        self.assertEqual(guard.returncode, 0, guard.stderr)
        dedicated = (f.systemd / "aegis-client.service.d/10-dedicated-uid.conf").read_text()
        merged = parse(dedicated, f.worker(), guard.stdout)
        self.assertEqual(merged["Service"]["User"], "fixture-service")
        self.assertEqual(merged["Service"]["ExecStartPre"], f"+/bin/bash {GUARD_SETUP} guard-bind")
        self.assertEqual(merged["Service"]["ExecStopPost"], f"+/bin/bash {GUARD_SETUP} guard-block")
        self.assertEqual(merged["Unit"]["Requires"][-1], "aegis-legacy-tun-guard.service")

    def test_root_tun_guard_dropin_keeps_its_accepted_text(self):
        guard = self.render(Fixture(), "0")
        self.assertEqual(guard.returncode, 0, guard.stderr)
        self.assertEqual(guard.stdout.splitlines(), [
            "[Unit]", "Requires=aegis-legacy-tun-guard.service", "After=aegis-legacy-tun-guard.service",
            "[Service]", f"Environment=AEGIS_LEGACY_TUN_GUARD_STATE={GUARD_STATE}",
            f"ExecStartPre=/bin/bash {GUARD_SETUP} guard-bind",
            f"ExecStopPost=/bin/bash {GUARD_SETUP} guard-block"])

    def test_switch_to_privsep_rerenders_an_existing_root_guard_dropin(self):
        """Stage 2: switching an armed root TUN install to --client-privsep
        started the worker once with the root-profile guard drop-in (hooks
        without "+") before capture activation re-rendered it, and failed."""
        f = Fixture()
        legacy = f.run(f'render_legacy_tun_guard_client_dropin "{GUARD_SETUP}" "{GUARD_STATE}"',
                       CLIENT_PRIVSEP="0")
        self.assertEqual(legacy.returncode, 0, legacy.stderr)
        guard_path = f.systemd / "aegis-client.service.d/29-legacy-tun-guard.conf"
        guard_path.write_text(legacy.stdout)
        installed = f.install()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        guard = parse(guard_path.read_text())["Service"]
        self.assertEqual(guard["ExecStartPre"], f"+/bin/bash {GUARD_SETUP} guard-bind")
        self.assertEqual(guard["ExecStopPost"], f"+/bin/bash {GUARD_SETUP} guard-block")
        order = f.order()
        self.assertLess(order.index("write:15-capture-privsep.conf"),
                        order.index("write:29-legacy-tun-guard.conf"))

    def test_privsep_without_a_guard_creates_no_guard_dropin(self):
        f = Fixture()
        installed = f.install()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        self.assertFalse((f.systemd / "aegis-client.service.d/29-legacy-tun-guard.conf").exists())

    def test_guard_installer_writes_the_rendered_dropin(self):
        start = INSTALL.index("install_legacy_tun_guard_unit() {\n")
        body = INSTALL[start:INSTALL.index("\n}\n", start)]
        self.assertIn('render_legacy_tun_guard_client_dropin "$setup" "$state"', body)
        self.assertNotIn("ExecStartPre=/bin/bash ${setup} guard-bind", body)


class WayBack(unittest.TestCase):
    """Stage 3 (D2): the way back from privsep to the root TUN profile.
    Stage 2 measured two failures: the refusal hint named a command that
    tore capture down before refusing, and with --bundle --force the root
    client could not open the runtime-events journal the worker had left
    aegis:aegis 0600 (the root profile has no CAP_DAC_OVERRIDE)."""

    def test_installed_split_refusal_names_a_working_way_back(self):
        stderr = Selection.check(Selection(), 2, privsep="0", resume="1", record=True)
        self.assertIn("--bundle", stderr)
        self.assertIn("--force", stderr)
        self.assertNotIn("re-running 'install.sh client --profile full-wide-tun' without", stderr)

    def preflight(self, choice="upgrade", config="changed", **env):
        f = Fixture()
        if config == "absent":
            f.config.unlink()
        elif config == "example":
            f.config.write_bytes((ROOT / "config.example.toml").read_bytes())
            f.config.chmod(0o600)
        before = {p: p.read_bytes() for p in f.case.rglob("*") if p.is_file()}
        merged = {"FORCE": "0", "AUTO_PROFILE": "0", "BUNDLE_PATH": "", **env}
        result = f.run(f'preflight_client_config_without_bundle "{f.config}" "{choice}"', **merged)
        after = {p: p.read_bytes() for p in f.case.rglob("*") if p.is_file()}
        self.assertEqual(before, after, "the preflight changed a file")
        self.assertEqual(f.order(), [], "the preflight ran a mutation")
        return result

    def test_explicit_profile_without_bundle_refuses_an_existing_config(self):
        result = self.preflight()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("--bundle", result.stderr)
        self.assertIn("--force", result.stderr)
        self.assertIn("has not been changed", result.stderr)

    def test_preflight_admits_every_case_the_later_overwrite_admits(self):
        for kwargs in ({"FORCE": "1"}, {"BUNDLE_PATH": "/bundle"}, {"AUTO_PROFILE": "1"},
                       {"choice": "reinstall"}, {"config": "absent"}):
            with self.subTest(**kwargs):
                result = self.preflight(**kwargs)
                self.assertEqual(result.returncode, 0, result.stderr)
        if sys.platform.startswith("linux"):
            # install_copy_file admits a byte-identical copy (GNU stat).
            result = self.preflight(config="example")
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_preflight_precedes_every_mutation_of_the_client_install(self):
        start = INSTALL.index("\ninstall_client_role() {\n")
        body = INSTALL[start:INSTALL.index("\n}\n", start)]
        call = body.find('preflight_client_config_without_bundle "${config_path}" "${existing_install_choice}"')
        self.assertGreater(call, 0, "install_client_role never runs the preflight")
        for mutation in ('prepare_client_config_boundary "${config_root}"',
                         "deactivate_existing_wide_boot_units",
                         'apply_existing_install_choice "client" "${existing_install_choice}" \\',
                         'install_binary "aegis-client" "aegis-client" "${bin_dir}"\n'):
            self.assertLess(call, body.index(mutation), mutation)

    def root_switch(self, function, dedicated=True):
        f = Fixture()
        (f.case / "state/session.bin").write_text("worker state\n")
        (f.case / "log/runtime-events.jsonl").write_text("{}\n")
        if dedicated:
            (f.systemd / "aegis-client.service.d/10-dedicated-uid.conf").write_text(
                "[Service]\nUser=fixture-service\n")
        record_chown = ('chown() { for arg in "$@"; do [[ "$arg" != /* ]] || '
                        'assert_fixture_path "$arg" || return 90; done; record "chown $*"; }\n')
        result = f.run(record_chown + f'{function} "{f.case}/state" "{f.case}/log/runtime-events.jsonl"',
                       LIVE="1", PRODUCT_MODE="full-wide-tun")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((f.systemd / "aegis-client.service.d/10-dedicated-uid.conf").exists())
        return f, f.order()

    def test_root_tun_switch_returns_the_worker_state_to_root_before_start(self):
        for function in ("install_client_ipv6_tun_dropin", "remove_client_dedicated_uid_dropin"):
            with self.subTest(function=function):
                f, order = self.root_switch(function)
                state = f"chown -h -R -P root:root {f.case}/state"
                events = f"chown -h -R -P root:root {f.case}/log"
                self.assertIn(state, order)
                self.assertIn(events, order)
                # The dedicated client stops first: it cannot create a file
                # owned by its account after the ownership returned to root.
                stop = order.index("systemctl stop aegis-client.service")
                self.assertLess(stop, order.index(state))
                self.assertLess(stop, order.index(events))

    def test_a_root_install_without_a_dedicated_profile_is_not_stopped(self):
        f, order = self.root_switch("install_client_ipv6_tun_dropin", dedicated=False)
        self.assertNotIn("systemctl stop aegis-client.service", order)
        self.assertIn(f"chown -h -R -P root:root {f.case}/state", order)

    def test_root_profiles_pass_the_state_and_journal_paths(self):
        self.assertIn('install_client_ipv6_tun_dropin "${state_dir}" "${runtime_events_path}"', BOUNDARY)
        self.assertEqual(BOUNDARY.count('remove_client_dedicated_uid_dropin "${state_dir}" "${runtime_events_path}"'), 2)


# Inert stand-ins for aegis-wide-disable.sh. systemd keeps the F20 owner, and
# with it aegis-tun0 and ::/1, while the worker's 15-capture-privsep.conf
# Requires= it; stopping the owner removes them (its ExecStopPost teardown).
SYSBIN_TOOLS = ("bash", "sh", "env", "dirname", "basename", "sed", "grep", "rm", "cat",
                "head", "tail", "python3", "mkdir", "mv", "cp", "chmod", "tr", "date",
                "awk", "sort", "uniq", "tee", "sleep", "true", "false", "readlink", "stat",
                "ls", "touch", "wc", "cut", "mktemp", "id", "uname", "printf")
WIDE_TOOLS = {
    "systemctl": r'''#!/bin/bash
printf 'systemctl %s\n' "$*" >> "$CALLS"
case "$1" in
  is-active)
    if [[ -e "$HOST/wide-active" && "$*" == *aegis-wide.service* ]]; then
      [[ "$2" == --quiet ]] || echo active; exit 0
    fi
    [[ "$2" == --quiet ]] || echo inactive; exit 3 ;;
  stop) [[ "$2" != aegis-client-capture.service ]] || rm -f "$HOST/tun" ;;
  restart)
    if [[ "$2" == aegis-client || "$2" == aegis-client.service ]]; then
      if [[ -e "$HOST/etc/systemd/system/aegis-client.service.d/15-capture-privsep.conf" ]]; then
        : > "$HOST/tun"
      else
        rm -f "$HOST/tun"
      fi
    fi ;;
esac
exit 0
''',
    "ip": r'''#!/bin/bash
case "$*" in
  "link show aegis-tun0") [[ -e "$HOST/tun" ]] ;;
  "-o link show") [[ ! -e "$HOST/tun" ]] || echo "9: aegis-tun0: <POINTOPOINT,UP> mtu 1500" ;;
  "-6 route show") [[ ! -e "$HOST/tun" ]] || echo "::/1 dev aegis-tun0 metric 1024 pref medium" ;;
  *) exit 0 ;;
esac
''',
    "iptables": "#!/bin/bash\nexit 1\n",
    "ip6tables": "#!/bin/bash\nexit 1\n",
    "iptables-save": '#!/bin/bash\n[[ ! -e "$HOST/v4-chain" ]] || echo ":AEGIS_WIDE_OUT - [0:0]"\nexit 0\n',
    "ip6tables-save": '#!/bin/bash\n[[ ! -e "$HOST/v6-chain" ]] || echo ":AEGIS_WIDE_V6 - [0:0]"\nexit 0\n',
    "nft": r'''#!/bin/bash
if [[ "$*" == "list tables" ]]; then
  [[ ! -e "$HOST/nft-fails" ]] || exit 1
  [[ ! -e "$HOST/guard-table" ]] || echo "table inet aegis_legacy_tun_guard"
  exit 0
fi
exit 1
''',
    "sysctl": "#!/bin/bash\nexit 0\n",
}
WIDE_HELPERS = {
    "setup-wide-linux-redirect.sh": r'''#!/bin/bash
printf 'redirect %s\n' "$*" >> "$CALLS"
if [[ "${1:-}" == guard-release && -e "$HOST/tun" ]]; then
  echo 'ERROR: capture TUN remains; guard retained' >&2
  exit 1
fi
if [[ "${1:-}" == guard-release ]]; then
  sed -i.bak 's/^armed=1$/armed=0/' "$AEGIS_LEGACY_TUN_GUARD_STATE" && rm -f "$AEGIS_LEGACY_TUN_GUARD_STATE.bak"
  rm -f "$HOST/guard-table"
fi
exit 0
''',
    "setup-wide-linux-tproxy.sh": "#!/bin/bash\nexit 0\n",
    "janitor-wide-linux-tproxy.sh": "#!/bin/bash\nexit 0\n",
    "lib/root-state.sh": r'''
aegis_root_network_preflight() {
  AEGIS_WIDE_RESOLVER_SNAPSHOT="$HOST/var/lib/aegis-install/client/resolver-original.json"
}
aegis_root_read() { cat -- "$1"; }
aegis_root_remove() { rm -f -- "$1"; }
aegis_root_resolver_restore() { :; }
''',
}


class WideDisable(unittest.TestCase):
    """Stage 3 (D3): the documented disconnect restarted only the worker, so
    the F20 owner kept aegis-tun0 and ::/1 and the disconnect failed (stage 2
    a2, 'aegis-tun0 remains after disable'); no supported path could then
    remove a privsep install."""

    def disable(self, privsep):
        temp = Path(tempfile.mkdtemp(prefix="wide-disable-", dir=FIXTURE))
        host, bindir, lib = temp / "host", temp / "bin", temp / "lib"
        for directory in (bindir, lib / "lib", host / "etc/aegis/client",
                          host / "etc/systemd/system/aegis-client.service.d",
                          host / "var/lib/aegis-install/client", host / "run"):
            directory.mkdir(parents=True, exist_ok=True)
        text = (ROOT / "scripts/aegis-wide-disable.sh").read_text()
        for prefix in ("/etc/", "/var/lib/", "/run/"):
            text = text.replace(prefix, str(host) + prefix)
        (lib / "aegis-wide-disable.sh").write_text(text)
        for name, body in WIDE_TOOLS.items():
            (bindir / name).write_text(body)
            (bindir / name).chmod(0o755)
        for name, body in WIDE_HELPERS.items():
            (lib / name).write_text(body)
            (lib / name).chmod(0o755)
        (host / "etc/aegis/client/aegis.toml").write_text(
            '[ingress]\nprimary = "wide"\n\n[ingress.wide]\nenabled = true\nipv6_tun_carried = true\n')
        (host / "var/lib/aegis-install/client/legacy-tun-guard.conf").write_text(
            "schema=aegis_legacy_tun_guard_v1\narmed=1\n")
        dropin = host / "etc/systemd/system/aegis-client.service.d/15-capture-privsep.conf"
        owner = host / "etc/systemd/system/aegis-client-capture.service"
        if privsep:
            dropin.write_text("[Unit]\nRequires=aegis-client-capture.service\n")
            owner.write_text("[Service]\nUser=root\n")
        (host / "tun").write_text("")
        (host / "guard-table").write_text("")
        calls = temp / "calls"
        # Only the stand-ins and plain userland tools are on PATH, so removing
        # a stand-in really removes that inspector (a host nft/systemctl must
        # never satisfy `command -v`).
        sysbin = temp / "sysbin"
        sysbin.mkdir()
        for tool in SYSBIN_TOOLS:
            found = shutil.which(tool)
            if found:
                (sysbin / tool).symlink_to(found)
        self.bindir = bindir
        env = {**os.environ, "HOST": str(host), "CALLS": str(calls),
               "PATH": f"{bindir}:{sysbin}", "AEGIS_WIDE_SKIP_ROOT_CHECK": "1"}
        result = subprocess.run(["/bin/bash", str(lib / "aegis-wide-disable.sh")], env=env,
                                capture_output=True, text=True, timeout=60)
        order = calls.read_text().splitlines() if calls.exists() else []
        self.rerun = lambda: (subprocess.run(["/bin/bash", str(lib / "aegis-wide-disable.sh")], env=env,
                                             capture_output=True, text=True, timeout=60),
                              calls.read_text().splitlines()[len(order):] if calls.exists() else [])
        return result, order, host, dropin, owner

    def test_disconnect_removes_the_split_before_the_guard_release(self):
        result, order, host, dropin, owner = self.disable(privsep=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((host / "tun").exists())
        self.assertFalse(dropin.exists())
        self.assertFalse(owner.exists())
        worker = order.index("systemctl stop aegis-client.service")
        stop_owner = order.index("systemctl stop aegis-client-capture.service")
        reload_at = order.index("systemctl daemon-reload")
        restart = order.index("systemctl restart aegis-client")
        release = order.index("redirect guard-release")
        # Worker, then owner (its stop removes the TUN and routes), then the
        # files; the SOCKS client restarts without the owner; the guard that
        # blocked native egress throughout is released last.
        self.assertLess(worker, stop_owner)
        self.assertLess(stop_owner, reload_at)
        self.assertLess(reload_at, restart)
        self.assertLess(restart, release)
        self.assertIn("removed F20 capture owner", result.stdout + result.stderr)

    def test_a_second_disconnect_is_already_disabled_and_changes_nothing(self):
        # F20 stage 3 guest: a repeat aegis-wide-disable.sh returned rc 1
        # (guard-release on an already removed unit). A host with nothing left
        # to disconnect gets rc 0, a clear message and no mutation at all.
        for privsep in (True, False):
            with self.subTest(privsep=privsep):
                first, _order, host, _dropin, _owner = self.disable(privsep=privsep)
                self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
                second, calls = self.rerun()
                self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
                self.assertIn("already disabled", second.stdout + second.stderr)
                mutations = [c for c in calls if c.startswith("redirect ") or
                             (c.startswith("systemctl ") and c.split()[1] not in ("is-active", "show"))]
                self.assertEqual(mutations, [])

    def test_remaining_or_uninspectable_state_is_not_already_disabled(self):
        # Fail closed: anything left (or any failed inspection) takes the full
        # disconnect path with its residue checks and the guard release.
        residue = {
            "guard-table": lambda host: (host / "guard-table").write_text(""),
            "nft-fails": lambda host: (host / "nft-fails").write_text(""),
            "wide-config": lambda host: (host / "etc/aegis/client/aegis.toml").write_text(
                '[ingress]\nprimary = "wide"\n'),
            "armed-guard": lambda host: (host / "var/lib/aegis-install/client/legacy-tun-guard.conf").write_text(
                "schema=aegis_legacy_tun_guard_v1\narmed=1\n"),
        }
        for name, leave in residue.items():
            with self.subTest(residue=name):
                first, _order, host, _dropin, _owner = self.disable(privsep=True)
                self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
                leave(host)
                second, calls = self.rerun()
                self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
                self.assertNotIn("already disabled", second.stdout + second.stderr)
                self.assertIn("redirect teardown", calls)
                self.assertIn("redirect guard-release", calls)

    def test_a_missing_inspector_is_never_already_disabled(self):
        # The reviewer review of f6d6b392: the fast path skipped an absent nft,
        # iptables-save, ip6tables-save or systemctl, so a host whose nft
        # binary is gone while the kernel guard table remains reported
        # "already disabled" before any teardown. Every inspector must be
        # present and clean; otherwise the full disconnect runs.
        # Each case leaves residue only the missing inspector could see.
        residue = {"nft": "guard-table", "iptables-save": "v4-chain",
                   "ip6tables-save": "v6-chain", "systemctl": "wide-active", "ip": "tun"}
        for tool, flag in residue.items():
            with self.subTest(missing=tool):
                first, _order, host, _dropin, _owner = self.disable(privsep=True)
                self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
                (host / flag).write_text("")
                (self.bindir / tool).unlink()
                second, calls = self.rerun()
                self.assertNotIn("already disabled", second.stdout + second.stderr)
                self.assertIn("redirect teardown", calls)

    def test_root_tun_disconnect_is_unchanged(self):
        result, order, host, _dropin, _owner = self.disable(privsep=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("systemctl stop aegis-client-capture.service", order)
        self.assertNotIn("systemctl stop aegis-client.service", order)
        self.assertIn("systemctl restart aegis-client", order)
        self.assertIn("redirect guard-release", order)


class Purge(unittest.TestCase):
    def test_purge_stops_owner_after_worker_and_removes_its_unit(self):
        purge = (ROOT / "scripts/purge-installed-aegis.sh").read_text()
        worker = purge.index("  stop_disable_unit aegis-client.service\n")
        owner = purge.index("  stop_disable_unit aegis-client-capture.service\n")
        self.assertLess(worker, owner)
        self.assertIn('remove_path "$(path_in_root "/etc/systemd/system/aegis-client-capture.service")"', purge)
        self.assertIn("      aegis-client-capture.service\n", purge)


unittest.main(argv=["f20-installer"], verbosity=2)
PY
