#!/usr/bin/env python3
"""F20 static unit contract: server syscall allowlist, narrow capture owner,
capability-free packet worker.

This is source evidence only. It parses the shipped templates with systemd's
list/reset semantics; `systemd-analyze verify` runs when the host has it and
is otherwise reported as SKIP. Loaded state, native networking operations,
leak capture and rollback remain the separate Linux acceptance gate.
"""

from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SYSTEMD = ROOT / "packaging/systemd"
SERVER = SYSTEMD / "aegis-server.service"
CLIENT = SYSTEMD / "aegis-client.service"
HELPER = SYSTEMD / "aegis-client-capture.service"
WORKER = SYSTEMD / "aegis-client-privsep-worker.conf"
CRATE = ROOT / "aegis-capture-privsep/src/lib.rs"

LIST_KEYS = {
    "AmbientCapabilities", "CapabilityBoundingSet", "SystemCallFilter",
    "RestrictAddressFamilies", "ReadWritePaths", "Environment", "ExecStopPost",
    "ExecStartPre", "After", "Before", "Requires", "Wants", "PartOf",
    "DeviceAllow", "SystemCallArchitectures",
}
NETWORK_ADMIN = {"CAP_NET_ADMIN", "CAP_NET_RAW"}
LEGACY_TEARDOWN = ("/bin/sh -c 'ip -6 route del ::/1 dev aegis-tun0 2>/dev/null; "
                   "ip -6 route del 8000::/1 dev aegis-tun0 2>/dev/null; "
                   "ip link del aegis-tun0 2>/dev/null; true'")


def parse(*paths):
    """Merge unit files in order; list keys reset on empty assignment."""
    merged = {}
    for path in paths:
        section = None
        for raw in path.read_text().splitlines():
            line = raw.strip()
            if not line or line[0] in "#;":
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1]
                continue
            assert section is not None, (path, raw)
            key, separator, value = line.partition("=")
            assert separator, (path, raw)
            values = merged.setdefault(section, {})
            if key in LIST_KEYS:
                if value == "":
                    values[key] = []
                else:
                    values.setdefault(key, []).append(value)
            else:
                values[key] = value
    return merged


def words(entries):
    return {word for entry in entries for word in entry.split()}


def crate_constant(name):
    match = re.search(r'pub const %s: &str = "([^"]+)";' % name, CRATE.read_text())
    assert match, name
    return match.group(1)


class ServerUnit(unittest.TestCase):
    def setUp(self):
        self.service = parse(SERVER)["Service"]

    def test_server_has_an_explicit_syscall_allowlist(self):
        self.assertEqual(self.service.get("SystemCallFilter"),
                         ["@system-service", "~@privileged @resources", "@chown"])
        self.assertEqual(self.service.get("SystemCallErrorNumber"), "EPERM")
        self.assertEqual(self.service.get("SystemCallArchitectures"), ["native"])

    def test_server_keeps_only_low_port_binding(self):
        self.assertEqual(self.service.get("User"), "__AEGIS_SERVER_USER__")
        self.assertEqual(words(self.service["CapabilityBoundingSet"]), {"CAP_NET_BIND_SERVICE"})
        self.assertEqual(words(self.service["AmbientCapabilities"]), {"CAP_NET_BIND_SERVICE"})
        self.assertEqual(self.service.get("NoNewPrivileges"), "true")

    def test_server_kernel_and_namespace_surface_is_closed(self):
        for key, value in (("PrivateDevices", "true"), ("ProtectKernelLogs", "true"),
                           ("ProtectClock", "true"), ("ProtectHostname", "true"),
                           ("RestrictNamespaces", "true"), ("ProtectProc", "invisible"),
                           ("ProtectSystem", "full")):
            self.assertEqual(self.service.get(key), value, key)
        self.assertEqual(words(self.service["RestrictAddressFamilies"]),
                         {"AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK"})


class CaptureOwner(unittest.TestCase):
    def setUp(self):
        self.unit = parse(HELPER)
        self.service = self.unit["Service"]

    def test_owner_is_root_with_only_network_administration(self):
        self.assertEqual(self.service.get("User"), "root")
        self.assertEqual(self.service.get("Group"), "__AEGIS_CAPTURE_WORKER_GROUP__")
        self.assertEqual(words(self.service["CapabilityBoundingSet"]), {"CAP_NET_ADMIN"})
        self.assertEqual(words(self.service["AmbientCapabilities"]), {"CAP_NET_ADMIN"})
        self.assertEqual(self.service.get("NoNewPrivileges"), "yes")
        self.assertEqual(
            self.service.get("ExecStart"),
            "__AEGIS_CLIENT_BIN__ capture-helper serve --worker-user "
            "__AEGIS_CAPTURE_WORKER_USER__ --ifname " + crate_constant("DEFAULT_IFNAME"))

    def test_owner_publishes_only_its_runtime_directory(self):
        runtime = crate_constant("RUNTIME_DIR")
        self.assertEqual("/run/" + self.service.get("RuntimeDirectory"), runtime)
        self.assertEqual(self.service.get("RuntimeDirectoryMode"), "0710")
        self.assertEqual(self.service.get("ProtectSystem"), "strict")
        self.assertNotIn("ReadWritePaths", self.service)
        self.assertEqual(self.service.get("DevicePolicy"), "closed")
        self.assertEqual(self.service.get("DeviceAllow"), ["/dev/net/tun rw"])
        self.assertEqual(words(self.service["RestrictAddressFamilies"]), {"AF_UNIX", "AF_NETLINK"})
        # The owner reads the requesting worker's cgroup through /proc.
        self.assertNotIn("ProtectProc", self.service)

    def test_owner_lifecycle_and_sigkill_teardown(self):
        self.assertEqual(self.service.get("Type"), "notify")
        self.assertEqual(self.service.get("NotifyAccess"), "main")
        self.assertEqual(self.unit["Unit"].get("StopWhenUnneeded"), "yes")
        self.assertIn("aegis-client.service", words(self.unit["Unit"]["Before"]))
        self.assertNotIn("Install", self.unit)
        self.assertEqual(self.service.get("ExecStopPost"), [LEGACY_TEARDOWN])

    def test_owner_syscall_allowlist(self):
        self.assertEqual(self.service.get("SystemCallFilter"),
                         ["@system-service", "~@resources"])
        self.assertEqual(self.service.get("SystemCallErrorNumber"), "EPERM")
        self.assertEqual(self.service.get("SystemCallArchitectures"), ["native"])
        for key in ("ProtectKernelModules", "ProtectKernelLogs", "ProtectControlGroups",
                    "ProtectClock", "ProtectHostname", "RestrictNamespaces",
                    "LockPersonality", "RestrictRealtime", "RestrictSUIDSGID",
                    "MemoryDenyWriteExecute", "PrivateTmp", "ProtectHome",
                    "ProtectKernelTunables"):
            self.assertEqual(self.service.get(key), "yes", key)


class Worker(unittest.TestCase):
    def setUp(self):
        self.merged = parse(CLIENT, WORKER)
        self.service = self.merged["Service"]
        self.dropin = parse(WORKER)

    def test_worker_has_no_network_administration_or_raw_capability(self):
        self.assertEqual(words(self.service["CapabilityBoundingSet"]), {"CAP_NET_BIND_SERVICE"})
        self.assertEqual(words(self.service["AmbientCapabilities"]), {"CAP_NET_BIND_SERVICE"})
        self.assertFalse(words(self.service["CapabilityBoundingSet"]) & NETWORK_ADMIN)
        self.assertEqual(self.service.get("User"), "__AEGIS_CAPTURE_WORKER_USER__")
        self.assertEqual(self.service.get("Group"), "__AEGIS_CAPTURE_WORKER_GROUP__")
        self.assertEqual(self.service.get("NoNewPrivileges"), "yes")

    def test_worker_is_bound_to_the_owner_and_fixed_grant_socket(self):
        unit = self.dropin["Unit"]
        for key in ("Requires", "After", "PartOf"):
            self.assertEqual(unit.get(key), ["aegis-client-capture.service"], key)
        self.assertEqual(self.dropin["Service"].get("Environment"),
                         ["%s=%s" % (crate_constant("GRANT_SOCKET_ENV"), crate_constant("GRANT_SOCKET"))])

    def test_worker_cannot_reach_devices_raw_packets_or_route_teardown(self):
        self.assertEqual(self.service.get("ProtectSystem"), "strict")
        self.assertEqual(self.service.get("PrivateDevices"), "yes")
        self.assertEqual(words(self.service["RestrictAddressFamilies"]),
                         {"AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK"})
        # State replacement preserves its own owner through fchown (no-op for
        # the worker's files); keep @chown while removing the rest of @privileged.
        self.assertEqual(self.service.get("SystemCallFilter"),
                         ["@system-service", "~@privileged @resources", "@chown"])
        self.assertEqual(self.service.get("SystemCallErrorNumber"), "EPERM")
        # The drop-in resets the inherited list: exactly state and events.
        self.assertEqual(self.service.get("ReadWritePaths"),
                         ["__AEGIS_CLIENT_STATE_DIR__ __AEGIS_CLIENT_EVENTS_DIR__"])
        for key in ("ExecStopPost", "ExecStartPre"):
            self.assertNotIn(key, self.dropin["Service"], key)
        for key in ("ProtectKernelLogs", "ProtectClock", "ProtectHostname",
                    "RestrictNamespaces"):
            self.assertEqual(self.service.get(key), "yes", key)
        self.assertEqual(self.service.get("ProtectProc"), "invisible")


class OptionalNativeVerify(unittest.TestCase):
    def test_systemd_analyze_verify_when_available(self):
        tool = shutil.which("systemd-analyze")
        if tool is None:
            self.skipTest("systemd-analyze unavailable on this host (Linux acceptance gate)")
        with tempfile.TemporaryDirectory() as scratch:
            out = Path(scratch)
            for source, name, pairs in (
                (SERVER, "aegis-server.service", {
                    "__AEGIS_SERVER_ENV_FILE__": "/etc/default/aegis-server",
                    "__AEGIS_SERVER_STATE_DIR__": "/var/lib/aegis-server",
                    "__AEGIS_SERVER_BIN__": "/bin/true",
                    "__AEGIS_SERVER_CONFIG__": "/etc/aegis/server/aegis-server.toml",
                    "__AEGIS_SERVER_USER__": "nobody", "__AEGIS_SERVER_GROUP__": "nogroup"}),
                (HELPER, "aegis-client-capture.service", {
                    "__AEGIS_CLIENT_BIN__": "/bin/true",
                    "__AEGIS_CAPTURE_WORKER_USER__": "nobody",
                    "__AEGIS_CAPTURE_WORKER_GROUP__": "nogroup"}),
            ):
                text = source.read_text()
                for needle, value in pairs.items():
                    text = text.replace(needle, value)
                (out / name).write_text(text)
                result = subprocess.run([tool, "verify", str(out / name)],
                                        capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
