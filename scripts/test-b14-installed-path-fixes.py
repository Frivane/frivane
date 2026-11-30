#!/usr/bin/env python3
"""Inert regressions for the B-14 installed-path blockers (7 Nov 2026).

Each test reproduces one defect found by tracing the never-run installed path
(PID1 semantics, sandbox paths, ownership, schema, nft text, lease cost) and
fails on the pre-fix source. No host nft, systemd or network is touched.
"""

import contextlib
import importlib.util
import inspect
import json
import re
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "scripts/lib/aegis_gateway_control.py"
SPEC = importlib.util.spec_from_file_location("aegis_gateway_control", SOURCE)
gw = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gw)
UNITS = ROOT / "packaging/systemd"


def unit_lines(name):
    return [line.strip() for line in (UNITS / name).read_text().splitlines()]


class SandboxAndPid1(unittest.TestCase):
    def test_render_scratch_is_never_under_read_only_etc(self):
        seen = {}

        class Scratch:
            def __init__(self, **kwargs):
                seen.update(kwargs)
            def __enter__(self):
                raise RuntimeError("stop after scratch selection")
            def __exit__(self, *args):
                return False
        source = inspect.getsource(gw.admit_signed_gateway)
        self.assertIn("dir=render_parent or RENDER_SCRATCH)", source)
        self.assertNotIn("client_config.parent) as staged", source)
        # read_root_file refuses a 1777 /tmp ancestor; /run is root 0755.
        self.assertEqual(gw.RENDER_SCRATCH, Path("/run"))
        for name in ("aegis-auto-gateway-apply.service", "aegis-auto-gateway-authority.service",
                     "aegis-auto-gateway-recover.service", "aegis-auto-gateway-optout.service",
                     "aegis-auto-gateway-boot-recover.service",
                     "aegis-auto-gateway-identity.service",
                     "aegis-auto-gateway-sockets.service"):
            with self.subTest(unit=name):
                self.assertIn("PrivateTmp=yes", unit_lines(name))

    def test_dropin_directories_are_created_by_pid1_before_readwritepaths(self):
        expected = ("ConfigurationDirectory=systemd/system/aegis-client.service.d "
                    "systemd/system/aegis-auto-gateway-identity.service.d")
        for name in ("aegis-auto-gateway-apply.service", "aegis-auto-gateway-recover.service",
                     "aegis-auto-gateway-optout.service"):
            with self.subTest(unit=name):
                lines = unit_lines(name)
                self.assertEqual(lines.count(expected), 1)
                self.assertEqual(lines.count("ConfigurationDirectoryMode=0755"), 1)
                self.assertIn("ReadWritePaths=/etc/systemd/system/aegis-client.service.d", lines)

    def test_client_dropin_working_directory_is_bare_and_bind_pairs_split(self):
        cfg = {"client_config": "/etc/aegis/client-gateway.toml"}
        sidecar = {"bundle_dir": "/etc/aegis/gateway-bundle"}
        with mock.patch.object(gw, "signed_sidecar", return_value=sidecar), \
             mock.patch.object(gw, "read_root_file"):
            text = gw.render_gateway_client_exec_dropin(cfg).decode()
        lines = text.splitlines()
        self.assertIn("WorkingDirectory=/run/aegis-gateway-view", lines)
        self.assertIn('BindReadOnlyPaths="' + str(gw.VIEW_CONTENT) +
                      '":"/run/aegis-gateway-view"', lines)
        self.assertIn('BindPaths="' + str(gw.VIEW_STATE_DIR) + '":"/var/lib/aegis-client"', lines)
        self.assertFalse(any(line.startswith('WorkingDirectory="') for line in lines))
        with self.assertRaises(gw.Refused):
            gw.systemd_bare_path("/run/a b")

    def test_packaged_client_unit_is_used_when_no_admin_override_exists(self):
        with tempfile.TemporaryDirectory() as temporary:
            admin = Path(temporary) / "etc.service"
            packaged = Path(temporary) / "usr.service"
            packaged.write_text("x")
            self.assertEqual(gw.installed_client_unit(admin, packaged), packaged)
            admin.write_text("y")
            self.assertEqual(gw.installed_client_unit(admin, packaged), admin)

    def test_packaged_log_level_is_an_inert_baseline_environment(self):
        unit = ("[Service]\nExecStart=/usr/local/bin/aegis-client --config "
                "/etc/aegis/client/aegis.toml --runtime-events-jsonl "
                "/var/log/aegis-client/runtime-events.jsonl\n").encode()
        base = b'[ingress]\nprimary = "socks5"\n'
        cfg = {"client_config": "/etc/aegis/client-gateway.toml"}
        for env, admitted in ((b"# comment\nRUST_LOG=info\n", True),
                              (b"RUST_LOG=aegis_client=debug,info\n", True),
                              (b"AEGIS_FORCE_WIDE=1\n", False),
                              (b"RUST_LOG=info\nLD_PRELOAD=/tmp/x.so\n", False)):
            def read(path, _limit):
                return {str(gw.CLIENT_UNIT): unit,
                        "/etc/aegis/client/aegis.toml": base,
                        "/etc/default/aegis-client": env}[str(path)]
            with self.subTest(env=env), mock.patch.object(gw, "read_root_file", side_effect=read):
                if admitted:
                    gw.safe_baseline_client(cfg)
                else:
                    with self.assertRaises(gw.Refused):
                        gw.safe_baseline_client(cfg)

    def test_identity_writer_admits_only_its_own_readwritepaths_self_bind(self):
        path = Path("/var/lib/aegis-identity/client")
        base = b"22 1 252:0 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n"
        rows = {
            "self": (base + b"77 22 252:0 /var/lib/aegis-identity/client "
                     b"/var/lib/aegis-identity/client rw shared:1 - ext4 /dev/vda1 rw\n", True),
            "alias": (base + b"78 22 252:0 /tmp/evil /var/lib/aegis-identity/client "
                      b"rw shared:1 - ext4 /dev/vda1 rw\n", False),
            "tmpfs": (base + b"79 22 0:55 / /var/lib/aegis-identity/client rw - tmpfs tmpfs rw\n",
                      False),
            "between": (base + b"80 22 252:0 /x /var/lib/aegis-identity rw - ext4 /dev/vda1 rw\n",
                        False)}
        for name, (raw, admitted) in rows.items():
            with self.subTest(case=name), mock.patch.object(gw.Path, "read_bytes",
                                                            return_value=raw):
                if admitted:
                    gw.identity_mount_generation(path)
                else:
                    with self.assertRaises(gw.Refused):
                        gw.identity_mount_generation(path)

    def test_bundle_ready_is_called_without_an_unknown_json_flag(self):
        source = inspect.getsource(gw.renew_identity_closed)
        call = source[source.index('"bundle-ready"'):]
        call = call[:call.index("))")]
        self.assertNotIn('"--json"', call)

    def test_boot_fence_failure_is_wanted_and_leaves_a_forward_only_failsafe(self):
        lines = unit_lines("aegis-auto-gateway-boot-fence.service")
        self.assertIn("WantedBy=sysinit.target", lines)
        self.assertNotIn("RequiredBy=sysinit.target", lines)
        self.assertIn("After=nftables.service ufw.service", lines)
        self.assertEqual(gw.BOOT_FENCE_LINK.parent.name, "sysinit.target.wants")
        pre = [line for line in lines if line.startswith("ExecStartPre=/usr/sbin/nft ")]
        self.assertEqual(len(pre), 1)
        for rules in (pre[0], gw.FAILSAFE_RULES):
            self.assertIn("type filter hook forward priority -400; policy drop;", rules)
            self.assertIn("th dport 53 drop", rules)
            self.assertNotIn("hook output", rules)
            self.assertNotIn("dport 22", rules)
        self.assertLess(lines.index(pre[0]), [i for i, line in enumerate(lines)
                                              if line.startswith("ExecStart=")][0])
        calls = []
        for ready, expected in ((False, ("nft", "-f", "-")),
                                (True, ("nft", "delete", "table"))):
            calls.clear()
            with self.subTest(same_boot_ready=ready), \
                 mock.patch.object(gw, "boot_fence", side_effect=gw.Refused("fence")), \
                 mock.patch.object(gw, "same_boot_ready_emergency", return_value=ready), \
                 mock.patch.object(gw.os, "geteuid", return_value=0), \
                 mock.patch.object(gw, "table_exists", return_value=ready), \
                 mock.patch.object(gw, "run", side_effect=lambda *a, **k: calls.append((a, k))), \
                 mock.patch.object(gw.sys, "argv", ["control", "boot-fence"]):
                with self.assertRaises(gw.Refused):
                    gw.main()
                self.assertEqual(calls[0][0][:3], expected)
        calls.clear()
        with mock.patch.object(gw, "boot_fence"), \
             mock.patch.object(gw.os, "geteuid", return_value=0), \
             mock.patch.object(gw, "table_exists", return_value=True), \
             mock.patch.object(gw, "run", side_effect=lambda *a, **k: calls.append((a, k))), \
             mock.patch.object(gw.sys, "argv", ["control", "boot-fence"]):
            self.assertEqual(gw.main(), 0)
        self.assertEqual(calls[0][0], ("nft", "delete", "table", "inet", gw.FAILSAFE))


class RenewalOrderAndResidue(unittest.TestCase):
    def test_full_renewal_renews_before_the_slow_proof_and_never_under_emergency(self):
        order = []

        @contextlib.contextmanager
        def transaction(_state):
            order.append("transaction")
            yield

        class Generations:
            def __init__(self, values):
                self.values = list(values)
            def read(self):
                order.append("generation")
                return self.values.pop(0)
        events = SimpleNamespace(pending=lambda *_args: order.append("drain"))
        cfg = {"source_hashes": {"x": "y"}, "lan": [{"interface": "b14lan"}],
               "generations": {"b14lan": {"ifindex": 5}}}
        common = (mock.patch.object(gw, "proof_readback", contextlib.nullcontext),
                  mock.patch.object(gw, "table_exists", return_value=False),
                  mock.patch.object(gw, "cheap_renewal",
                                    side_effect=lambda *a: order.append("renew")),
                  mock.patch.object(gw, "live_source_hashes",
                                    side_effect=lambda cfg: (order.append("sources"),
                                                             {"x": "y"})[1]),
                  mock.patch.object(gw, "authority_transaction", side_effect=transaction),
                  mock.patch.object(gw, "admit_live_lan_snapshot",
                                    side_effect=lambda cfg: order.append("topology")),
                  mock.patch.object(gw, "generation",
                                    side_effect=lambda name: (order.append("interfaces"),
                                                              {"ifindex": 5})[1]),
                  mock.patch.object(gw, "verify_owned_policy",
                                    side_effect=lambda cfg, **kw: order.append("policy")),
                  mock.patch.object(gw, "route_readback",
                                    side_effect=lambda: (order.append("routes"), (
                                        "14514:\tfrom all fwmark 0xb14 lookup 45014\n",
                                        "local default dev lo scope host\n"))[1]))
        with contextlib.ExitStack() as stack:
            for patch in common:
                stack.enter_context(patch)
            result = gw.full_renewal(Path("/s"), cfg, {}, None,
                                     Generations([8, 8, 8]), events, 8)
        self.assertEqual(result, 8)
        # The generation is read before the renewal so a foreign commit can
        # refuse without extending the element. On a match, the renewal still
        # precedes the slow proof. Events are drained first.
        self.assertEqual(order, ["drain", "generation", "renew", "generation",
                                 "interfaces", "policy", "routes", "sources",
                                 "transaction", "topology", "generation"])
        with contextlib.ExitStack() as stack:
            for patch in common:
                stack.enter_context(patch)
            with self.assertRaisesRegex(gw.Refused, "changed during its full proof"):
                gw.full_renewal(Path("/s"), cfg, {}, None,
                                Generations([8, 9]), events, 6)
        with mock.patch.object(gw, "table_exists", return_value=True), \
             mock.patch.object(gw, "cheap_renewal") as renew:
            with self.assertRaises(gw.Refused):
                gw.full_renewal(Path("/s"), {}, {}, None, None, events, 0)
            renew.assert_not_called()
        source = inspect.getsource(gw.HeartbeatLease.handle)
        self.assertIn("after = full_proof(state, cfg, generation_reader, after)", source)
        serve = inspect.getsource(gw.serve)
        self.assertIn("if not source_stamps_current(cfg):", serve)
        self.assertIn("commit_activation(state, cfg, request, nft_batch)", serve)
        activation = inspect.getsource(gw.commit_activation)
        self.assertIn('raise Refused("gateway emergency deny is present; no activation")',
                      activation)
        self.assertTrue(gw.ROUTE_EVENT_GROUPS & 0x100 and gw.ROUTE_EVENT_GROUPS & 0x400)

    def test_empty_root_runtime_mount_point_is_residue_not_an_owner(self):
        with tempfile.TemporaryDirectory() as temporary:
            runtime = Path(temporary) / "view"
            with mock.patch.object(gw, "VIEW_RUNTIME", runtime):
                self.assertFalse(gw.view_runtime_owner_present())
                runtime.mkdir(mode=0o755)
                owner = os.getuid() == 0
                self.assertEqual(gw.view_runtime_owner_present(), not owner)
                (runtime / "member").write_text("x")
                self.assertTrue(gw.view_runtime_owner_present())


class Ownership(unittest.TestCase):
    def test_least_privilege_capabilities(self):
        def caps(name):
            row = [line for line in unit_lines(name)
                   if line.startswith("CapabilityBoundingSet=")]
            self.assertEqual(len(row), 1)
            return set(row[0].split("=", 1)[1].split())
        base = {"CAP_NET_ADMIN", "CAP_DAC_READ_SEARCH"}
        self.assertEqual(caps("aegis-auto-gateway-apply.service"), base | {"CAP_CHOWN"})
        self.assertEqual(caps("aegis-auto-gateway-boot-recover.service"), base | {"CAP_CHOWN"})
        self.assertEqual(caps("aegis-auto-gateway-sockets.service"),
                         base | {"CAP_NET_BIND_SERVICE"})
        for name in ("aegis-auto-gateway-authority.service", "aegis-auto-gateway-optout.service",
                     "aegis-auto-gateway-recover.service",
                     "aegis-auto-gateway-boot-fence.service"):
            with self.subTest(unit=name):
                self.assertEqual(caps(name), base)
        # F32's separate Rust writer owns only root-owned identity persistence
        # and ordinary TLS sockets. Kernel leases/routes and private-view
        # publication remain with other owners; granting net_admin/DAC bypass
        # here would undo that separation rather than repair installation.
        self.assertEqual(caps("aegis-auto-gateway-identity.service"), set())
        self.assertIn("AmbientCapabilities=", unit_lines("aegis-auto-gateway-identity.service"))
        for name in os.listdir(UNITS):
            if name.startswith("aegis-auto-gateway-"):
                text = "\n".join(line for line in (UNITS / name).read_text().splitlines()
                                  if not line.lstrip().startswith("#"))
                for forbidden in ("CAP_SYS_PTRACE", "CAP_FOWNER", "CAP_DAC_OVERRIDE"):
                    self.assertNotIn(forbidden, text, name)
        self.assertIn("Group=aegis-gateway", unit_lines("aegis-auto-gateway-sockets.service"))
        self.assertIn("Group=aegis-gateway", unit_lines("aegis-auto-gateway-authority.service"))

    def test_no_other_account_may_hold_the_data_group(self):
        account = SimpleNamespace(pw_uid=997, pw_gid=997, pw_name="aegis-gateway")
        intruder = SimpleNamespace(pw_uid=998, pw_gid=997, pw_name="intruder")
        with mock.patch.object(gw.pwd, "getpwnam", return_value=account), \
             mock.patch.object(gw.pwd, "getpwall", return_value=[account, intruder]), \
             mock.patch.object(gw.grp, "getgrgid", return_value=SimpleNamespace(gr_mem=[])), \
             mock.patch.object(gw.os, "getegid", return_value=997):
            with self.assertRaisesRegex(gw.Refused, "foreign members"):
                gw.publish_private_client_socket(Path("/run/aegis-auto-gateway/x.sock"))

    def test_broker_reply_never_binds_a_host_privileged_port_except_dns(self):
        spec = importlib.util.spec_from_file_location(
            "aegis_gateway_socket_broker", ROOT / "scripts/lib/aegis_gateway_socket_broker.py")
        broker = importlib.util.module_from_spec(spec)
        with mock.patch.dict("sys.modules", {"aegis_gateway_control": gw}):
            spec.loader.exec_module(broker)
        cfg = {"schema": 2, "status": "active", "lease_boot_id": "b",
               "lease_until_monotonic_ns": 400_000_000,
               "lan": [{"client_cidrs": ["10.150.0.10/32"]}]}
        def request(ip, port):
            return {"action": "reply", "bind": {"ip": ip, "port": port},
                    "peer": {"ip": "10.150.0.10", "port": 40000}}
        with mock.patch.object(broker, "host_local_address", return_value=True):
            broker.admit_request(request("10.150.0.1", 53), cfg, 0, "b")
            with self.assertRaises(broker.Refused):
                broker.admit_request(request("10.150.0.1", 22), cfg, 0, "b")
        with mock.patch.object(broker, "host_local_address", return_value=False):
            broker.admit_request(request("10.142.0.10", 7002), cfg, 0, "b")

    def test_private_view_is_written_by_root_then_handed_over_without_fowner(self):
        order = []
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "view"
            account = SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
            payloads = {"bundle/bundle.json": b"{}", "identity/device.key": b"k",
                        "client.toml": b"c"}
            real_fchown, real_chown = os.fchown, os.chown
            real_write = os.write
            with mock.patch.multiple(gw, VIEW_ROOT=root, VIEW_CONTENT=root / "content",
                                     VIEW_STATE_DIR=root / "content/state",
                                     VIEW_LOG_DIR=root / "content/log",
                                     VIEW_JOURNAL=Path(temporary) / "view.json"), \
                 mock.patch.object(gw.pwd, "getpwnam", return_value=account), \
                 mock.patch.object(gw, "private_view_payloads",
                                   return_value=(payloads, {k: Path("/x") for k in payloads})), \
                 mock.patch.object(gw, "read_root_file", return_value=b"src"), \
                 mock.patch.object(gw, "write_state"), \
                 mock.patch.object(gw, "verify_private_view"), \
                 mock.patch.object(gw.Path, "read_text", return_value="boot-id\n"), \
                 mock.patch.object(gw.os, "fchown",
                                   side_effect=lambda fd, u, g: (order.append("fchown"),
                                                                 real_fchown(fd, u, g))), \
                 mock.patch.object(gw.os, "chown",
                                   side_effect=lambda p, u, g, **k: (order.append("chown:" + Path(p).name),
                                                                     real_chown(p, u, g))), \
                 mock.patch.object(gw.os, "write",
                                   side_effect=lambda fd, data: (order.append("write"),
                                                                 real_write(fd, data))[1]):
                gw.stage_private_view({"lan": []})
        writes = [index for index, row in enumerate(order) if row == "write"]
        fchowns = [index for index, row in enumerate(order) if row == "fchown"]
        chowns = [index for index, row in enumerate(order) if row.startswith("chown:")]
        self.assertEqual(len(fchowns), len(payloads))
        # each member is written before its own handover; no directory is
        # handed over until every member is complete (no CAP_DAC_OVERRIDE).
        self.assertTrue(all(any(w < f for w in writes) for f in fchowns))
        self.assertLess(max(writes + fchowns), min(chowns))
        self.assertEqual([order[i] for i in chowns][-1], "chown:content")


class SchemaAndReadback(unittest.TestCase):
    def test_broker_admits_bridge_port_scope_state(self):
        spec = importlib.util.spec_from_file_location(
            "aegis_gateway_socket_broker", ROOT / "scripts/lib/aegis_gateway_socket_broker.py")
        broker = importlib.util.module_from_spec(spec)
        with mock.patch.dict("sys.modules", {"aegis_gateway_control": gw}):
            spec.loader.exec_module(broker)
        listener = {"action": "listener", "listen": {"ip": "0.0.0.0", "port": 15080}}
        for schema, admitted in ((1, True), (2, True), (3, False)):
            cfg = {"schema": schema, "status": "closed", "listen_port": 15080}
            with self.subTest(schema=schema):
                if admitted:
                    broker.admit_request(listener, cfg, 0, "b")
                else:
                    with self.assertRaises(broker.Refused):
                        broker.admit_request(listener, cfg, 0, "b")

    def test_bridge_text_readback_accepts_an_extant_port_by_name(self):
        import aegis_gateway_policy_verify as verifier
        fixture_dir = ROOT / "scripts/tests/fixtures/b14-gateway"
        text = (fixture_dir / "bridge-port-scope-r6-after.txt").read_text().replace(
            "aegis_b14_port_probe", gw.PORT_TABLE)
        nft = json.loads((fixture_dir / "bridge-port-scope-r6-before.json").read_text()
                         .replace("aegis_b14_port_probe", gw.PORT_TABLE))
        cfg = {"schema": 2, "status": "active", "lan": [{"interface": "b14br",
               "client_cidrs": ["10.253.14.2/32"], "port_scopes": [{
                   "port": "b14port", "client_cidrs": ["10.253.14.2/32"],
                   "source_macs": ["02:14:00:00:00:02"]}]}],
               "physical_anchors": {"b14br": {"kind": "bridge", "members": {
                   "b14port": {}, "b14deny": {}}}},
               "generations": {"b14br": {"members": {
                   "b14port": {"ifindex": 4}, "b14deny": {"ifindex": 6}}}}}
        named = text.replace("iif 4 ", 'iif "b14port" ')
        self.assertNotEqual(named, text)
        verifier.bridge_guard_snapshot(nft, named.encode(), cfg)
        with self.assertRaises(verifier.GatewayPolicyRefused):
            verifier.bridge_guard_snapshot(nft, text.replace("iif 4 ", 'iif "b14deny" ').encode(),
                                           cfg)


class Admission(unittest.TestCase):
    def test_running_data_client_is_an_admission_fact_only_at_apply(self):
        calls = []
        with mock.patch.object(gw, "dedicated_client_baseline",
                               side_effect=lambda: calls.append("baseline")), \
             mock.patch.object(gw, "AUTO_ROOTS", ()), mock.patch.object(gw, "AUTO_MARKERS", ()), \
             mock.patch.object(gw, "run", side_effect=lambda *a, **k:
                               "inactive" if a[:2] == ("systemctl", "show") else
                               json.dumps({"nftables": [{"table": {"name": gw.EMERGENCY}}]})):
            gw.admit_dedicated_host(client_baseline=False, allow_emergency=True)
            self.assertEqual(calls, [])
            with self.assertRaises(gw.Refused):
                gw.admit_dedicated_host()  # first apply: emergency table refuses
        source = inspect.getsource(gw.authority_transaction)
        self.assertIn('admit_dedicated_host(client_baseline=action == "apply",', source)
        self.assertIn('allow_emergency=action != "apply")', source)

    def test_peer_identity_is_pidfd_and_pid1_unit_not_proc_exe(self):
        source = inspect.getsource(gw.live_client_peer)
        self.assertNotIn('/exe"', source)
        self.assertNotIn("CLIENT_EXE.stat()", source)
        shown = ("ActiveState=active\nMainPID=42\n"
                 "ControlGroup=/aegisgateway.slice/aegis-client.service\n"
                 f"DropInPaths={gw.CLIENT_DROPIN} {gw.CLIENT_CONFIG_DROPIN}\n"
                 "InvocationID=" + "b" * 32 + "\n"
                 f"FragmentPath={gw.CLIENT_UNIT}\n")
        cgroup = "0::/aegisgateway.slice/aegis-client.service\n"
        with mock.patch.object(gw, "run", return_value=shown), \
             mock.patch.object(gw.Path, "read_text", return_value=cgroup):
            self.assertEqual(gw.client_unit_identity(42)["InvocationID"], "b" * 32)
            for bad in (shown.replace("MainPID=42", "MainPID=43"),
                        shown.replace("InvocationID=" + "b" * 32, "InvocationID="),
                        shown.replace(f"FragmentPath={gw.CLIENT_UNIT}",
                                      "FragmentPath=/run/systemd/system/aegis-client.service")):
                with self.subTest(bad=bad), mock.patch.object(gw, "run", return_value=bad), \
                     self.assertRaises(gw.Refused):
                    gw.client_unit_identity(42)
        with mock.patch.object(gw.Path, "read_text",
                               return_value="0::/system.slice/foreign.service\n"), \
             self.assertRaises(gw.Refused):
            gw.client_unit_identity(42)


class CheapRenewal(unittest.TestCase):
    def test_generation_reply_is_parsed_from_nf_tables_netlink(self):
        reader = gw.NftGeneration.__new__(gw.NftGeneration)
        reader.seq = 0
        sent = []

        class Sock:
            def send(self, data):
                sent.append(data)
            def recv(self, _size):
                attr = struct.pack("=HH", 8, gw.NFTA_GEN_ID) + struct.pack(">I", 4242)
                body = struct.pack("=BBH", 0, 0, 0) + attr
                return struct.pack("=IHHII", 16 + len(body),
                                   (gw.NFNL_SUBSYS_NFTABLES << 8) | gw.NFT_MSG_NEWGEN, 0,
                                   reader.seq, 0) + body
        reader.sock = Sock()
        self.assertEqual(reader.read(), 4242)
        length, kind, flags, seq, _ = struct.unpack_from("=IHHII", sent[0])
        self.assertEqual((kind, flags, seq), ((10 << 8) | 16, 1, 1))

    def test_renewal_path_spawns_no_subprocess_and_takes_only_the_state_lock(self):
        cfg = {"lan": [{"interface": "b14lan"}], "generations": {"b14lan": {"ifindex": 9}}}
        batches = []
        nft = SimpleNamespace(run=batches.append)
        heartbeat = {"boot_id": "x", "deadline_monotonic_ns": 1}

        @contextlib.contextmanager
        def lock(_state):
            yield
        with mock.patch.object(gw, "lease_lock", side_effect=lock), \
             mock.patch.object(gw, "authority_transaction",
                               side_effect=AssertionError("full transaction")), \
             mock.patch.object(gw, "checked_ack_deadline", return_value=500), \
             mock.patch.object(gw, "write_state"), \
             mock.patch.object(gw.subprocess, "run", side_effect=AssertionError("subprocess")), \
             mock.patch.object(gw, "run", side_effect=AssertionError("nft CLI")):
            gw.cheap_renewal(Path("/state"), cfg, heartbeat, nft)
        self.assertEqual(batches, [
            "delete element inet aegis_b14_gateway live_ifindex { 9 }\n"
            "add element inet aegis_b14_gateway live_ifindex { 9 timeout 500ms }\n"])
        self.assertEqual(cfg["lease_boot_id"], "x")

    def test_serve_runs_full_admission_on_events_generation_or_age(self):
        source = inspect.getsource(gw.HeartbeatLease.handle)
        self.assertIn("time.monotonic() - full_at >= FULL_RECHECK_SECONDS", source)
        self.assertIn("route_events.pending()", source)
        self.assertIn("generation_reader.read() != expected_generation", source)
        self.assertIn("accounted_renewal", source)
        serve = inspect.getsource(gw.serve)
        self.assertIn("client_cgroup_exact(pid)", serve)
        self.assertIn("lease.handle(heartbeat)", serve)
        self.assertEqual(gw.FULL_RECHECK_SECONDS, 30.0)
        self.assertEqual(gw.PROOF_DEADLINE_SECONDS, 2.0)

    def test_route_events_report_any_pending_message(self):
        events = gw.RouteEvents.__new__(gw.RouteEvents)
        queue = [b"x", BlockingIOError()]

        class Sock:
            def recv(self, _size):
                item = queue.pop(0)
                if isinstance(item, BaseException):
                    raise item
                return item
        events.sock = Sock()
        self.assertTrue(events.pending())
        queue.append(BlockingIOError())
        self.assertFalse(events.pending())


class ClientSandboxNamespace(unittest.TestCase):
    def test_client_sandbox_hides_pid1_runtime_with_a_mountable_mask(self):
        # KVM r1 (systemd 255, Ubuntu 24.04): InaccessiblePaths=/run/systemd
        # made every aegis-client start exit 226/NAMESPACE. The data process
        # must still see no PID1, journal, resolver or D-Bus socket, so
        # /run/systemd is replaced by an empty read-only tmpfs instead.
        lines = unit_lines("aegis-client-gateway-slice.conf")
        rows = [line.split("=", 1)[1].split() for line in lines
                if line.startswith("InaccessiblePaths=")]
        entries = [entry for row in rows for entry in row]
        self.assertFalse([entry for entry in entries
                          if entry.lstrip("-") == "/run/systemd"
                          or entry.lstrip("-").startswith("/run/systemd/")])
        self.assertEqual([line for line in lines
                          if line.startswith("TemporaryFileSystem=")],
                         ["TemporaryFileSystem=/run/systemd:ro"])
        self.assertIn("/run/dbus", entries)
        for optional in ("-/run/docker.sock", "-/run/containerd", "-/run/podman",
                         "-/run/NetworkManager", "-/run/udev", "-/run/polkit-1"):
            self.assertIn(optional, entries)


class BaselineClient(unittest.TestCase):
    """KVM r1: a DEB-only gateway host has no /etc/aegis/client/aegis.toml,
    so apply failed with a bare ENOENT and the operator had to hand-write
    the inert baseline. Enrollment now creates it (under its journal, bound
    to its nonce) and abort/uninstall removes only that unchanged file."""

    ENV = b"RUST_LOG=info\n"
    NONCE = "0b14" * 6

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name) / "client" / "aegis.toml"
        self.cfg = {"client_config": "/etc/aegis/client-gateway.toml"}

    def reader(self, path, _limit):
        if str(path) == "/etc/default/aegis-client":
            return self.ENV
        return Path(path).read_bytes()

    def patches(self):
        # The temporary tree stands in for root-owned /etc/aegis/client; the
        # root-ancestry walk itself is covered separately below.
        def held(path, create_leaf=False):
            if create_leaf:
                path.mkdir(mode=0o755, exist_ok=True)
            return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(gw, "baseline_client_path",
                                              return_value=self.base))
        stack.enter_context(mock.patch.object(gw, "read_root_file", side_effect=self.reader))
        stack.enter_context(mock.patch.object(gw, "held_root_directory", side_effect=held))
        stack.enter_context(mock.patch.object(gw, "BASELINE_OWNER_UID", os.getuid()))
        return stack

    def test_absent_baseline_is_created_exactly_once_as_inert_socks(self):
        with self.patches():
            proof = gw.ensure_baseline_client(self.cfg, self.NONCE)
            self.assertTrue(proof["created"])
            self.assertEqual(self.base.read_bytes(), gw.baseline_client_bytes(self.NONCE))
            self.assertIn(self.NONCE.encode(), self.base.read_bytes())
            self.assertEqual(self.base.stat().st_mode & 0o777, 0o644)
            self.assertEqual(gw.tomllib.loads(self.base.read_text()),
                             {"ingress": {"primary": "socks5"}})
            again = gw.ensure_baseline_client(self.cfg, "1" * 24)
            self.assertFalse(again["created"])
            self.assertEqual(again["config_sha256"], proof["config_sha256"])

    def test_existing_admin_baseline_is_never_rewritten(self):
        self.base.parent.mkdir(mode=0o755)
        admin = b'# admin\n[ingress]\nprimary = "socks5"\n'
        self.base.write_bytes(admin)
        with self.patches():
            self.assertFalse(gw.ensure_baseline_client(self.cfg, self.NONCE)["created"])
        self.assertEqual(self.base.read_bytes(), admin)
        self.base.write_bytes(b'[ingress]\nprimary = "wide"\n')
        with self.patches(), self.assertRaises(gw.Refused):
            gw.ensure_baseline_client(self.cfg, self.NONCE)

    def test_missing_baseline_refuses_clearly_at_apply(self):
        with self.patches(), self.assertRaisesRegex(gw.Refused, "local SOCKS baseline client config"):
            gw.safe_baseline_client(self.cfg)

    def test_retire_removes_only_this_enrollments_unchanged_baseline(self):
        self.base.parent.mkdir(mode=0o755)
        mine = gw.baseline_client_bytes(self.NONCE)
        for content, removed in ((mine, True),
                                 (mine + b"[relay]\n", False),
                                 (gw.baseline_client_bytes("2" * 24), False),
                                 (b'[ingress]\nprimary = "socks5"\n', False)):
            self.base.write_bytes(content)
            with self.subTest(removed=removed, size=len(content)), self.patches():
                self.assertEqual(gw.retire_baseline_client(self.NONCE), removed)
                self.assertEqual(self.base.exists(), not removed)
        with self.patches():
            self.assertFalse(gw.retire_baseline_client(self.NONCE))
        # An admin symlink in its place is never followed or removed.
        target = self.base.with_name("admin.toml")
        target.write_bytes(mine)
        self.base.unlink(missing_ok=True)
        self.base.symlink_to(target)
        with self.patches():
            self.assertFalse(gw.retire_baseline_client(self.NONCE))
        self.assertTrue(self.base.is_symlink())

    def test_creation_walks_only_existing_root_owned_ancestry(self):
        with self.assertRaisesRegex(gw.Refused, "missing its parent"):
            gw.held_root_directory(Path("/nonexistent-b14-parent/client"), create_leaf=True)
        with self.assertRaises(gw.Refused):
            gw.baseline_client_bytes("not-a-nonce")


SANDBOX_SOURCE = ROOT / "scripts/lib/aegis_gateway_client_sandbox.py"
SANDBOX_SPEC = importlib.util.spec_from_file_location("aegis_gateway_client_sandbox",
                                                      SANDBOX_SOURCE)
sandbox = importlib.util.module_from_spec(SANDBOX_SPEC)
SANDBOX_SPEC.loader.exec_module(sandbox)


class FirstStartOrdering(unittest.TestCase):
    """KVM r1: the data client started 21 ms after the broker unit and failed
    with ENOENT on the broker socket, spending one of its 5 restarts / 30 s."""

    def sockets(self):
        # AF_UNIX paths are short; a long per-user temp root would not fit.
        directory = Path(tempfile.mkdtemp(dir="/tmp", prefix="b14s"))
        self.addCleanup(shutil.rmtree, directory, True)
        paths, held = [], []
        for name in ("a.sock", "f.sock"):
            path = directory / name
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(str(path))
            os.chmod(path, 0o700)
            held.append(listener)
            paths.append(path)
        self.addCleanup(lambda: [s.close() for s in held])
        return paths

    def test_client_waits_for_both_published_helper_sockets(self):
        import threading
        paths = self.sockets()
        group = os.stat(paths[0]).st_gid
        timer = threading.Timer(0.2, lambda: [os.chmod(path, 0o660) for path in paths])
        timer.start()
        self.addCleanup(timer.cancel)
        start = time.monotonic()
        sandbox.wait_for_helpers(paths, seconds=5, owner=os.getuid(), group=group)
        self.assertGreaterEqual(time.monotonic() - start, 0.15)

    def test_unpublished_or_foreign_helper_refuses_within_its_bound(self):
        paths = self.sockets()
        group = os.stat(paths[0]).st_gid
        start = time.monotonic()
        with self.assertRaises(sandbox.Refused):
            sandbox.wait_for_helpers(paths, seconds=0.3, owner=os.getuid(), group=group)
        self.assertLess(time.monotonic() - start, 2)
        for path in paths:
            os.chmod(path, 0o660)
        with self.assertRaises(sandbox.Refused):
            sandbox.wait_for_helpers(paths, seconds=0.2, owner=os.getuid() + 1, group=group)
        regular = paths[0].with_name("plain")
        regular.write_bytes(b"")
        with self.assertRaises(sandbox.Refused):
            sandbox.wait_for_helpers((regular,), seconds=1, owner=os.getuid(), group=group)

    def test_sandbox_waits_before_confinement_and_exec(self):
        order = []
        with mock.patch.object(sandbox.sys, "argv", ["sandbox", "/run/v/bundle", "/run/v/c.toml"]), \
             mock.patch.object(sandbox.os, "geteuid", return_value=988), \
             mock.patch.object(sandbox, "require_capless_status",
                               side_effect=lambda: order.append("caps")), \
             mock.patch.object(sandbox, "wait_for_helpers",
                               side_effect=lambda: order.append("wait")), \
             mock.patch.object(sandbox, "checked_paths", return_value=()), \
             mock.patch.object(sandbox, "restrict", side_effect=lambda _p: order.append("landlock")), \
             mock.patch.object(sandbox.os, "execv", side_effect=lambda *_a: order.append("exec")):
            sandbox.main()
        self.assertEqual(order, ["caps", "wait", "landlock", "exec"])


class RebootStartsStagedClient(unittest.TestCase):
    """KVM r1: after a reboot the authority and broker came back but nothing
    started the data client, so the gateway stayed CLOSED indefinitely."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.stage = root / "client-stage.json"
        self.dropin = root / "40-gateway-slice.conf"
        self.command = root / "41-gateway-config.conf"
        self.intent = root / "optout-actors.json"
        for path in (self.stage, self.dropin, self.command):
            path.write_text("{}")
        self.status = "closed"
        self.unit = b"[Service]\nExecStart=/usr/local/bin/aegis-client\n"
        self.unit_hash = __import__("hashlib").sha256(self.unit).hexdigest()
        self.show = {"ActiveState": "inactive", "Job": "",
                     "DropInPaths": f"{self.dropin} {self.command}",
                     "FragmentPath": str(gw.CLIENT_UNIT), "NeedDaemonReload": "no"}

    def started(self):
        calls = []

        def run(*args, **_kwargs):
            calls.append(args)
            if args[:2] == ("systemctl", "show"):
                return "".join(f"{key}={value}\n" for key, value in self.show.items())
            return ""
        with mock.patch.object(gw, "CLIENT_STAGE", self.stage), \
             mock.patch.object(gw, "CLIENT_DROPIN", self.dropin), \
             mock.patch.object(gw, "CLIENT_CONFIG_DROPIN", self.command), \
             mock.patch.object(gw, "OPTOUT_ACTORS", self.intent), \
             mock.patch.object(gw, "read_root_file", side_effect=self.read), \
             mock.patch.object(gw, "run", side_effect=run):
            result = gw.start_staged_gateway_client(Path("/state"))
        starts = [call for call in calls if "start" in call]
        return result, starts, calls

    def read(self, path, _limit):
        if path == gw.CLIENT_UNIT:
            return self.unit
        return json.dumps({"status": self.status, "source_hashes":
                           {str(gw.CLIENT_UNIT): self.unit_hash}}).encode()

    def test_staged_inactive_or_failed_client_is_queued_once(self):
        result, starts, _ = self.started()
        self.assertTrue(result)
        self.assertEqual(starts, [("systemctl", "--no-block", "start", "aegis-client.service")])
        self.show["ActiveState"] = "failed"
        result, starts, calls = self.started()
        self.assertTrue(result)
        self.assertIn(("systemctl", "reset-failed", "aegis-client.service"), calls)

    def test_running_foreign_unstaged_or_opted_out_client_is_not_started(self):
        cases = []
        self.show["ActiveState"] = "active"
        cases.append(self.started())
        self.show["ActiveState"] = "inactive"
        self.show["DropInPaths"] = f"{self.dropin} {self.command} /run/systemd/system/x.conf"
        cases.append(self.started())
        self.show["DropInPaths"] = f"{self.dropin} {self.command}"
        self.status = "closing_units"
        cases.append(self.started())
        self.status = "closed"
        self.intent.write_text("{}")
        cases.append(self.started())
        self.intent.unlink()
        for key, value in (("FragmentPath", "/run/systemd/transient/aegis-client.service"),
                           ("NeedDaemonReload", "yes"), ("Job", "77")):
            original = self.show[key]
            self.show[key] = value
            cases.append(self.started())
            self.show[key] = original
        self.unit_hash = "0" * 64
        cases.append(self.started())
        self.dropin.unlink()
        cases.append(self.started())
        for result, starts, _ in cases:
            self.assertFalse(result)
            self.assertEqual(starts, [])

    def test_active_or_deactivating_is_retried_after_the_stop(self):
        for state in ("active", "activating", "deactivating"):
            self.show["ActiveState"] = state
            result, starts, _calls = self.started()
            self.assertIsNone(result)
            self.assertEqual(starts, [])
        self.show["ActiveState"] = "inactive"
        self.show["Job"] = "77"
        result, starts, _calls = self.started()
        self.assertIsNone(result)
        self.assertEqual(starts, [])
        self.assertEqual(gw.staged_client_requeue("failed", ""), "reset-failed")
        self.assertEqual(gw.staged_client_requeue("inactive", ""), "start")
        self.assertEqual(gw.SYSTEMD_RESTART_STEPS, 254)

    def test_queueing_holds_the_transaction_lock_and_never_raises(self):
        held = []

        @contextlib.contextmanager
        def transaction(state, **_kwargs):
            held.append(state)
            yield

        with mock.patch.object(gw, "authority_transaction", transaction), \
             mock.patch.object(gw, "start_staged_gateway_client",
                               side_effect=lambda state: bool(held)) as start:
            self.assertTrue(gw.start_staged_gateway_client_best_effort(Path("/state")))
            start.assert_called_once()
        for error in (gw.Refused("boot"), OSError("pid1"), subprocess.TimeoutExpired("x", 2)):
            with mock.patch.object(gw, "authority_transaction", transaction), \
                 mock.patch.object(gw, "start_staged_gateway_client", side_effect=error):
                self.assertFalse(gw.start_staged_gateway_client_best_effort(Path("/state")))

    def test_authority_queues_the_client_only_after_publishing_its_socket(self):
        source = inspect.getsource(gw.serve)
        publish = source.index("publish_private_client_socket(socket_path)")
        listen = source.index("listener.listen(1)")
        start = source.index("start_staged_gateway_client_best_effort(state)")
        loop = source.index("while True:")
        self.assertLess(publish, start)
        self.assertLess(listen, start)
        self.assertLess(start, loop)
        self.assertIn("start_staged_gateway_client_best_effort(state)", source[loop:])
        self.assertIn("LISTENER_REQUEUE_SECONDS", source)
        self.assertIn("emergency=not periodic_close", source)


class LinkChurnIsAClose(unittest.TestCase):
    """KVM r2: a LAN port flap during an active lease made the full proof's
    owned-policy readback see a changed interface generation, classify it as
    foreign drift and install an unjournaled emergency deny that only manual
    forensic recovery removes. Churn must end the grant (a normal close and
    a later rebind), never the emergency path."""

    def test_changed_interface_generation_closes_without_emergency(self):
        cfg = {"lan": [{"interface": "b14lan"}],
               "generations": {"b14lan": {"ifindex": 5}},
               "source_hashes": {"s": "1"}, "policy_sha256": "a" * 64}
        calls = []

        def run(*args, input_text=None, **_kwargs):
            calls.append((args, input_text))
            raise gw.Refused("no kernel in this test")
        with mock.patch.object(gw, "proof_readback", contextlib.nullcontext), \
             mock.patch.object(gw, "table_exists", return_value=False), \
             mock.patch.object(gw, "generation", return_value={"ifindex": 6}), \
             mock.patch.object(gw, "live_source_hashes", return_value={"s": "1"}), \
             mock.patch.object(gw, "emergency_rules", return_value="EMERGENCY-DENY"), \
             mock.patch.object(gw, "run", side_effect=run):
            with self.assertRaisesRegex(gw.Refused, "interface generation changed"):
                gw.full_proof(Path("/state"), cfg, SimpleNamespace(read=lambda: 1), 1)
        self.assertFalse([c for c in calls if c[1] == "EMERGENCY-DENY"],
                         "link churn installed the emergency deny")


class StaleTransactionRetirement(unittest.TestCase):
    """KVM r2c: after an authority restart killed a transaction, the stale
    journal (5.7 KB with the current 37 pinned sources) exceeded the 4 KiB
    read bound of its own retirement, so every later transaction refused and
    the gateway stayed closed until manual recovery."""

    def test_a_full_size_stale_journal_from_a_dead_process_is_archived(self):
        with tempfile.TemporaryDirectory() as raw:
            journal = Path(raw) / "gateway-b14.transaction.json"
            row = {"schema": "aegis_b14_transaction_v1", "boot_id": "other-boot",
                   "pid": 4242, "start": 7, "source_hashes":
                   {f"/usr/local/lib/aegis/helpers/lib/source-{i:02d}.py": "a" * 64
                    for i in range(40)}}
            journal.write_text(json.dumps(row))
            self.assertGreater(journal.stat().st_size, 4096)
            original = Path.read_text

            def boot(path, *args, **kwargs):
                if str(path) == "/proc/sys/kernel/random/boot_id":
                    return "this-boot\n"
                return original(path, *args, **kwargs)
            with mock.patch.object(gw, "read_root_file",
                                   side_effect=lambda path, limit: (
                                       path.read_bytes() if path.stat().st_size <= limit
                                       else (_ for _ in ()).throw(gw.Refused("unbounded")))), \
                 mock.patch.object(Path, "read_text", boot):
                gw.retire_stale_transaction(journal)
            self.assertFalse(journal.exists())
            self.assertEqual(len(list(Path(raw).glob("*.failed.*"))), 1)


class BootFenceFailsafeSyntax(unittest.TestCase):
    """KVM r2d: after a reboot the boot fence's single-line nft load failed
    ("syntax error, unexpected chain"): on one line, nft needs ';' after each
    chain block. The fence, its forward-only failsafe and boot recovery all
    failed, so the gateway never came back after a reboot (closed: forwarding
    stayed off). Checked with `nft -c` on the Ubuntu 24.04 guest."""

    def test_one_line_failsafe_separates_chain_blocks(self):
        lines = unit_lines("aegis-auto-gateway-boot-fence.service")
        pre = [line for line in lines if line.startswith("ExecStartPre=/usr/sbin/nft ")][0]
        rule = pre.split(" ", 1)[1].strip().strip('"').replace('\\"', '"')
        self.assertIsNone(re.search(r"\}\s*chain", rule), rule)
        self.assertIn("policy drop; }; chain input {", rule)
        self.assertTrue(rule.endswith("th dport 53 drop; }; }"), rule)
        # Same rules as the Python fallback, modulo the one-line separators.
        flat = " ".join(line.strip() for line in gw.FAILSAFE_RULES.splitlines() if line.strip())
        canon = lambda text: re.sub(r"\s+", " ", text.replace(";", " ; ")).replace(" ; }", " }").strip()
        self.assertEqual(canon(rule.replace("};", "}")), canon(flat.replace("};", "}")))



class RebootRebindsAfterIdentityWrite(unittest.TestCase):
    """KVM r2e: every reboot after a normal apply refused boot recovery with
    "gateway identity stage physical custody changed". The identity stage
    journal sealed the identity directory's ctime and roster at staging; the
    identity writer (renew --if-due, bundle-ready) then legitimately created
    and removed temp entries there, so ctime moved. Recovery, opt-out and
    apply all refused afterwards and the gateway stayed closed. Renewal and
    closing already bind only the directory's dev/inode; the live roster is
    validated by identity_directory_custody itself (only the writer's exact
    bundle-profile.sha256.b14-write may sit beside the roster). The full
    rebind with a drifted ctime is covered in test-b14-gateway-control.py."""

    PREVIOUS = "11111111-1111-1111-1111-111111111111"
    CURRENT = "22222222-2222-2222-2222-222222222222"

    def rebind(self, live_custody):
        import hashlib
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            files = {name: root / name for name in (
                "client-stage.json", "identity-stage.json", "config.toml", "sidecar.json",
                "identity.service", "client-dropin-source.conf", "prior-boot.json")}
            (root / "client.d").mkdir()
            (root / "identity.d").mkdir()
            dropins = {"client": root / "client.d/40-gateway-slice.conf",
                       "config": root / "client.d/41-gateway-config.conf",
                       "identity": root / "identity.d/40-writepath.conf"}
            for path in list(files.values()) + list(dropins.values()):
                path.write_bytes(b"x")
            files["config.toml"].write_bytes(b"config")
            files["sidecar.json"].write_bytes(b"sidecar")
            files["identity.service"].write_bytes(b"unit")
            files["prior-boot.json"].write_text(json.dumps({"owner_boot_id": self.PREVIOUS}))
            sha = lambda data: hashlib.sha256(data).hexdigest()
            row = {"schema": "aegis_b14_identity_stage_v1", "status": "ready",
                   "boot_id": self.PREVIOUS, "identity_dir": "/var/lib/aegis-identity/client",
                   "identity_dev": 64769, "identity_ino": 262365,
                   "identity_ctime_ns": 1794119581008000000,
                   "identity_roster": [".lock", "bundle-profile.sha256", "device.key", "device.pem",
                                       "identity.json"],
                   "parent_created": False, "unit_sha256": sha(b"unit"),
                   "dropin_sha256": sha(b"DROPIN"), "sidecar_sha256": sha(b"sidecar"),
                   "config_sha256": sha(b"config"), "parent_dev": -1, "parent_ino": -1,
                   "temp_name": gw.IDENTITY_DROPIN_TEMP}
            files["identity-stage.json"].write_text(json.dumps(row))
            cfg = {"owner_boot_id": self.CURRENT, "boot_recovery_nonce": "n" * 32}
            with mock.patch.multiple(
                    gw, CLIENT_STAGE=files["client-stage.json"],
                    IDENTITY_STAGE=files["identity-stage.json"],
                    CLIENT_DROPIN=dropins["client"], CLIENT_CONFIG_DROPIN=dropins["config"],
                    IDENTITY_DROPIN=dropins["identity"], CONFIG_PATH=files["config.toml"],
                    SIGNED_GATEWAY_PATH=files["sidecar.json"],
                    IDENTITY_UNIT=files["identity.service"],
                    CLIENT_DROPIN_SOURCE=files["client-dropin-source.conf"]), \
                 mock.patch.object(gw, "read_root_file",
                                   side_effect=lambda path, limit: Path(path).read_bytes()), \
                 mock.patch.object(gw, "boot_archive_path",
                                   return_value=files["prior-boot.json"]), \
                 mock.patch.object(gw, "dedicated_client_baseline", return_value="baseline"), \
                 mock.patch.object(gw, "signed_sidecar", return_value={
                     "identity_dir": "/var/lib/aegis-identity/client"}), \
                 mock.patch.object(gw, "identity_directory_custody", return_value=live_custody), \
                 mock.patch.object(gw, "render_identity_write_dropin", return_value=b"DROPIN"):
                gw.rebind_cold_stage_journals(cfg)

    def test_moved_identity_directory_ctime_does_not_block_reboot_recovery(self):
        # Same directory (dev/inode); ctime moved and the roster grew during a
        # legitimate renewal. The custody check passes and the rebind proceeds
        # to the drop-in parent check (which this fixture fails on purpose).
        live = (64769, 262365, 1794120551381000000,
                [".lock", "bundle-profile.sha256", "device.key", "device.pem", "identity.json",
                 "online-request.json"])
        with self.assertRaisesRegex(gw.Refused, "staged unit parent or roster changed"):
            self.rebind(live)

    def test_a_replaced_identity_directory_still_refuses(self):
        for live in ((64769, 999999, 1794119581008000000,
                      [".lock", "bundle-profile.sha256", "device.key", "device.pem",
                       "identity.json"]),
                     (1, 262365, 1794119581008000000,
                      [".lock", "bundle-profile.sha256", "device.key", "device.pem",
                       "identity.json"])):
            with self.subTest(live=live[:2]):
                with self.assertRaisesRegex(gw.Refused, "identity stage physical custody changed"):
                    self.rebind(live)



class SecondOptoutInOneBootRetiresItsOwnView(unittest.TestCase):
    """KVM r2g A10: A09 opted out (view archived under a tag = digest of the
    view journal), the revocation case re-applied in the same boot, and the
    uninstall's opt-out then refused "private view archive target already
    exists": the re-staged journal was byte-identical, so its archive name
    collided with the first one. Each staging must retire to its own archive."""

    def stage_and_retire(self, temporary):
        root = Path(temporary) / "gateway-b14-private-view"
        journal = Path(temporary) / "gateway-b14.private-view.json"
        account = SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
        payloads = {"bundle/bundle.json": b"{}", "identity/device.key": b"k",
                    "client.toml": b"c"}
        def read_root(path, _limit):
            return Path(path).read_bytes() if Path(path) == journal else b"src"
        with mock.patch.multiple(gw, VIEW_ROOT=root, VIEW_CONTENT=root / "content",
                                 VIEW_STATE_DIR=root / "content/state",
                                 VIEW_LOG_DIR=root / "content/log", VIEW_JOURNAL=journal,
                                 STATE=Path(temporary) / "absent-state.json"), \
             mock.patch.object(gw.pwd, "getpwnam", return_value=account), \
             mock.patch.object(gw, "private_view_payloads",
                               return_value=(payloads, {k: Path("/x") for k in payloads})), \
             mock.patch.object(gw, "read_root_file", side_effect=read_root), \
             mock.patch.object(gw, "verify_private_view"), \
             mock.patch.object(gw, "table_exists", return_value=False), \
             mock.patch.object(gw.Path, "read_text", return_value="boot-id\n"), \
             mock.patch.object(gw.os, "fchown"), mock.patch.object(gw.os, "chown"):
            gw.stage_private_view({"lan": []})
            gw.finalize_private_view_archive()
        return sorted(item.name for item in Path(temporary).iterdir())

    def test_reapply_in_the_same_boot_retires_to_a_distinct_archive(self):
        with tempfile.TemporaryDirectory() as temporary:
            first = self.stage_and_retire(temporary)
            second = self.stage_and_retire(temporary)
        views = [name for name in second if name.startswith("gateway-b14-private-view.retired.")]
        journals = [name for name in second
                    if name.startswith("gateway-b14.private-view.json.retired.")]
        self.assertEqual(len(first), 2)
        self.assertEqual((len(views), len(journals)), (2, 2), second)
        tags = {name.rsplit(".", 1)[1] for name in views}
        self.assertEqual(tags, {name.rsplit(".", 1)[1] for name in journals})
        self.assertTrue(all(re.fullmatch(r"[0-9a-f]{24}", tag) for tag in tags))



class RemovedRouteRuleIsAClose(unittest.TestCase):
    """KVM O2 (r2d..r2j A07 member-replace): systemd-networkd re-enslaved lan1
    in ~16 ms and, with its default ManageForeignRoutingPolicyRules=yes,
    deleted the gateway's TPROXY rule (priority 14514 fwmark 0xb14 lookup
    45014). The generation was unchanged, so the lease stayed up while every
    marked packet had no local route (blackhole >=14 s until a restart).
    The full proof must see the missing rule and close normally (the next
    activation reinstalls it), never keep the lease or take the emergency
    path."""

    def proof(self, rules, routes):
        cfg = {"lan": [{"interface": "b14lan"}],
               "generations": {"b14lan": {"ifindex": 5}},
               "source_hashes": {"s": "1"}, "policy_sha256": "a" * 64}
        calls = []
        def run(*args, input_text=None, **_kwargs):
            calls.append((args, input_text))
            return ""
        with mock.patch.object(gw, "proof_readback", contextlib.nullcontext), \
             mock.patch.object(gw, "table_exists", return_value=False), \
             mock.patch.object(gw, "generation", return_value={"ifindex": 5}), \
             mock.patch.object(gw, "verify_owned_policy"), \
             mock.patch.object(gw, "live_source_hashes", return_value={"s": "1"}), \
             mock.patch.object(gw, "authority_transaction"), \
             mock.patch.object(gw, "admit_live_lan_snapshot"), \
             mock.patch.object(gw, "route_readback", return_value=(rules, routes)), \
             mock.patch.object(gw, "emergency_rules", return_value="EMERGENCY-DENY"), \
             mock.patch.object(gw, "run", side_effect=run):
            result = gw.full_proof(Path("/state"), cfg, SimpleNamespace(read=lambda: 1), 1)
        self.assertFalse([c for c in calls if c[1] == "EMERGENCY-DENY"])
        return result

    def test_networkd_removed_rule_closes_the_lease(self):
        rules = "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n"
        with self.assertRaisesRegex(gw.Refused, "marked local route"):
            self.proof(rules, "local default dev lo scope host\n")

    def test_missing_local_route_closes_the_lease(self):
        rules = "0:\tfrom all lookup local\n14514:\tfrom all fwmark 0xb14 lookup 45014\n"
        with self.assertRaisesRegex(gw.Refused, "marked local route"):
            self.proof(rules, "")

    def test_owned_rule_and_route_keep_the_proof(self):
        rules = "0:\tfrom all lookup local\n14514:\tfrom all fwmark 0xb14 lookup 45014\n"
        self.assertEqual(self.proof(rules, "local default dev lo scope host\n"), 1)


if __name__ == "__main__":
    unittest.main()
