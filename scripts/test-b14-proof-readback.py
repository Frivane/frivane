#!/usr/bin/env python3
"""One proof reads three snapshots, not a subprocess per interface.

Before this batching, periodic_proof_checks spawned 15 ip/nft processes for
one LAN interface (8 ip + 7 nft) and 23 for a bridge with two members
(16 ip + 7 nft), plus 4 systemctl shows. The proof now spawns
`ip -j -d link show`, `ip -j addr show` and `nft -a list ruleset`.
JSON comes from libnftables. Rules and routes come from netlink.
systemctl stays. A caller with no snapshot still uses one subprocess per read.
"""

import importlib.util
import json
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "scripts/lib/aegis_gateway_control.py"
SPEC = importlib.util.spec_from_file_location("aegis_gateway_control_readback", SOURCE)
gw = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gw)
import aegis_gateway_policy_verify as verifier

RULESET = """\
table inet aegis_b14_gateway { # handle 1
	set live_ifindex { # handle 1
		type iface_index
		timeout 500ms
		elements = { "lo" expires 445ms }
	}

	chain egress { # handle 2
		type filter hook output priority 1000; policy accept;
		socket cgroupv2 level 1 "aegisgateway.slice" drop # handle 4
	}
}
table bridge aegis_b14_ports { # handle 2
	chain ingress { # handle 1
		type filter hook input priority -320; policy accept;
		meta ibrname "b14lan" counter packets 0 bytes 0 drop # handle 3
	}
}
"""

NFT = {"nftables": [
    {"metainfo": {"version": "1.0.9", "json_schema_version": 1}},
    {"table": {"family": "inet", "name": "aegis_b14_gateway", "handle": 1}},
    {"set": {"family": "inet", "name": "live_ifindex", "table": "aegis_b14_gateway",
             "handle": 1}},
    {"chain": {"family": "inet", "table": "aegis_b14_gateway", "name": "egress",
               "handle": 2}},
    {"rule": {"family": "inet", "table": "aegis_b14_gateway", "chain": "egress",
              "handle": 4, "expr": []}},
    {"table": {"family": "bridge", "name": "aegis_b14_ports", "handle": 2}},
    {"chain": {"family": "bridge", "table": "aegis_b14_ports", "name": "ingress",
               "handle": 1}},
    {"rule": {"family": "bridge", "table": "aegis_b14_ports", "chain": "ingress",
              "handle": 3, "expr": []}},
]}

THREE = (
    ("ip", "-j", "-d", "link", "show"),
    ("ip", "-j", "addr", "show"),
    ("nft", "-a", "list", "ruleset"),
)


def _attr(kind, payload):
    return struct.pack("=HH", 4 + len(payload), kind) + payload


class SnapshotText(unittest.TestCase):
    def test_one_ruleset_keeps_set_text_and_cgroup_level(self):
        snap = gw.ProofSnapshot([], [], RULESET, NFT, "", "", [])
        members = verifier.exact_text_members(
            snap.set_text("inet", "aegis_b14_gateway", "live_ifindex"))
        self.assertEqual(members, ["lo"])
        table = snap.table_text("inet", "aegis_b14_gateway")
        self.assertIn(b'socket cgroupv2 level 1 "aegisgateway.slice"', table)
        self.assertEqual(len(re.findall(
            rb'(?m)^\tchain egress \{ # handle [1-9][0-9]*$', table)), 1)
        bridge = snap.table_text("bridge", "aegis_b14_ports").decode("ascii")
        self.assertRegex(bridge.splitlines()[0],
                         r"table bridge aegis_b14_ports \{ # handle [1-9][0-9]*")
        listed = snap.table_json("inet", "aegis_b14_gateway")["nftables"]
        self.assertEqual([row for row in listed if "table" in row][0]["table"]["name"],
                         "aegis_b14_gateway")
        self.assertFalse(any(row.get("table", {}).get("family") == "bridge" for row in listed))

    def test_text_and_json_inventory_must_match(self):
        kept = [row for row in NFT["nftables"]
                if row.get("table", {}).get("name") != "aegis_b14_ports"
                and row.get("chain", {}).get("table") != "aegis_b14_ports"
                and row.get("rule", {}).get("table") != "aegis_b14_ports"]
        with self.assertRaisesRegex(gw.Refused, "text and JSON"):
            gw.ProofSnapshot([], [], RULESET, {"nftables": kept}, "", "", [])


class RouteText(unittest.TestCase):
    def test_owned_mark_rule_matches_and_a_second_mark_closes(self):
        body = struct.pack("BBBBBBBBI", socket_family(), 0, 0, 0, 0, 0, 0, 1, 0)
        body += _attr(6, struct.pack("=I", 14514))
        body += _attr(10, struct.pack("=I", 0xb14))
        body += _attr(15, struct.pack("=I", 45014))
        line = gw._format_rule(body)
        self.assertEqual(line, "14514: from all fwmark 0xb14 lookup 45014")
        self.assertTrue(gw.owned_route_rule(line + "\n"))
        with self.assertRaisesRegex(gw.Refused, "differs"):
            gw.owned_route_rule(line + "\n" + line + "\n")

    def test_local_default_route_spelling(self):
        body = struct.pack("BBBBBBBBI", socket_family(), 0, 0, 0, 0, 3, 254, 2, 0)
        body += _attr(4, struct.pack("=I", 1))
        body += _attr(15, struct.pack("=I", 45014))
        with mock.patch.object(gw.socket, "if_indextoname", return_value="lo"):
            table, dev, dst_len, line = gw._format_route(body)
        self.assertEqual((table, dev, dst_len, line),
                         (45014, "lo", 0, "local default dev lo scope host"))

    def test_netlink_rules_match_ip_and_default_devices(self):
        if sys.platform != "linux":
            self.skipTest("netlink route dump")
        rules, _routes, defaults = gw.read_route_snapshot()
        shown = subprocess.check_output(("ip", "-4", "rule", "show"), text=True)
        norm = lambda text: [re.sub(r"\s+", " ", line.strip())
                             for line in text.splitlines() if line.strip()]
        self.assertEqual(norm(rules), norm(shown))
        listed = json.loads(subprocess.check_output(
            ("ip", "-j", "-4", "route", "show", "default"), text=True))
        self.assertEqual(sorted(row["dev"] for row in defaults),
                         sorted(row["dev"] for row in listed if row.get("dev")))


def socket_family():
    return 2  # AF_INET, including on a host without a netlink socket


class UnscopedReadsStayPerCall(unittest.TestCase):
    def test_generation_without_a_snapshot_reads_one_device(self):
        calls = []

        def run(*args, **_kwargs):
            calls.append(tuple(args))
            return json.dumps([{
                "ifname": "b14nope", "ifindex": 5, "flags": ["UP"],
                "operstate": "UP", "address": "", "link_type": "ether"}])

        with mock.patch.object(gw, "run", side_effect=run):
            with self.assertRaises(OSError):
                gw.generation("b14nope")
        self.assertEqual(calls, [("ip", "-j", "link", "show", "dev", "b14nope")])

    def test_route_readback_without_a_snapshot_is_two_subprocesses(self):
        with mock.patch.object(gw, "run", return_value="0: from all lookup local\n") as run, \
             mock.patch.object(gw.subprocess, "run", return_value=mock.Mock(
                 returncode=0, stdout="local default dev lo scope host\n", stderr="")) as spawned:
            rules, routes = gw.route_readback()
        run.assert_called_once_with("ip", "-4", "rule", "show")
        self.assertEqual(spawned.call_args.args[0],
                         ("ip", "-4", "route", "show", "table", "45014"))
        self.assertIn("lookup local", rules)
        self.assertIn("local default dev lo", routes)


class ProofSubprocesses(unittest.TestCase):
    def _sysfs(self, root, bridge):
        devices = (root / "devices").resolve()
        clas = root / "class" / "net"
        clas.mkdir(parents=True)

        def node(name, members):
            path = devices / "virtual" / "net" / name
            path.mkdir(parents=True)
            (clas / name).symlink_to(path)
            if members:
                bridge_dir = path / "brif"
                bridge_dir.mkdir()
                for member in members:
                    (bridge_dir / member).mkdir()

        if bridge:
            node("b14lan", ["lan1", "lan2"])
            node("lan1", [])
            node("lan2", [])
        else:
            node("b14lan", [])
        return devices, clas

    def _row(self, name, index, bridge):
        row = {"ifindex": index, "ifname": name, "flags": ["UP", "LOWER_UP"],
               "operstate": "UP", "link_type": "ether",
               "address": f"02:00:00:00:00:{index:02x}"}
        if bridge and name == "b14lan":
            row["linkinfo"] = {"info_kind": "bridge"}
        return row

    def _addr(self, name):
        return {"ifname": name, "addr_info": [
            {"family": "inet", "local": "10.1.0.1", "prefixlen": 24, "scope": "global"}]}

    def test_periodic_proof_spawns_three_reads_for_one_interface_and_a_bridge(self):
        for bridge in (False, True):
            with self.subTest(bridge=bridge):
                self._one_proof(bridge)

    def _one_proof(self, bridge):
        names = ["b14lan", "lan1", "lan2"] if bridge else ["b14lan"]
        indexes = {name: index for index, name in enumerate(names, start=5)}
        rows = [self._row(name, indexes[name], bridge) for name in names]
        addrs = [self._addr(name) for name in names]
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            devices, clas = self._sysfs(root, bridge)
            cfg = {"lan": [{"interface": "b14lan", "client_cidrs": ["10.1.0.0/24"],
                            "port_scopes": []}],
                   "schema": 1, "status": "active", "policy_sha256": "ab" * 32,
                   "port_guard_sha256": "cd" * 32, "source_hashes": {"s": "1"}}
            if bridge:
                cfg["schema"] = 2
                cfg["lan"][0]["port_scopes"] = [
                    {"port": "lan1", "source_macs": [], "client_cidrs": ["10.1.0.0/24"]},
                    {"port": "lan2", "source_macs": [], "client_cidrs": ["10.1.0.0/24"]}]

            def per_device(*args, **_kwargs):
                if args[0] == "ip" and "link" in args:
                    return json.dumps([row for row in rows if row["ifname"] == args[-1]])
                if args[0] == "ip" and "addr" in args:
                    return json.dumps([row for row in addrs if row["ifname"] == args[-1]])
                raise AssertionError(args)

            with mock.patch.object(gw, "SYS_DEVICES", devices), \
                 mock.patch.object(gw, "SYS_CLASS_NET", clas), \
                 mock.patch.object(gw, "run", side_effect=per_device):
                cfg["generations"] = {"b14lan": gw.generation("b14lan")}
                cfg["physical_anchors"] = {"b14lan": gw.stable_lan_topology("b14lan")}
            calls = []

            def batched(*args, **_kwargs):
                calls.append(tuple(args))
                if args == THREE[0]:
                    return json.dumps(rows)
                if args == THREE[1]:
                    return json.dumps(addrs)
                if args == THREE[2]:
                    return RULESET
                if args[0] == "systemctl":
                    return "inactive\n"
                raise AssertionError(args)

            def no_direct_subprocess(*_args, **_kwargs):
                raise AssertionError("proof called subprocess.run")

            with mock.patch.object(gw, "SYS_DEVICES", devices), \
                 mock.patch.object(gw, "SYS_CLASS_NET", clas), \
                 mock.patch.object(gw, "AUTO_ROOTS", ()), \
                 mock.patch.object(gw, "AUTO_MARKERS", ()), \
                 mock.patch.object(gw, "run", side_effect=batched), \
                 mock.patch.object(gw.subprocess, "run", side_effect=no_direct_subprocess), \
                 mock.patch.object(gw, "_nft_ruleset_json", return_value=NFT), \
                 mock.patch.object(gw, "read_route_snapshot", return_value=(
                     "14514: from all fwmark 0xb14 lookup 45014\n",
                     "local default dev lo scope host\n",
                     [{"dst": "default", "dev": "wan0"}])), \
                 mock.patch.object(verifier, "structure", return_value=[]), \
                 mock.patch.object(verifier, "exact_text_members", return_value=[]), \
                 mock.patch.object(verifier, "projection", return_value=cfg["policy_sha256"]), \
                 mock.patch.object(verifier, "bridge_guard_snapshot",
                                   return_value=cfg["port_guard_sha256"]), \
                 mock.patch.object(gw, "egress_pins", return_value=[]), \
                 mock.patch("aegis_gateway_egress.verify_egress_readback"), \
                 mock.patch.object(gw, "live_source_hashes", return_value={"s": "1"}):
                gw.periodic_proof_checks(Path("/state"), cfg, None, None)
            ip_nft = [call for call in calls if call[0] in ("ip", "nft")]
            self.assertEqual(ip_nft, list(THREE))
            self.assertEqual(sum(call[0] == "systemctl" for call in calls), 4)

    def test_full_proof_uses_the_same_three_reads(self):
        calls = []

        def run(*args, **_kwargs):
            calls.append(tuple(args))
            if args == THREE[0] or args == THREE[1]:
                return "[]"
            if args == THREE[2]:
                return ""
            raise AssertionError(args)

        cfg = {"lan": [{"interface": "b14lan"}],
               "generations": {"b14lan": {"ifindex": 1}}, "source_hashes": {}}
        with mock.patch.object(gw, "run", side_effect=run), \
             mock.patch.object(gw, "_nft_ruleset_json",
                               return_value={"nftables": [{"metainfo": {}}]}), \
             mock.patch.object(gw, "read_route_snapshot", return_value=("", "", [])):
            with self.assertRaisesRegex(gw.Refused, "absent or renamed"):
                gw.full_proof(Path("/no-state"), cfg, mock.Mock(), 1)
        self.assertEqual(calls, list(THREE))

    def test_missing_nft_library_adds_only_the_json_command(self):
        calls = []

        def run(*args, **_kwargs):
            calls.append(tuple(args))
            if args[:2] == ("ip", "-j"):
                return "[]"
            if args == ("nft", "-a", "list", "ruleset"):
                return ""
            if args == ("nft", "-j", "-a", "list", "ruleset"):
                return '{"nftables": [{"metainfo": {}}]}'
            raise AssertionError(args)

        cfg = {"lan": [{"interface": "b14lan"}],
               "generations": {"b14lan": {"ifindex": 1}}, "source_hashes": {}}
        with mock.patch.object(gw.ctypes, "CDLL", side_effect=OSError("absent")), \
             mock.patch.object(gw, "run", side_effect=run), \
             mock.patch.object(gw, "read_route_snapshot", return_value=("", "", [])):
            with self.assertRaises(gw.Refused):
                gw.periodic_proof_checks(Path("/no-state"), cfg, None, None)
        self.assertEqual([call for call in calls if call[0] in ("ip", "nft")], [
            *THREE, ("nft", "-j", "-a", "list", "ruleset")])


if __name__ == "__main__":
    unittest.main()
