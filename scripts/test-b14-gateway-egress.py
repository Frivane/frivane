#!/usr/bin/env python3
"""Inert B-14 output-guard source controls; no nft or PID1 mutation."""
import importlib.util
import copy
import fcntl
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

SOURCE = Path(__file__).parent / "lib/aegis_gateway_egress.py"
FIXTURE = Path(__file__).parent / "tests/fixtures/b14-gateway"
SPEC = importlib.util.spec_from_file_location("aegis_gateway_egress", SOURCE)
guard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guard)


class GatewayEgress(unittest.TestCase):
    def test_flat_slice_refuses_foreign_descendant_and_hierarchical_task(self):
        with tempfile.TemporaryDirectory() as temporary:
            group = Path(temporary)
            (group / "cgroup.events").write_bytes(b"populated 0\nfrozen 0\n")
            # The installed caller holds O_PATH. The Linux run must exercise
            # that exact descriptor shape; Darwin only checks the parser.
            fd = os.open(group, getattr(os, "O_PATH", os.O_RDONLY) |
                         os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                if sys.platform == "linux":
                    self.assertEqual(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_PATH,
                                     os.O_PATH)
                guard.require_flat_empty_cgroup(fd)
                (group / "foreign.service").mkdir()
                with self.assertRaisesRegex(guard.Refused, "foreign descendant"):
                    guard.require_flat_empty_cgroup(fd)
                (group / "foreign.service").rmdir()
                (group / "cgroup.events").write_bytes(b"populated 1\nfrozen 0\n")
                with self.assertRaisesRegex(guard.Refused, "contains a task"):
                    guard.require_flat_empty_cgroup(fd)
                (group / "cgroup.events").write_bytes(b"populated 0\npopulated 0\n")
                with self.assertRaisesRegex(guard.Refused, "malformed"):
                    guard.require_flat_empty_cgroup(fd)
            finally:
                os.close(fd)

    def profile(self):
        return {"schema": "aegis_device_bundle_v5", "product_mode": "gateway-lan",
                "relay_server": "198.51.100.10:443",
                "enrollment": {"authority_server": "203.0.113.11:9447"}}

    def test_numeric_source_pins_only(self):
        self.assertEqual(guard.profile_pins(self.profile()),
                         (("198.51.100.10", 443), ("203.0.113.11", 9447)))
        for value in ("relay.test:443", "[2001:db8::1]:443", "127.0.0.1:443",
                      "198.51.100.10:0", "198.51.100.10:0443"):
            profile = self.profile()
            profile["relay_server"] = value
            with self.subTest(value=value), self.assertRaises(guard.Refused):
                guard.profile_pins(profile)

    def test_output_guard_denies_non_pinned_client_egress_and_binds_lan_reply(self):
        cfg = {"lan": [{"interface": "lan0", "client_cidrs": ["10.20.30.0/24"]}]}
        rules = guard.closed_output_rules(cfg, guard.profile_pins(self.profile()))
        self.assertIn('socket cgroupv2 level 1 "aegisgateway.slice"', rules)
        self.assertIn("priority 1000", rules)
        self.assertIn("ip daddr 198.51.100.10 tcp dport 443 return", rules)
        self.assertIn("ip daddr 203.0.113.11 tcp dport 9447 return", rules)
        self.assertIn("oif @live_ifindex ip daddr { 10.20.30.0/24 }", rules)
        self.assertTrue(rules.rstrip().endswith('socket cgroupv2 level 1 "aegisgateway.slice" drop'))
        self.assertNotIn("udp dport 53 return", rules)
        self.assertNotIn('oifname "lo" return', rules)
        self.assertNotIn("masquerade", rules)

    def test_pid1_slice_parser_refuses_nested_slice_and_running_client(self):
        slice_show = ("ActiveState=active\nControlGroup=/aegisgateway.slice\n"
                      "FragmentPath=/etc/systemd/system/aegisgateway.slice\n")
        client_show = ("ActiveState=inactive\nControlGroup=\n"
                       "DropInPaths=/etc/systemd/system/aegis-client.service.d/40-gateway-slice.conf\n"
                       "MainPID=0\nSlice=aegisgateway.slice\n")
        with self.assertRaisesRegex(guard.Refused, "cgroup path"):
            guard.empty_slice_admission(slice_show, client_show, "/sys/fs/cgroup/aegis.slice")
        with self.assertRaisesRegex(guard.Refused, "stopped-state"):
            guard.empty_slice_admission(slice_show, client_show.replace("MainPID=0", "MainPID=123"),
                                        "/sys/fs/cgroup/aegisgateway.slice")
        with self.assertRaisesRegex(guard.Refused, "stopped-state"):
            guard.empty_slice_admission(slice_show.replace("/aegisgateway.slice", "/aegis.slice/aegis-gateway.slice"),
                                        client_show, "/sys/fs/cgroup/aegisgateway.slice")

    def test_real_nft_json_needs_independent_text_level_and_exact_rules(self):
        nft = json.loads((FIXTURE / "egress-r4-nft.json").read_bytes())
        text = (FIXTURE / "egress-r4-nft.txt").read_bytes()
        cfg = {"lan": [{"interface": "b14host", "client_cidrs": ["10.253.14.0/30"]}]}
        pins = guard.profile_pins(self.profile())
        self.assertTrue(guard.verify_egress_readback(nft, text, cfg, pins))
        for changed in (text.replace(b"level 1", b"level 0"),
                        text.replace(b"tcp dport 443", b"udp dport 443"),
                        text.replace(b"0x00000b14", b"0x00000b15"),
                        text.replace(b"aegisgateway.slice\" drop", b"aegisgateway.slice\" return")):
            with self.subTest(changed=changed[-100:]), self.assertRaises(guard.Refused):
                guard.verify_egress_readback(nft, changed, cfg, pins)
        changed = copy.deepcopy(nft)
        next(row["chain"] for row in changed["nftables"] if "chain" in row)["prio"] = 999
        with self.assertRaises(guard.Refused):
            guard.verify_egress_readback(changed, text, cfg, pins)
        changed = copy.deepcopy(nft)
        next(row["rule"] for row in changed["nftables"] if "rule" in row)["expr"][-1] = {"accept": None}
        with self.assertRaises(guard.Refused):
            guard.verify_egress_readback(changed, text, cfg, pins)


if __name__ == "__main__":
    unittest.main()
