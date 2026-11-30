"""Connected private LAN exemptions for full-wide-tun.

Public on-link prefixes and CGNAT stay inside the tunnel or under the
kill-switch. A guard state that omits the keys is the old block policy.
"""
import copy
import ipaddress
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import aegis_auto_endpoint as endpoint_policy
import aegis_auto_guard_policy as policy
import auto_guard_render_harness as harness
from aegis_auto_guard_policy import PolicyRefused

STATE = """schema=aegis_device_guard_v2
armed=1
service=aegis-client.service
uplink=eth0
manager=systemd-networkd.service
capture_interface=aegis-tun0
management_address_policy=current_local
management_ports=22
dhcp4=0
dhcp6=0
initramfs_network=absent_verified
"""
BOOT = "11111111-2222-3333-4444-555555555555"
SCRIPTS = Path(__file__).resolve().parents[1]


def full_binding(**extra):
    binding = {
        "stage_dev": 1, "stage_ino": 2,
        "private_unit": "aegis-auto@" + "a" * 64 + ".service",
        "transaction_nonce": "b" * 32,
        "planned_generation": "c" * 64,
        "boot_id": BOOT, "netns_ino": 3,
        "config_sha256_initial": "d" * 64,
        "config_semantic_sha256": "e" * 64,
        "listen_ipv4": "127.0.0.1", "listen_port": 980,
        "dns_port": 53, "udp_port": 981,
        "profile": "full_wide_tun", "first_arm_sha256": "2" * 64,
        "guard_policy_sha256": "f" * 64,
        "guard_state_sha256": "1" * 64, "uplink": "eth0",
        "management_ports": [], "dhcp4": False, "manager_binding": None,
    }
    binding.update(extra)
    return binding


class LanPrefixSelection(unittest.TestCase):
    def test_private_connected_prefixes_only(self):
        rows = [
            {"dst": "192.168.5.0/24", "dev": "eth0", "scope": "link",
             "prefsrc": "192.168.5.2"},
            {"dst": "10.8.0.0/24", "dev": "eth0", "scope": "link"},
            {"dst": "172.16.4.0/24", "dev": "eth0", "scope": "link"},
            {"dst": "169.254.0.0/16", "dev": "eth0", "scope": "link"},
            {"dst": "100.64.0.0/10", "dev": "eth0", "scope": "link"},
            {"dst": "192.0.2.0/24", "dev": "eth0", "scope": "link"},
            {"dst": "203.0.113.45/8", "dev": "eth0", "scope": "link"},
            {"dst": "0.0.0.0/0", "dev": "eth0", "scope": "link", "gateway": "192.168.5.1"},
            {"dst": "10.9.0.0/16", "dev": "eth0", "scope": "link", "gateway": "10.9.0.1"},
            {"dst": "fe80::/64", "dev": "eth0", "scope": "link"},
            {"dst": "fd12:3456:789a::/64", "dev": "eth0", "scope": "link"},
            {"dst": "2001:db8::/64", "dev": "eth0", "scope": "link"},
            {"dst": "192.168.9.0/24", "dev": "wlan0", "scope": "link"},
        ]
        self.assertEqual(
            policy.select_connected_prefixes(rows, "eth0"),
            ["10.8.0.0/24", "169.254.0.0/16", "172.16.4.0/24", "192.168.5.0/24",
             "fd12:3456:789a::/64", "fe80::/64"])

    def test_ninth_private_prefix_is_refused(self):
        rows = [{"dst": f"10.{index}.0.0/16", "dev": "eth0", "scope": "link"}
                for index in range(9)]
        with self.assertRaises(PolicyRefused):
            policy.select_connected_prefixes(rows, "eth0")

    def test_state_pair(self):
        self.assertEqual(policy.assert_lan_pair("allow", ""), [])
        self.assertEqual(
            policy.assert_lan_pair("allow", "10.0.0.0/8,fe80::/64"),
            ["10.0.0.0/8", "fe80::/64"])
        self.assertEqual(policy.assert_lan_pair("block", ""), [])
        for access, prefixes in (
            ("allow", "192.0.2.0/24"),
            ("allow", "100.64.0.0/10"),
            ("allow", "192.168.1.1/24"),
            ("allow", "192.168.1.0/24,10.0.0.0/8"),
            ("allow", "0.0.0.0/0"),
            ("allow", "203.0.113.230/4"),
            ("allow", "ff00::/8"),
            ("allow", "2000::/3"),
            ("allow", "::/0"),
            ("block", "10.0.0.0/8"),
            ("open", ""),
            ("allow", "10.0.0.0/8,10.0.0.0/8"),
        ):
            with self.assertRaises(PolicyRefused):
                policy.assert_lan_pair(access, prefixes)

    def test_missing_state_keys_match_block(self):
        absent = policy.parse_state(STATE.encode())
        blocked = policy.parse_state(
            (STATE + "lan_access=block\nlan_prefixes=\n").encode())
        allowed = policy.parse_state(
            (STATE + "lan_access=allow\nlan_prefixes=192.168.5.0/24,fe80::/64\n").encode())
        self.assertNotIn("lan_access", absent)
        self.assertEqual(
            policy._expected(absent, None, None),
            policy._expected(blocked, None, None))
        allowed_rules = policy._expected(allowed, None, None)["output"]
        rendered = repr(allowed_rules)
        self.assertIn("192.168.5.0", rendered)
        self.assertIn("fe80::", rendered)
        self.assertIn("203.0.113.228", rendered)
        self.assertIn("ff02::fb", rendered)
        # mDNS precedes the final drop; the DNS/853 drops precede the LAN accepts.
        self.assertLess(rendered.index("203.0.113.228"), rendered.rindex("{'drop': None}"))
        self.assertLess(rendered.index("[53, 853]"), rendered.index("192.168.5.0"))
        with self.assertRaises(PolicyRefused):
            policy.parse_state((STATE + "lan_access=allow\nlan_prefixes=192.0.2.0/24\n").encode())
        with self.assertRaises(PolicyRefused):
            policy.parse_state((STATE + "lan_access=allow\n").encode())

    def test_redirect_captures_dns_before_lan_returns(self):
        # CHG-2026-11-15-04: the LAN returns exempt private traffic but not
        # DNS (53) or DNS over TLS/QUIC (853); those stay in the capture.
        plain = full_binding()
        opened = full_binding(
            lan_access="allow", lan_prefixes=["192.168.5.0/24", "fe80::/64"])
        self.assertEqual(policy._local_binding(plain, check_host=False), plain)
        self.assertEqual(policy._local_binding(opened, check_host=False), opened)
        bound = {"cgroup_path": "system.slice/" + plain["private_unit"],
                 "cgroup_inode": 9}
        plain_text = policy._local_script(plain, bound).decode()
        opened_text = policy._local_script(opened, bound).decode()
        self.assertNotIn("203.0.113.228", plain_text)
        self.assertNotIn("tcp dport 53 ", plain_text)
        self.assertNotIn("dport 853", plain_text)
        lan_at = opened_text.index("ip daddr 192.168.5.0/24")
        for capture in ("udp dport 53 counter redirect to :53",
                        "tcp dport 53 counter redirect to :980",
                        "tcp dport 853 counter redirect to :980",
                        "udp dport 853 counter redirect to :981",
                        'oifname "lo" counter return'):
            self.assertLess(opened_text.index(capture), lan_at, capture)
        self.assertLess(opened_text.index("203.0.113.228"),
                        opened_text.index("meta l4proto udp counter redirect"))
        self.assertNotIn("fe80::/64", opened_text)
        rows = policy._local_expected(opened, bound)
        texts = [repr(row) for row in rows]
        lan_at = next(i for i, row in enumerate(texts) if "192.168.5.0" in row)
        dns_at = next(i for i, row in enumerate(texts)
                      if "'redirect': {'port': 53}" in row)
        self.assertLess(dns_at, lan_at)

    def test_shell_render_accepts_only_an_allow_list(self):
        common = dict(profile="full-wide-tun", uplink="eth0",
                      management_ports="", client=None, scoped=None,
                      guard_dir=str(SCRIPTS))
        closed = harness.render(**common)
        self.assertEqual(closed[0], 0, closed[2])
        self.assertNotIn("203.0.113.228", closed[1])
        opened = harness.render(
            **common, lan_access="allow",
            lan_prefixes="192.168.5.0/24,fe80::/64")
        self.assertEqual(opened[0], 0, opened[2])
        text = opened[1]
        drops = (
            'add rule inet aegis_device_guard output oifname "eth0" udp dport { 53, 853 } counter drop',
            'add rule inet aegis_device_guard output oifname "eth0" tcp dport { 53, 853 } counter drop',
        )
        for line in drops + (
            'add rule inet aegis_device_guard output oifname "eth0" ip daddr 192.168.5.0/24 counter accept',
            'add rule inet aegis_device_guard output oifname "eth0" ip6 daddr fe80::/64 counter accept',
            'add rule inet aegis_device_guard output oifname "eth0" ip daddr 203.0.113.228 udp dport 5353 counter accept',
            'add rule inet aegis_device_guard output oifname "eth0" ip6 daddr ff02::fb udp dport 5353 counter accept',
        ):
            self.assertIn(line, text)
            self.assertIn(line.replace(" output ", " postroute ", 1), text)
        self.assertLess(text.index("192.168.5.0/24"), text.index("output counter drop"))
        # CHG-2026-11-15-04: name resolution never rides the LAN accepts.
        for chain in (" output ", " postroute "):
            for line in drops:
                self.assertLess(text.index(line.replace(" output ", chain, 1)),
                                text.index("inet aegis_device_guard" + chain +
                                           'oifname "eth0" ip daddr 192.168.5.0/24'))
        blocked = harness.render(**common, lan_access="block")
        self.assertEqual(blocked[0], 0, blocked[2])
        self.assertEqual(blocked, closed)
        self.assertNotIn("203.0.113.228", blocked[1])
        # Strip the closed batch from the allow batch: the only added lines
        # are the DNS/853 drops, the two private destinations and exact UDP
        # mDNS (both hooks).
        added = [line for line in text.splitlines() if line not in closed[1].splitlines()]
        self.assertEqual(len(added), 12)
        self.assertTrue(all(
            'oifname "eth0"' in line and any(destination in line for destination in (
                'udp dport { 53, 853 } counter drop',
                'tcp dport { 53, 853 } counter drop',
                'ip daddr 192.168.5.0/24 counter accept',
                'ip6 daddr fe80::/64 counter accept',
                'ip daddr 203.0.113.228 udp dport 5353 counter accept',
                'ip6 daddr ff02::fb udp dport 5353 counter accept',
            )) for line in added))
        refused = harness.render(
            **common, lan_access="allow", lan_prefixes="100.64.0.0/10")
        self.assertNotEqual(refused[0], 0)
        self.assertNotIn("100.64.0.0/10", refused[1])

    def test_config_missing_key_is_block_and_explicit_values_admit(self):
        recipe = {"context": {"mode": "FullWideTun"}}
        config = (b"[ingress]\nprimary='wide'\n[ingress.wide]\n"
                  b"enabled=true\nplatform_backend='linux_redirect'\n"
                  b"listen='127.0.0.1:980'\nipv6_tun_carried=true\n"
                  b"capture_dns=true\ndns_preview_listen='127.0.0.1:53'\n"
                  b"udp_capture_contract='generic_capture_unstable'\n")
        self.assertEqual(
            endpoint_policy._local_fulltun_values(recipe, config)[:4],
            ("127.0.0.1", 980, 53, 981))
        self.assertEqual(
            endpoint_policy._local_fulltun_values(
                recipe, config + b"lan_access='allow'\n")[:4],
            ("127.0.0.1", 980, 53, 981))
        self.assertEqual(
            endpoint_policy._local_fulltun_values(
                recipe, config + b"lan_access='block'\n")[:4],
            ("127.0.0.1", 980, 53, 981))
        with self.assertRaises(Exception):
            endpoint_policy._local_fulltun_values(
                recipe, config + b"lan_access='open'\n")


INVOCATION = "a" * 32
MANAGER = {"path": "system.slice/NetworkManager.service", "inode": "12345"}


def safe_binding(**extra):
    return full_binding(profile="output_only_safe", listen_port=15080,
                        udp_port=None, first_arm_sha256=None, **extra)


def lan(binding_factory=full_binding, prefixes=("192.168.5.0/24",), **extra):
    return binding_factory(lan_access="allow", lan_prefixes=list(prefixes), **extra)


class LocalKernel:
    """nft --json/-a readbacks of exactly the rendered local table.

    Handles start at 10 and every rule carries a live counter, so a test can
    tell which readback a counter came from.
    """

    def __init__(self, binding):
        self.binding = binding
        self.bound = {"cgroup_path": "system.slice/" + binding["private_unit"],
                      "cgroup_inode": 4242}
        self.marker = policy._local_intent(binding)["owner_marker"]

    def items(self, base=3):
        items = [{"metainfo": {"version": "1.0.9", "release_name": "Old Doc Yak #3",
                               "json_schema_version": 1}}]
        handle = 10
        for row in policy._local_expected(self.binding, self.bound):
            # The renderer shares one counter atom between rows: copy per row.
            kind, body = next(iter(copy.deepcopy(row).items()))
            if kind == "table":
                body["handle"] = 1
            elif kind == "chain":
                body["handle"] = 2
            else:
                body["handle"] = handle
                body["expr"] = [
                    {"counter": {"packets": base + handle, "bytes": 64 * handle}}
                    if "counter" in part else part for part in body["expr"]]
                handle += 1
            items.append({kind: body})
        return items

    def json(self, base=3, mutate=None):
        items = self.items(base)
        if mutate is not None:
            mutate([item["rule"] for item in items if "rule" in item], items)
        return json.dumps({"nftables": items}).encode()

    def text(self):
        lines = [f"table ip {policy.LOCAL_TABLE} {{ # handle 1",
                 "\tchain output { # handle 2",
                 "\t\ttype nat hook output priority -100; policy accept;"]
        level = len(self.bound["cgroup_path"].split("/"))
        for item in self.items():
            rule = item.get("rule")
            if rule is None:
                continue
            tail = (f' counter packets 0 bytes 0 return comment "{self.marker}"'
                    f' # handle {rule["handle"]}')
            if rule["handle"] == 10:
                lines.append(f"\t\tsocket cgroupv2 level {level} "
                             f"{self.bound['cgroup_inode']}" + tail)
            elif any(part.get("match", {}).get("right") == 68 for part in rule["expr"]):
                path = self.binding["manager_binding"]["path"]
                lines.append(f'\t\toifname "{self.binding["uplink"]}" udp sport 68 '
                             f'udp dport 67 socket cgroupv2 level '
                             f'{len(path.split("/"))} "{path}"' + tail)
            else:
                lines.append("\t\tmeta nfproto ipv4" + tail)
        return ("\n".join(lines + ["\t}", "}", ""])).encode()

    def admitted(self):
        good, text = self.json(), self.text()
        with mock.patch.object(policy, "_scoped_nft", side_effect=lambda args, **_kw:
                               subprocess.CompletedProcess(
                                   args, 0, good if "--json" in args else text, b"")):
            return policy._local_projection(self.binding, self.bound)

    def counters(self, *readbacks):
        """local_counters against a verified receipt; serve readbacks in order."""
        receipt = {"schema": "aegis_auto_local_redirect_active_v1",
                   "bound_sha256": policy._scoped_hash(self.bound),
                   "policy": self.admitted()}
        queue = list(readbacks) or [self.json()]
        served = []
        text = self.text()

        def nft(args, **_kw):
            if "--json" not in args:
                return subprocess.CompletedProcess(args, 0, text, b"")
            raw = queue.pop(0) if len(queue) > 1 else queue[0]
            served.append(raw)
            return subprocess.CompletedProcess(args, 0, raw, b"")

        def read(path):
            if path != policy.LOCAL_ACTIVE:
                raise AssertionError(path)
            return receipt

        with mock.patch.object(policy, "_local_bound", return_value=self.bound), \
             mock.patch.object(policy, "_scoped_read", side_effect=read), \
             mock.patch.object(policy, "_scoped_nft", side_effect=nft):
            return policy.local_counters(self.binding, INVOCATION), served


def rule_handles(admitted):
    return {name for name in admitted
            if name.endswith("_handle") and name != "output_chain_handle"}


class LocalCountersReadback(unittest.TestCase):
    """CHG-2026-11-15-03/04: capture readiness counters of the local table.

    The counters are exactly the rules local_verify admitted, read from the
    same nft readback that the full semantic check accepted.
    """

    def _assert_exact(self, binding):
        kernel = LocalKernel(binding)
        admitted = kernel.admitted()
        counters, _served = kernel.counters()
        self.assertEqual(set(counters), rule_handles(admitted))
        for name, value in counters.items():
            self.assertEqual(value, 3 + admitted[name], name)
        return set(counters)

    def test_counters_cover_exactly_the_admitted_rules(self):
        plain = self._assert_exact(full_binding(management_ports=[22]))
        self.assertEqual(plain, {
            "cgroup_exempt_handle", "management_reply_22_handle",
            "dns_redirect_handle", "loopback_exempt_handle",
            "udp_redirect_handle", "tcp_redirect_handle"})
        self.assertEqual(len(self._assert_exact(safe_binding())), 4)
        self.assertEqual(
            self._assert_exact(full_binding(lan_access="block", lan_prefixes=[])),
            self._assert_exact(full_binding()))
        many = self._assert_exact(lan(
            prefixes=["10.0.0.0/8", "172.16.0.0/12", "192.168.5.0/24",
                      "fe80::/64"], management_ports=[22]))
        self.assertEqual({name for name in many if name.startswith("lan_v4_")},
                         {"lan_v4_0_handle", "lan_v4_1_handle", "lan_v4_2_handle"})
        self.assertIn("lan_mdns_handle", many)
        for binding in (lan(prefixes=[]), lan(prefixes=["fd12:3456:789a::/64"])):
            names = self._assert_exact(binding)
            self.assertIn("lan_mdns_handle", names)
            self.assertFalse([name for name in names if name.startswith("lan_v4_")])
        safe_lan = self._assert_exact(lan(safe_binding, prefixes=["192.168.1.0/24"]))
        self.assertNotIn("udp_redirect_handle", safe_lan)
        self.assertIn("lan_v4_0_handle", safe_lan)
        dhcp = self._assert_exact(lan(dhcp4=True, manager_binding=MANAGER))
        self.assertIn("dhcp4_exempt_handle", dhcp)
        # The largest local table (8 management ports, DHCP, 8 IPv4 LANs)
        # still fits the bounded readback.
        widest = self._assert_exact(lan(
            prefixes=[f"10.0.{index}.0/24" for index in range(8)],
            management_ports=list(range(22, 30)), dhcp4=True,
            manager_binding=MANAGER))
        self.assertEqual(len([name for name in widest
                              if name.startswith("lan_v4_")]), 8)

    def test_counters_come_from_the_verified_readback(self):
        # P3-1: a later readback can replace a rule in place (nft keeps the
        # handle); its counters must never be taken.
        kernel = LocalKernel(lan(prefixes=["192.168.5.0/24"]))

        def replaced(rules, _items):
            rules[-1]["expr"][-1] = {"redirect": {"port": 9}}
        later = kernel.json(base=1000, mutate=replaced)
        counters, served = kernel.counters(kernel.json(), later)
        admitted = kernel.admitted()
        self.assertEqual(len(served), 1)
        self.assertEqual(counters, {name: 3 + admitted[name]
                                    for name in rule_handles(admitted)})

    def test_tampered_readbacks_refuse(self):
        binding = lan(prefixes=["10.0.0.0/8", "192.168.5.0/24"], management_ports=[22])
        kernel = LocalKernel(binding)
        admitted = kernel.admitted()

        def handle_of(name):
            return admitted[name]

        def drop(name):
            def mutate(rules, items):
                items[:] = [item for item in items
                            if item.get("rule", {}).get("handle") != handle_of(name)]
            return mutate

        def extra(handle):
            def mutate(rules, items):
                row = copy.deepcopy(rules[-1])
                row["handle"] = handle
                items.append({"rule": row})
            return mutate

        def field(name, key, value):
            def mutate(rules, _items):
                next(rule for rule in rules
                     if rule["handle"] == handle_of(name))[key] = value
            return mutate

        def two_counters(rules, _items):
            rules[0]["expr"].insert(0, {"counter": {"packets": 1, "bytes": 1}})

        cases = {
            "missing lan_v4_1": drop("lan_v4_1_handle"),
            "missing mdns": drop("lan_mdns_handle"),
            "missing dns": drop("dns_redirect_handle"),
            "extra unknown handle": extra(999),
            "duplicate handle": extra(handle_of("tcp_redirect_handle")),
            "other chain": field("lan_v4_0_handle", "chain", "prerouting"),
            "foreign comment": field("lan_mdns_handle", "comment", "foreign"),
            "other table": field("tcp_redirect_handle", "table", "foreign"),
            "two counters": two_counters,
        }
        for label, mutate in cases.items():
            with self.subTest(label):
                with self.assertRaises(PolicyRefused):
                    kernel.counters(kernel.json(mutate=mutate))


def nft_verdict(rows, packet):
    """First terminal verdict of the rendered nat OUTPUT rows for one packet."""
    for row in rows:
        rule = row.get("rule")
        if rule is None:
            continue
        for part in rule["expr"]:
            if "match" in part:
                if not _nft_match(part["match"], packet):
                    break
            elif "counter" in part:
                continue
            elif "return" in part:
                return ("return",)
            elif "redirect" in part:
                return ("redirect", part["redirect"]["port"])
            else:
                raise AssertionError(part)
    return ("accept",)


def _nft_match(match, packet):
    if match["op"] != "==":
        raise AssertionError(match)
    left, right = match["left"], match["right"]
    if "meta" in left and left["meta"]["key"] == "oifname":
        return packet["oif"] == right
    if "meta" in left and left["meta"]["key"] == "l4proto":
        return packet["l4"] == right
    if "payload" in left:
        protocol, field = left["payload"]["protocol"], left["payload"]["field"]
        if (protocol, field) == ("ip", "daddr"):
            if type(right) is dict:
                right = f'{right["prefix"]["addr"]}/{right["prefix"]["len"]}'
            return ipaddress.ip_address(packet["daddr"]) in ipaddress.ip_network(right)
        if protocol in ("tcp", "udp") and field in ("sport", "dport"):
            return packet["l4"] == protocol and packet[field] == right
    if "socket" in left or "ct" in left:
        # An ordinary host process opening a new connection: neither the
        # client/manager cgroup nor an admitted management reply.
        return False
    raise AssertionError(match)


def packet(l4, daddr, dport, oif="eth0"):
    return {"l4": l4, "daddr": daddr, "dport": dport, "sport": 40000, "oif": oif}


class LanDnsStaysCaptured(unittest.TestCase):
    """CHG-2026-11-15-04: DNS to an on-link resolver never bypasses the capture.

    A fresh install allows the private connected networks. The usual home
    resolver (the router handed out by DHCP) sits inside them, so a LAN
    return ahead of DNS sent every system resolver query natively.
    """

    PREFIXES = ["10.0.0.0/8", "192.168.5.0/24", "fd12:3456:789a::/64", "fe80::/64"]

    def _rows(self, binding):
        bound = {"cgroup_path": "system.slice/" + binding["private_unit"],
                 "cgroup_inode": 9}
        return policy._local_expected(binding, bound)

    def test_dns_and_dns_over_tls_to_lan_are_redirected(self):
        for factory, tcp_port, udp_port in ((full_binding, 980, 981),
                                            (safe_binding, 15080, None)):
            rows = self._rows(lan(factory, prefixes=self.PREFIXES))
            for resolver in ("192.168.5.1", "10.20.30.40"):
                with self.subTest(profile=tcp_port, resolver=resolver):
                    self.assertEqual(nft_verdict(rows, packet("udp", resolver, 53)),
                                     ("redirect", 53))
                    self.assertEqual(nft_verdict(rows, packet("tcp", resolver, 53)),
                                     ("redirect", tcp_port))
                    self.assertEqual(nft_verdict(rows, packet("tcp", resolver, 853)),
                                     ("redirect", tcp_port))
                    if udp_port is not None:
                        self.assertEqual(
                            nft_verdict(rows, packet("udp", resolver, 853)),
                            ("redirect", udp_port))

    def test_other_lan_traffic_and_local_resolvers_keep_their_path(self):
        for factory in (full_binding, safe_binding):
            rows = self._rows(lan(factory, prefixes=self.PREFIXES))
            with self.subTest(profile=factory.__name__):
                for l4, dport in (("tcp", 445), ("udp", 5000), ("tcp", 8443)):
                    self.assertEqual(
                        nft_verdict(rows, packet(l4, "192.168.5.20", dport)),
                        ("return",))
                self.assertEqual(
                    nft_verdict(rows, packet("udp", "203.0.113.228", 5353)), ("return",))
                self.assertEqual(
                    nft_verdict(rows, packet("tcp", "127.0.0.53", 53, oif="lo")),
                    ("return",))
                self.assertEqual(
                    nft_verdict(rows, packet("udp", "127.0.0.53", 53, oif="lo")),
                    ("redirect", 53))

    def test_public_destinations_behave_as_without_lan(self):
        for factory in (full_binding, safe_binding):
            plain = self._rows(factory())
            opened = self._rows(lan(factory, prefixes=self.PREFIXES))
            for probe in (packet("tcp", "203.0.113.43", 443),
                          packet("tcp", "203.0.113.43", 53),
                          packet("tcp", "9.9.9.9", 853),
                          packet("udp", "9.9.9.9", 853),
                          packet("udp", "1.1.1.1", 53),
                          packet("udp", "192.0.2.252", 18080)):
                with self.subTest(profile=factory.__name__, probe=probe):
                    self.assertEqual(nft_verdict(opened, probe),
                                     nft_verdict(plain, probe))

    def test_script_and_kernel_expectation_agree_rule_by_rule(self):
        def fragments(expr):
            out = []
            for part in expr:
                if "counter" in part:
                    out.append("counter")
                elif "return" in part:
                    out.append("return")
                elif "redirect" in part:
                    out.append(f'redirect to :{part["redirect"]["port"]}')
                else:
                    left, right = part["match"]["left"], part["match"]["right"]
                    if "socket" in left:
                        out.append("socket cgroupv2")
                    elif "meta" in left and left["meta"]["key"] == "oifname":
                        out.append(f'oifname "{right}"')
                    elif "meta" in left:
                        out.append(f'meta {left["meta"]["key"]} {right}')
                    elif "ct" in left and left["ct"]["key"] == "proto-dst":
                        out.append(f"ct original proto-dst {right}")
                    elif "ct" in left and left["ct"]["key"] == "mark":
                        out.append(f"ct mark 0x{right:08x}")
                    elif "ct" in left:
                        out.append(f'ct {left["ct"]["key"]} {right}')
                    elif type(right) is dict:
                        out.append(f'ip daddr {right["prefix"]["addr"]}/'
                                   f'{right["prefix"]["len"]}')
                    else:
                        payload = left["payload"]
                        out.append(f'{payload["protocol"]} {payload["field"]} {right}')
            return out

        for binding in (lan(prefixes=self.PREFIXES, management_ports=[22],
                            dhcp4=True, manager_binding=MANAGER),
                        lan(safe_binding, prefixes=self.PREFIXES),
                        full_binding(), safe_binding()):
            bound = {"cgroup_path": "system.slice/" + binding["private_unit"],
                     "cgroup_inode": 9}
            lines = [line for line in policy._local_script(binding, bound)
                     .decode().splitlines() if line.startswith("add rule ")]
            rules = [row["rule"] for row in policy._local_expected(binding, bound)
                     if "rule" in row]
            self.assertEqual(len(lines), len(rules))
            for line, rule in zip(lines, rules):
                with self.subTest(line=line):
                    position = 0
                    for fragment in fragments(rule["expr"]):
                        found = line.find(fragment, position)
                        self.assertGreaterEqual(found, 0, fragment)
                        position = found + len(fragment)


if __name__ == "__main__":
    unittest.main()
