"""Outbound neighbour discovery through the Linux guards (RFC 4861 class).

A self-hosted server on the client's own IPv6 LAN is an on-link neighbour.
It may solicit from its global address; the advertisement answers that
address, and unicast reachability probes go to it as well. Router
solicitation stays limited to fe80::/10 and ff02::/16; router adverts and
redirects are never sent.

The rendered batches come from the committed device guard render() (through
the render harness) and from the legacy TUN guard function in
setup-wide-linux-redirect.sh. A first-match evaluator judges ICMPv6 packets
against them; it refuses any rule grammar it does not know. The packet
behaviour itself is proven natively by test-guard-neighbour-discovery-netns.sh.
"""
import ipaddress
import json
import re
import shlex
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/lib"))
sys.path.insert(0, str(ROOT / "scripts/tests"))

import aegis_auto_guard_policy as policy  # noqa: E402
import auto_guard_render_harness as harness  # noqa: E402

UPLINK, UPLINK_INDEX, TUN_INDEX = "wan0", 2, 37
LAN_PREFIXES = "192.168.5.0/24,fd12:3456:789a::/64"
GLOBAL_NEIGHBOUR = "2001:db8:1::b"
TYPES = {"nd-router-solicit": 133, "nd-router-advert": 134,
         "nd-neighbor-solicit": 135, "nd-neighbor-advert": 136,
         "nd-redirect": 137, "ipv6-icmp": 58, "tcp": 6, "udp": 17, "icmp": 1}
RS_RULE = ("oifname \"%s\" ip6 hoplimit 255 ip6 daddr { fe80::/10, ff02::/16 } "
           "icmpv6 type nd-router-solicit counter accept")
ND_RULE = ("oifname \"%s\" ip6 hoplimit 255 icmpv6 type "
           "{ nd-neighbor-solicit, nd-neighbor-advert } counter accept")
OLD_RULE = ("oifname \"%s\" ip6 hoplimit 255 ip6 daddr { fe80::/10, ff02::/16 } "
            "icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } "
            "counter accept")


def binding(path, inode):
    return {"boot_id": "11111111-2222-3333-4444-555555555555",
            "state_sha256": "0" * 64, "path": path, "inode": inode,
            "invocation": "a" * 32, "ifindex": UPLINK_INDEX}


VARIANTS = {
    "unbound": dict(profile="full-wide-tun"),
    "redirect-safe": dict(profile="wide-redirect-safe"),
    "bound-tun": dict(profile="full-wide-tun", tun_ifindex=TUN_INDEX,
                      client=binding("system.slice/aegis-client.service", "11")),
    "manager-dhcp": dict(profile="full-wide-tun", dhcp4="1", dhcp6="1",
                         manager=binding("system.slice/systemd-networkd.service", "12")),
    "lan-allow": dict(profile="full-wide-tun", lan_access="allow",
                      lan_prefixes=LAN_PREFIXES, guard_dir=str(ROOT / "scripts")),
}


def render_device(mutate=None, **variant):
    arguments = dict(uplink=UPLINK, management_ports="22,2222", client=None,
                     scoped=None) | variant
    code, out, err = harness.render(mutate=mutate, **arguments)
    if (code, err) != (0, ""):
        raise AssertionError((code, err))
    return out


def legacy_function():
    source = (ROOT / "scripts/setup-wide-linux-redirect.sh").read_text()
    match = re.search(r"^  legacy_guard_render\(\) \{\n.*?^  \}\n", source, re.M | re.S)
    assert match is not None
    return match.group()


def render_legacy(function=None, binding_path=""):
    script = ("set -euo pipefail\ntable=aegis_legacy_tun_guard tun=aegis-tun0 "
              "tcp_port=980 udp_port=981\nports=(22 2222)\n"
              + (function or legacy_function())
              + "legacy_guard_render " + shlex.quote(binding_path) + "\n")
    done = subprocess.run([harness.bash(), "-c", script], capture_output=True,
                          text=True, timeout=30, env={"PATH": "/usr/bin:/bin",
                                                      "LC_ALL": "C"})
    assert (done.returncode, done.stderr) == (0, ""), done
    return done.stdout


def chain_rules(batch, chain):
    rules = []
    for line in batch.splitlines():
        words = line.split(" ", 5)
        if words[:2] == ["add", "rule"] and words[4] == chain:
            rules.append(words[5])
    return rules


class Packet:
    """One kernel-originated ICMPv6 packet leaving on the uplink: no socket,
    no packet mark, untracked by conntrack."""

    def __init__(self, kind, daddr, hoplimit=255, saddr="2001:db8:1::a"):
        self.kind, self.hoplimit = kind, hoplimit
        self.daddr, self.saddr = ipaddress.ip_address(daddr), ipaddress.ip_address(saddr)

    def __repr__(self):
        return f"icmpv6 {self.kind} -> {self.daddr} hoplimit {self.hoplimit}"


def operand(words):
    first = words.pop(0)
    if first != "{":
        return [first]
    values = []
    while (word := words.pop(0)) != "}":
        values.append(word.rstrip(","))
    return values


def in_any(address, values):
    return any(address in ipaddress.ip_network(value, strict=False) for value in values)


def matches(rule, packet):
    """True when every predicate of one rule matches; unknown grammar raises."""
    words = shlex.split(rule.split(" comment ")[0].replace("{", " { ").replace("}", " } "),
                        posix=False)
    verdict, ok = None, True
    while words:
        word = words.pop(0)
        if word == "counter":
            continue
        if word in ("accept", "drop"):
            assert not words, rule
            verdict = word
            continue
        if word in ("oifname", "iifname"):
            ok &= operand(words) == [f'"{UPLINK}"']
        elif word == "meta":
            key = words.pop(0)
            if words and words[0] == "set":
                words.pop(0); operand(words)
                continue
            values = operand(words)
            if key == "nfproto":
                ok &= values == ["ipv6"]
            elif key == "l4proto":
                ok &= any(TYPES.get(value, value) in (58, "58") for value in values)
            elif key == "mark":
                ok &= any(int(value, 0) == 0 for value in values)
            elif key == "oif":
                ok &= values == [str(UPLINK_INDEX)]
            elif key == "oifkind":
                ok = False  # the uplink is not a TUN device
            else:
                raise AssertionError((key, rule))
        elif word == "ip":
            words.pop(0); operand(words); ok = False
        elif word == "ip6":
            field = words.pop(0)
            values = operand(words)
            if field == "hoplimit":
                ok &= values == [str(packet.hoplimit)]
            elif field in ("daddr", "saddr"):
                ok &= in_any(getattr(packet, field), values)
            else:
                raise AssertionError((field, rule))
        elif word == "icmpv6":
            assert words.pop(0) == "type", rule
            ok &= any(TYPES.get(value, int(value) if value.isdigit() else -1) ==
                      packet.kind for value in operand(words))
        elif word in ("tcp", "udp"):
            field = words.pop(0)
            if field == "flags":
                while words and words[0] not in ("counter", "accept", "drop"):
                    words.pop(0)
            else:
                operand(words)
            ok = False
        elif word == "@th,0,8":
            operand(words); ok = False
        elif word == "socket":
            words.pop(0); words.pop(0); operand(words); operand(words)
            ok = False  # kernel neighbour discovery has no client socket
        elif word == "ct":
            key = words.pop(0)
            if key in ("original", "reply"):
                key = words.pop(0)
                if key in ("ip", "ip6"):
                    key = words.pop(0)
            if words and words[0] == "set":
                words.pop(0)
            operand(words)
            ok = False  # neighbour discovery is untracked
        else:
            raise AssertionError((word, rule))
    assert verdict is not None or "mark set" in rule, rule
    return ok, verdict


def decision(rules, packet):
    for rule in rules:
        ok, verdict = matches(rule, packet)
        if ok and verdict is not None:
            return verdict
    return "drop"


def batches():
    for name, variant in VARIANTS.items():
        batch = render_device(**variant)
        yield name, batch, ("output", "postroute"), variant.get("lan_access") == "allow"
    for path in ("", "system.slice/aegis-client.service"):
        yield f"legacy:{path or 'unbound'}", render_legacy(binding_path=path), ("output",), False


class NeighbourDiscovery(unittest.TestCase):
    def test_solicit_and_advert_reach_a_global_on_link_neighbour(self):
        for name, batch, chains, _lan in batches():
            for chain in chains:
                rules = chain_rules(batch, chain)
                for kind in (135, 136):
                    for daddr in (GLOBAL_NEIGHBOUR, "fe80::b", "ff02::1:ff00:b", "fd00::b"):
                        with self.subTest(guard=name, chain=chain, kind=kind, daddr=daddr):
                            self.assertEqual(decision(rules, Packet(kind, daddr)), "accept")
                            # Hop limit 255 is what marks on-link discovery.
                            self.assertEqual(decision(rules, Packet(kind, daddr, 64)), "drop")

    def test_router_solicitation_stays_link_scoped(self):
        for name, batch, chains, _lan in batches():
            for chain in chains:
                rules = chain_rules(batch, chain)
                for daddr, verdict in (("ff02::2", "accept"), ("fe80::1", "accept"),
                                       (GLOBAL_NEIGHBOUR, "drop"), ("ff05::2", "drop"),
                                       ("2606:4700::1111", "drop")):
                    with self.subTest(guard=name, chain=chain, daddr=daddr):
                        self.assertEqual(decision(rules, Packet(133, daddr)), verdict)

    def test_no_rule_sends_router_adverts_redirects_or_other_icmpv6(self):
        # LAN access deliberately accepts any packet to its own prefixes;
        # these destinations lie outside them.
        for name, batch, chains, _lan in batches():
            for chain in chains:
                rules = chain_rules(batch, chain)
                for kind in (1, 2, 3, 4, 128, 129, 130, 131, 132, 134, 137, 143):
                    for daddr in (GLOBAL_NEIGHBOUR, "fe80::1", "ff02::1", "2606:4700::1111"):
                        with self.subTest(guard=name, chain=chain, kind=kind, daddr=daddr):
                            self.assertEqual(decision(rules, Packet(kind, daddr)), "drop")

    def test_only_the_neighbour_rule_differs_from_the_previous_device_guard(self):
        new = ("  printf 'add rule inet %s output " + RS_RULE % "%s"
               + "\\n' \"$TABLE\" \"$uplink\"\n")
        start = harness.render_function().index(new)
        end = harness.render_function().index("\n", harness.render_function().index(
            "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert }", start)) + 1
        current = harness.render_function()[start:end]
        previous = ("  printf 'add rule inet %s output " + OLD_RULE % "%s"
                    + "\\n' \"$TABLE\" \"$uplink\"\n")
        for name, variant in VARIANTS.items():
            with self.subTest(variant=name):
                after = render_device(**variant).splitlines()
                before = render_device(mutate=(current, previous), **variant).splitlines()
                for chain in ("output", "postroute"):
                    old = f"add rule inet aegis_device_guard {chain} " + OLD_RULE % UPLINK
                    index = before.index(old)
                    before[index:index + 1] = [
                        f"add rule inet aegis_device_guard {chain} " + RS_RULE % UPLINK,
                        f"add rule inet aegis_device_guard {chain} " + ND_RULE % UPLINK]
                self.assertEqual(after, before)

    def test_only_the_neighbour_rule_differs_from_the_previous_legacy_guard(self):
        function = legacy_function()
        lines = function.splitlines(keepends=True)
        index = next(i for i, line in enumerate(lines) if "nd-router-solicit" in line)
        end = next(i for i, line in enumerate(lines) if "nd-neighbor-advert" in line)
        previous = ("    printf 'add rule inet %s output " + OLD_RULE.replace(
            'oifname "%s" ', "") + "\\n' \"$table\"\n")
        old_function = "".join(lines[:index] + [previous] + lines[end + 1:])
        for path in ("", "system.slice/aegis-client.service"):
            with self.subTest(binding=path or "unbound"):
                after = render_legacy(binding_path=path).splitlines()
                before = render_legacy(old_function, path).splitlines()
                old = "add rule inet aegis_legacy_tun_guard output " + OLD_RULE.replace(
                    'oifname "%s" ', "")
                position = before.index(old)
                before[position:position + 1] = [
                    "add rule inet aegis_legacy_tun_guard output "
                    + RS_RULE.replace('oifname "%s" ', ""),
                    "add rule inet aegis_legacy_tun_guard output "
                    + ND_RULE.replace('oifname "%s" ', "")]
                self.assertEqual(after, before)

    def test_verifier_mirrors_expect_the_same_two_rules(self):
        state = policy.parse_state(
            b"schema=aegis_device_guard_v2\narmed=1\nservice=aegis-client.service\n"
            b"uplink=wan0\nmanager=systemd-networkd.service\ncapture_interface=aegis-tun0\n"
            b"management_address_policy=current_local\nmanagement_ports=22\n"
            b"dhcp4=1\ndhcp6=1\ninitramfs_network=absent_verified\n")
        legacy = {"uplink": "wan0", "management_ipv4": "192.0.2.1", "management_ipv6": "",
                  "management_ports": "22", "dhcp4": "1", "dhcp6": "1"}
        expected_rs = [
            {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "wan0"}},
            {"match": {"op": "==", "left": {"payload": {"protocol": "ip6", "field": "hoplimit"}},
                       "right": 255}},
            {"match": {"op": "==", "left": {"payload": {"protocol": "ip6", "field": "daddr"}},
                       "right": {"set": [{"prefix": {"addr": "fe80::", "len": 10}},
                                         {"prefix": {"addr": "ff02::", "len": 16}}]}}},
            {"match": {"op": "==", "left": {"payload": {"protocol": "icmpv6", "field": "type"}},
                       "right": "nd-router-solicit"}},
            {"counter": {"packets": 0, "bytes": 0}}, {"accept": None}]
        expected_nd = expected_rs[:2] + [
            {"match": {"op": "==", "left": {"payload": {"protocol": "icmpv6", "field": "type"}},
                       "right": {"set": ["nd-neighbor-solicit", "nd-neighbor-advert"]}}},
            {"counter": {"packets": 0, "bytes": 0}}, {"accept": None}]
        for name, rules in (("v2", policy._expected(state, None, None)),
                            ("v1", policy._legacy_expected(legacy, None, None))):
            for chain in ("output", "postroute"):
                with self.subTest(mirror=name, chain=chain):
                    icmpv6 = [rule["expr"] for rule in rules[chain]
                              if '"icmpv6"' in json.dumps(rule)]
                    self.assertEqual(icmpv6, [expected_rs, expected_nd])


if __name__ == "__main__":
    unittest.main()
