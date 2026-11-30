"""CHG-2026-11-15-04: the LAN accepts of the device guard carry no DNS.

A packet evaluator over the Python expected output and postroute chains of
the device guard; the shell render is covered in test_lan_access.py.
"""
import ipaddress
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import aegis_auto_guard_policy as policy  # noqa: E402
from test_lan_access import STATE  # noqa: E402


GUARD_LAN_STATE = (STATE + "lan_access=allow\n"
                   "lan_prefixes=10.0.0.0/8,192.168.5.0/24,"
                   "fd12:3456:789a::/64,fe80::/64\n")


def guard_verdict(rules, packet):
    """First accept/drop of one inet guard chain for a packet (no tag, no ct)."""
    for rule in rules:
        terminal = None
        for part in rule["expr"]:
            if "match" in part:
                if not _guard_match(part["match"], packet):
                    break
            elif "counter" in part or "mangle" in part:
                continue
            elif "accept" in part or "drop" in part:
                terminal = next(iter(part))
                break
            else:
                raise AssertionError(part)
        else:
            continue
        if terminal is not None:
            return terminal
    return "policy"


def _guard_value(right, value):
    if type(right) is dict and "set" in right:
        return any(_guard_value(item, value) for item in right["set"])
    if type(right) is dict and "prefix" in right:
        network = f'{right["prefix"]["addr"]}/{right["prefix"]["len"]}'
        return ipaddress.ip_address(value) in ipaddress.ip_network(network)
    if type(value) is str and type(right) is str and ("." in value or ":" in value):
        try:
            return ipaddress.ip_address(value) == ipaddress.ip_address(right)
        except ValueError:
            pass
    return value == right


def _guard_match(match, packet):
    if match["op"] != "==":
        raise AssertionError(match)
    left, right = match["left"], match["right"]
    family = "ip" if ipaddress.ip_address(packet["daddr"]).version == 4 else "ip6"
    if "meta" in left:
        key = left["meta"]["key"]
        if key == "oifname":
            return _guard_value(right, packet["oif"])
        if key == "mark":
            return _guard_value(right, 0)
        if key == "nfproto":
            return _guard_value(right, "ipv4" if family == "ip" else "ipv6")
        if key == "l4proto":
            return _guard_value(right, packet["l4"])
        if key == "oif":
            return False
    if "payload" in left:
        protocol, field = left["payload"]["protocol"], left["payload"]["field"]
        if protocol in ("ip", "ip6"):
            if protocol != family:
                return False
            if field == "daddr":
                return _guard_value(right, packet["daddr"])
            if field == "hoplimit":
                return _guard_value(right, 64)
            return False
        if protocol in ("tcp", "udp"):
            return (packet["l4"] == protocol and
                    _guard_value(right, packet["sport" if field == "sport" else "dport"]))
        if protocol in ("icmp", "icmpv6"):
            return False
    if "socket" in left or "ct" in left or "fib" in left:
        # An ordinary host process opening a new connection.
        return False
    raise AssertionError(match)


def guard_packet(l4, daddr, dport, oif="eth0"):
    return {"l4": l4, "daddr": daddr, "dport": dport, "sport": 40000, "oif": oif}


class LanDnsGuardDenied(unittest.TestCase):
    """CHG-2026-11-15-04: the LAN accepts of the guard carry no DNS.

    The usual home resolver (the DHCP router) sits inside the private
    connected prefixes, so an accept by destination alone let every system
    resolver query and DNS over TLS/QUIC leave natively, IPv4 and IPv6.
    """

    def _chains(self, state_text):
        expected = policy._expected(policy.parse_state(state_text.encode()), None, None)
        return {chain: expected[chain] for chain in ("output", "postroute")}

    def test_dns_to_an_on_link_resolver_is_dropped(self):
        for chain, rules in self._chains(GUARD_LAN_STATE).items():
            for resolver in ("192.168.5.1", "10.20.30.40",
                             "fd12:3456:789a::1", "fe80::1"):
                for l4, port in (("udp", 53), ("tcp", 53), ("tcp", 853), ("udp", 853)):
                    with self.subTest(chain=chain, resolver=resolver, l4=l4, port=port):
                        self.assertEqual(
                            guard_verdict(rules, guard_packet(l4, resolver, port)), "drop")

    def test_other_lan_traffic_and_mdns_stay_accepted(self):
        for chain, rules in self._chains(GUARD_LAN_STATE).items():
            for probe in (guard_packet("tcp", "192.168.5.20", 445),
                          guard_packet("udp", "10.1.2.3", 5000),
                          guard_packet("tcp", "fd12:3456:789a::20", 8443),
                          guard_packet("udp", "fe80::20", 5000),
                          guard_packet("udp", "203.0.113.228", 5353),
                          guard_packet("udp", "ff02::fb", 5353)):
                with self.subTest(chain=chain, probe=probe):
                    self.assertEqual(guard_verdict(rules, probe), "accept")

    def test_without_lan_access_nothing_changes(self):
        for state in (STATE, STATE + "lan_access=block\nlan_prefixes=\n"):
            closed = self._chains(state)
            for chain, rules in closed.items():
                for probe in (guard_packet("udp", "192.168.5.1", 53),
                              guard_packet("tcp", "192.168.5.20", 445),
                              guard_packet("udp", "9.9.9.9", 53)):
                    with self.subTest(chain=chain, probe=probe):
                        self.assertEqual(guard_verdict(rules, probe), "drop")
        opened = self._chains(GUARD_LAN_STATE)
        for chain, rules in opened.items():
            self.assertEqual(
                guard_verdict(rules, guard_packet("udp", "9.9.9.9", 53)), "drop")
            self.assertEqual(
                guard_verdict(rules, guard_packet("tcp", "127.0.0.53", 53, oif="lo")),
                "accept")


if __name__ == "__main__":
    unittest.main()
