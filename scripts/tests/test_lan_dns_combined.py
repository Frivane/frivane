"""Trial build lan-counters + lan-dns + lan-dns-guard: no DNS to the LAN leaves natively.

CHG-2026-11-15-04/-05. One packet model over both rendered policies:
the AUTO local nat OUTPUT table (ip family only, so IPv6 never meets it)
decides first; a redirected packet leaves through lo, anything else keeps its
LAN destination on the uplink and meets the device guard OUTPUT and
POSTROUTING chains. DNS (UDP/TCP 53) and DNS over TLS/QUIC (853) to IPv4,
ULA and link-local LAN resolvers must be captured or dropped in both hooks,
in full_wide_tun and output_only_safe; other LAN traffic and mDNS keep their
native path. Each half alone fails this test (see the change log).
"""
import ipaddress
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import aegis_auto_guard_policy as policy  # noqa: E402
from test_lan_access import full_binding, nft_verdict, packet, safe_binding  # noqa: E402
from test_lan_dns_guard import guard_packet, guard_verdict  # noqa: E402

PREFIXES = ["10.0.0.0/8", "192.168.5.0/24", "fd12:3456:789a::/64", "fe80::/64"]
MODES = {
    "full_wide_tun": (full_binding, "full-wide-tun"),
    "output_only_safe": (safe_binding, "wide-redirect-safe"),
}
RESOLVERS = ("10.0.2.3", "192.168.5.1", "10.20.30.40", "fd12:3456:789a::1", "fe80::1")
DNS = (("udp", 53), ("tcp", 53), ("tcp", 853), ("udp", 853))


def trial_path(mode, l4, daddr, dport):
    """('captured'|'native', guard output verdict, guard postroute verdict)."""
    factory, profile = MODES[mode]
    binding = factory(lan_access="allow", lan_prefixes=list(PREFIXES))
    bound = {"cgroup_path": "system.slice/" + binding["private_unit"], "cgroup_inode": 9}
    state = {"uplink": "eth0", "capture_profile": profile, "management_ports": "22",
             "dhcp4": "0", "dhcp6": "0", "lan_access": "allow",
             "lan_prefixes": ",".join(PREFIXES)}
    guard = policy._expected(state, None, None)
    nat = ("accept",)
    if ipaddress.ip_address(daddr).version == 4:
        nat = nft_verdict(policy._local_expected(binding, bound), packet(l4, daddr, dport))
    if nat[0] == "redirect":
        probe = guard_packet(l4, "127.0.0.1", nat[1], oif="lo")
        kind = "captured"
    else:
        probe = guard_packet(l4, daddr, dport)
        kind = "native"
    return (kind, guard_verdict(guard["output"], probe),
            guard_verdict(guard["postroute"], probe))


class TrialBuildLanDns(unittest.TestCase):
    def test_no_dns_to_a_lan_resolver_leaves_natively(self):
        for mode in MODES:
            for resolver in RESOLVERS:
                for l4, port in DNS:
                    with self.subTest(mode=mode, resolver=resolver, l4=l4, port=port):
                        kind, output, postroute = trial_path(mode, l4, resolver, port)
                        if kind == "captured":
                            self.assertEqual((output, postroute), ("accept", "accept"))
                        else:
                            self.assertEqual((output, postroute), ("drop", "drop"))

    def test_ipv4_dns_is_captured_where_a_capture_exists(self):
        for mode in MODES:
            for resolver in RESOLVERS[:3]:
                for l4, port in DNS:
                    if (mode, l4, port) == ("output_only_safe", "udp", 853):
                        # output_only_safe has no UDP carry: the guard drops it.
                        expected = "native"
                    else:
                        expected = "captured"
                    with self.subTest(mode=mode, resolver=resolver, l4=l4, port=port):
                        self.assertEqual(trial_path(mode, l4, resolver, port)[0], expected)

    def test_other_lan_traffic_and_mdns_stay_native_and_accepted(self):
        for mode in MODES:
            for l4, daddr, port in (("tcp", "192.168.5.20", 445), ("udp", "10.1.2.3", 5000),
                                    ("tcp", "fd12:3456:789a::20", 8443),
                                    ("udp", "fe80::20", 5000), ("udp", "224.0.0.251", 5353),
                                    ("udp", "ff02::fb", 5353)):
                with self.subTest(mode=mode, daddr=daddr, port=port):
                    self.assertEqual(trial_path(mode, l4, daddr, port),
                                     ("native", "accept", "accept"))


if __name__ == "__main__":
    unittest.main()
