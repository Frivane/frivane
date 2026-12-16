//! Neighbour discovery through the barrier, judged by evaluating the rendered
//! rules against packets. An on-link neighbour may solicit from its global
//! address, so the answer goes to that address (RFC 4861 7.2.4).

use super::*;
use std::net::Ipv6Addr;

const STATE: &str = "schema=aegis_device_guard_v2\narmed=1\nservice=aegis-client.service\nuplink=wan0\nmanager=systemd-networkd.service\ncapture_interface=aegis-tun0\nmanagement_address_policy=current_local\nmanagement_ports=22,2222\ndhcp4=1\ndhcp6=1\ninitramfs_network=absent_verified\n";

/// One outbound ICMPv6 packet on the uplink.
struct Icmp6 {
    kind: u8,
    daddr: &'static str,
    hoplimit: u8,
}

fn icmp_type(name: &str) -> u8 {
    match name {
        "nd-router-solicit" => 133,
        "nd-router-advert" => 134,
        "nd-neighbor-solicit" => 135,
        "nd-neighbor-advert" => 136,
        "nd-redirect" => 137,
        number => number
            .parse()
            .unwrap_or_else(|_| panic!("unknown icmpv6 type {number}")),
    }
}

fn contains(item: &str, daddr: Ipv6Addr) -> bool {
    let (address, length) = item.split_once('/').unwrap_or((item, "128"));
    let address: Ipv6Addr = address.parse().expect("ip6 operand");
    let length: u32 = length.parse().expect("prefix length");
    let mask = u128::MAX.checked_shl(128 - length).unwrap_or(0);
    u128::from(address) & mask == u128::from(daddr) & mask
}

type Tokens<'a> = std::iter::Peekable<std::str::SplitWhitespace<'a>>;

/// One operand: a single token or the members of an anonymous set.
fn operand(tokens: &mut Tokens<'_>, rule: &str) -> Vec<String> {
    let first = tokens.next().expect("operand");
    if first != "{" {
        return vec![first.to_owned()];
    }
    let mut values = vec![];
    for token in tokens.by_ref() {
        if token == "}" {
            return values;
        }
        values.push(token.trim_end_matches(',').to_owned());
    }
    panic!("unterminated set in {rule}");
}

/// Every predicate of the barrier's accepts is understood; an unknown one
/// fails the test instead of being guessed.
fn admits(rule: &str, packet: &Icmp6) -> bool {
    let daddr: Ipv6Addr = packet.daddr.parse().unwrap();
    let mut tokens = rule.split_whitespace().peekable();
    let mut matched = true;
    while let Some(token) = tokens.next() {
        match token {
            "accept" => {
                assert!(tokens.peek().is_none(), "{rule}");
                return matched;
            }
            "oifname" => matched &= operand(&mut tokens, rule) == ["\"wan0\""],
            "ip6" => match tokens.next() {
                Some("hoplimit") => {
                    matched &= operand(&mut tokens, rule) == [packet.hoplimit.to_string()]
                }
                Some("daddr") => {
                    matched &= operand(&mut tokens, rule)
                        .iter()
                        .any(|item| contains(item, daddr))
                }
                other => panic!("unknown ip6 field {other:?} in {rule}"),
            },
            "icmpv6" => {
                assert_eq!(tokens.next(), Some("type"), "{rule}");
                matched &= operand(&mut tokens, rule)
                    .iter()
                    .any(|name| icmp_type(name) == packet.kind)
            }
            // IPv4, TCP, UDP and conntrack-reply predicates never match ICMPv6.
            "ip" | "tcp" | "udp" => {
                tokens.next();
                operand(&mut tokens, rule);
                matched = false;
            }
            "meta" => {
                assert_eq!(tokens.next(), Some("l4proto"), "{rule}");
                matched &= operand(&mut tokens, rule) == ["ipv6-icmp"];
            }
            "ct" => {
                match tokens.next() {
                    Some("direction") => {}
                    Some("original") => assert_eq!(tokens.next(), Some("proto-dst")),
                    other => panic!("unknown ct key {other:?} in {rule}"),
                }
                operand(&mut tokens, rule);
                matched = false;
            }
            other => panic!("unknown predicate {other} in {rule}"),
        }
    }
    panic!("rule without verdict: {rule}");
}

fn chain(text: &str, name: &str) -> Vec<String> {
    let body = text
        .split_once(&format!("\tchain {name} {{\n"))
        .expect("chain")
        .1;
    body.lines()
        .take_while(|line| *line != "\t}")
        .filter(|line| !line.contains("type filter hook"))
        .map(|line| line.trim().to_owned())
        .collect()
}

fn verdict(text: &str, name: &str, packet: &Icmp6) -> bool {
    chain(text, name).iter().any(|rule| admits(rule, packet))
}

fn rendered() -> Vec<String> {
    let broken = "armed=1\nmanagement_ports=22\nuplink=wan0\n";
    [STATE, broken, ""]
        .iter()
        .map(|state| render(state.as_bytes()))
        .collect()
}

const GLOBAL_NEIGHBOUR: &str = "2001:db8:1::b";

#[test]
fn neighbour_solicit_and_advert_reach_a_global_on_link_neighbour() {
    for text in rendered() {
        for name in ["output", "postroute"] {
            for kind in [135, 136] {
                for daddr in [GLOBAL_NEIGHBOUR, "fe80::b", "ff02::1:ff00:b", "fd00::b"] {
                    let packet = Icmp6 {
                        kind,
                        daddr,
                        hoplimit: 255,
                    };
                    assert!(verdict(&text, name, &packet), "{name} {kind} {daddr}");
                    // Only a link-scoped hop limit identifies neighbour discovery.
                    let routed = Icmp6 {
                        hoplimit: 64,
                        ..packet
                    };
                    assert!(!verdict(&text, name, &routed), "{name} {kind} {daddr}");
                }
            }
        }
    }
}

#[test]
fn router_solicitation_stays_link_scoped() {
    for text in rendered() {
        for name in ["output", "postroute"] {
            for (daddr, open) in [
                ("ff02::2", true),
                ("fe80::1", true),
                (GLOBAL_NEIGHBOUR, false),
                ("fd00::1", false),
                ("ff05::2", false),
            ] {
                let packet = Icmp6 {
                    kind: 133,
                    daddr,
                    hoplimit: 255,
                };
                assert_eq!(verdict(&text, name, &packet), open, "{name} {daddr}");
            }
        }
    }
}

#[test]
fn no_rule_sends_router_adverts_redirects_or_other_icmpv6() {
    for text in rendered() {
        for name in ["output", "postroute"] {
            for kind in [1, 2, 3, 4, 128, 129, 130, 131, 132, 134, 137, 143] {
                for daddr in [GLOBAL_NEIGHBOUR, "fe80::1", "ff02::1", "2606:4700::1111"] {
                    let packet = Icmp6 {
                        kind,
                        daddr,
                        hoplimit: 255,
                    };
                    assert!(!verdict(&text, name, &packet), "{name} {kind} {daddr}");
                }
            }
        }
    }
}

#[test]
fn only_the_neighbour_rules_differ_from_the_previous_barrier() {
    let text = render(STATE.as_bytes());
    let expected = [
        "oifname \"lo\" accept",
        "oifname \"wan0\" meta l4proto tcp ct direction reply ct original proto-dst { 22, 2222 } tcp sport { 22, 2222 } accept",
        "ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept",
        "ip6 daddr ff02::1:2 udp sport 546 udp dport 547 accept",
        "ip6 hoplimit 255 ip6 daddr { fe80::/10, ff02::/16 } icmpv6 type nd-router-solicit accept",
        "ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept",
    ];
    assert_eq!(chain(&text, "output"), expected);
    assert_eq!(chain(&text, "postroute"), expected);
    assert!(chain(&text, "forward").is_empty());
    assert!(dropping(&text));
}
