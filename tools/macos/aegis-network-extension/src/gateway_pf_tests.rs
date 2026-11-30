use super::*;

/// The CLOSED anchor for vmnet's default bridge (design §5.3, with the
/// `<gw_self>` spoof block). Pinned byte for byte; `pfctl -o none -nvf` on
/// mac-builder prints this text back unchanged (G0 receipt
/// `*-g0-pfctl-golden-o-none.txt`; without `-o none` the optimizer
/// reordered it, receipt `*-g0-pfctl-golden.txt`).
const CLOSED: &str = "\
table <gw_clients> const { 192.168.64.0/24 }
table <gw_local> const { 192.168.64.1 192.168.64.255 255.255.255.255 203.0.113.230/4 }
table <gw_self> const { 192.168.64.1 192.168.64.0 192.168.64.255 }
block drop in quick on bridge100 inet6 all
block drop out quick on bridge100 inet6 all
pass in quick on bridge100 inet proto udp from any port = 68 to any port = 67 no state
block drop in quick on bridge100 inet from <gw_self> to any
block drop in quick on bridge100 inet proto tcp from any to any port = 53
block drop in quick on bridge100 inet proto udp from any to any port = 53
pass in quick on bridge100 inet from <gw_clients> to <gw_local> no state
block drop in quick on bridge100 all
";

/// The ADMITTED anchor for the same bridge and `utun6` with MTU 1280.
const ADMITTED: &str = "\
table <gw_clients> const { 192.168.64.0/24 }
table <gw_local> const { 192.168.64.1 192.168.64.255 255.255.255.255 203.0.113.230/4 }
table <gw_self> const { 192.168.64.1 192.168.64.0 192.168.64.255 }
scrub in on bridge100 inet proto tcp from <gw_clients> to any max-mss 1240 fragment reassemble
rdr on bridge100 inet proto udp from <gw_clients> to any port = 53 -> 198.19.255.2 port 53
rdr on bridge100 inet proto tcp from <gw_clients> to any port = 53 -> 198.19.255.2 port 53
block drop in quick on bridge100 inet6 all
block drop out quick on bridge100 inet6 all
pass in quick on bridge100 inet proto udp from any port = 68 to any port = 67 no state
block drop in quick on bridge100 inet from <gw_self> to any
block drop in quick on bridge100 inet from ! <gw_clients> to any
block drop in quick on bridge100 inet from any to 127.0.0.0/8
block drop in quick on bridge100 inet from any to 169.254.0.0/16
pass in quick on bridge100 route-to utun6 inet proto udp from <gw_clients> to 198.19.255.2 port = 53 keep state
pass in quick on bridge100 route-to utun6 inet proto tcp from <gw_clients> to 198.19.255.2 port = 53 flags S/SA keep state
block drop in quick on bridge100 inet from any to 198.19.0.0/16
pass in quick on bridge100 inet from <gw_clients> to <gw_local> no state
pass in quick on bridge100 route-to utun6 inet proto tcp from <gw_clients> to any no state
pass in quick on bridge100 route-to utun6 inet proto udp from <gw_clients> to any no state
block drop in quick on bridge100 all
pass in quick on utun6 route-to bridge100 inet proto tcp from ! <gw_clients> to <gw_clients> no state
pass in quick on utun6 route-to bridge100 inet proto udp from ! <gw_clients> to <gw_clients> no state
block drop in quick on utun6 inet from any to <gw_clients>
";

pub(crate) fn lan() -> LanGeneration {
    LanGeneration {
        name: "bridge100".into(),
        index: 23,
        address: "192.168.64.1".parse().unwrap(),
        subnet: Ipv4Net::parse("192.168.64.0/24").unwrap(),
    }
}

pub(crate) fn clients() -> Vec<Ipv4Net> {
    vec![Ipv4Net::parse("192.168.64.0/24").unwrap()]
}

pub(crate) fn utun6() -> TunnelIdentity {
    TunnelIdentity {
        name: "utun6".into(),
        index: 31,
        mtu: 1280,
    }
}

/// What pfctl would print for `rendered`: rules and translations with
/// pfctl's own spacing, tables sorted and indented.
pub(crate) fn printed(rendered: &Rendered) -> Readback {
    let indent = |lines: &[String]| {
        lines
            .iter()
            .map(|line| format!("{line}\n"))
            .collect::<String>()
    };
    let mut names: Vec<&str> = rendered.tables.iter().map(|(n, _)| *n).collect();
    names.sort();
    Readback {
        rules: indent(&rendered.rules),
        nat: indent(&rendered.nat),
        table_names: names.iter().map(|n| format!("{n}\n")).collect(),
        tables: rendered
            .tables
            .iter()
            .map(|(name, entries)| {
                let mut sorted = entries.clone();
                sorted.sort();
                (
                    (*name).to_owned(),
                    sorted.iter().map(|e| format!("   {e}\n")).collect(),
                )
            })
            .collect(),
    }
}

#[test]
fn gateway_pf_closed_render_is_pinned() {
    let closed = render(&lan(), &clients(), None).unwrap();
    assert_eq!(closed.phase, Phase::Closed);
    assert_eq!(closed.text, CLOSED);
    assert!(closed.nat.is_empty());
    // The load text's rule lines are the expected read-back.
    let rule_lines: Vec<String> = CLOSED
        .lines()
        .filter(|l| !l.starts_with("table "))
        .map(str::to_owned)
        .collect();
    assert_eq!(closed.rules, rule_lines);
}

#[test]
fn gateway_pf_admitted_render_is_pinned() {
    let admitted = render(&lan(), &clients(), Some(&utun6())).unwrap();
    assert_eq!(admitted.phase, Phase::Admitted);
    assert_eq!(admitted.text, ADMITTED);
    assert_eq!(admitted.nat.len(), 2);
    assert!(admitted.rules[0].starts_with("scrub in on bridge100"));
    let digest = admitted.digest();
    assert_eq!(digest.len(), 64);
    assert_ne!(digest, render(&lan(), &clients(), None).unwrap().digest());
}

#[test]
fn gateway_pf_rule_invariants_hold_for_every_phase() {
    for tunnel in [None, Some(utun6())] {
        let rendered = render(&lan(), &clients(), tunnel.as_ref()).unwrap();
        let lan_rules: Vec<&String> = rendered
            .rules
            .iter()
            .filter(|r| r.contains(" on bridge100 ") && !r.starts_with("scrub "))
            .collect();
        // Every LAN filter rule is quick, so no later anchor (Internet
        // Sharing's non-quick pass, its NAT) decides a LAN packet.
        assert!(
            lan_rules.iter().all(|r| r.contains(" quick on ")),
            "{lan_rules:?}"
        );
        // The last inbound LAN rule drops everything not passed above.
        let last_in = lan_rules
            .iter()
            .rev()
            .find(|r| r.contains(" in quick on bridge100"))
            .unwrap();
        assert_eq!(**last_in, "block drop in quick on bridge100 all");
        // IPv6 is dropped first in both directions (D3).
        assert_eq!(
            rendered
                .rules
                .iter()
                .filter(|r| r.contains("inet6"))
                .count(),
            2
        );
        assert!(
            rendered
                .rules
                .iter()
                .position(|r| r.contains("inet6"))
                .unwrap()
                <= 1
        );
        // No ICMP is ever passed beyond the Mac's own LAN addresses.
        assert!(!rendered.text.contains("icmp"));
        // Only the LAN bridge and the AEGIS utun appear.
        for rule in rendered.rules.iter().chain(rendered.nat.iter()) {
            for word in rule.split_whitespace() {
                let is_if = word.starts_with("en")
                    || word.starts_with("utun")
                    || word.starts_with("bridge");
                if is_if {
                    assert!(word == "bridge100" || word == "utun6", "{rule}");
                }
            }
        }
        // Every route-to targets the tunnel from the LAN, or the LAN from
        // the tunnel, and every pass to the tunnel names a client source.
        for rule in rendered.rules.iter().filter(|r| r.contains("route-to")) {
            assert!(
                (rule.contains("on bridge100 route-to utun6")
                    && rule.contains("from <gw_clients>"))
                    || (rule.contains("on utun6 route-to bridge100")
                        && rule.contains("to <gw_clients>")),
                "{rule}"
            );
        }
        assert!(!rendered.text.contains("/etc/pf.conf"));
        assert!(!rendered.text.contains("anchor"));
    }
    let closed = render(&lan(), &clients(), None).unwrap();
    assert!(!closed.text.contains("route-to"));
    assert!(!closed.text.contains("utun"));
}

#[test]
fn gateway_pf_render_refusals() {
    assert_eq!(render(&lan(), &[], None), Err("render_no_clients"));
    let outside = vec![Ipv4Net::parse("192.168.65.0/24").unwrap()];
    assert_eq!(
        render(&lan(), &outside, None),
        Err("render_client_outside_lan")
    );
    for (name, index, mtu, code) in [
        ("utun", 31, 1280, "tunnel_name_invalid"),
        ("ipsec0", 31, 1280, "tunnel_name_invalid"),
        ("utun6;", 31, 1280, "tunnel_name_invalid"),
        ("utun6", 0, 1280, "tunnel_index_invalid"),
        ("utun6", 31, 1279, "tunnel_mtu_invalid"),
    ] {
        let tunnel = TunnelIdentity {
            name: name.into(),
            index,
            mtu,
        };
        assert_eq!(render(&lan(), &clients(), Some(&tunnel)), Err(code));
    }
    // A /32 client prints as a host, as pfctl prints it.
    let host = vec![Ipv4Net::parse("192.168.64.7/32").unwrap()];
    let rendered = render(&lan(), &host, None).unwrap();
    assert!(rendered
        .text
        .starts_with("table <gw_clients> const { 192.168.64.7 }\n"));
}

#[test]
fn gateway_pf_verifier_accepts_the_exact_readback() {
    for tunnel in [None, Some(utun6())] {
        let rendered = render(&lan(), &clients(), tunnel.as_ref()).unwrap();
        assert_eq!(verify(&rendered, &printed(&rendered)), Ok(()));
        // Whitespace alone is normalised.
        let mut spaced = printed(&rendered);
        spaced.rules = spaced.rules.replace(' ', "  ").replace('\n', " \n\n");
        assert_eq!(verify(&rendered, &spaced), Ok(()));
    }
}

#[test]
fn gateway_pf_verifier_negative_controls() {
    let rendered = render(&lan(), &clients(), Some(&utun6())).unwrap();
    let good = printed(&rendered);
    let mutate = |f: &dyn Fn(&mut Readback)| {
        let mut readback = good.clone();
        f(&mut readback);
        verify(&rendered, &readback).map_err(|m| m.code)
    };
    // An extra rule (another product's pass inside our anchor).
    assert_eq!(
        mutate(&|r| r.rules.push_str("pass in quick on bridge100 all\n")),
        Err("pf_rules_differ")
    );
    // A rule missing `quick`.
    assert_eq!(
        mutate(&|r| r.rules = r.rules.replacen(
            "block drop in quick on bridge100 all",
            "block drop in on bridge100 all",
            1
        )),
        Err("pf_rules_differ")
    );
    // The wrong utun (a stale or reused number).
    assert_eq!(
        mutate(&|r| r.rules = r.rules.replace("utun6", "utun7")),
        Err("pf_rules_differ")
    );
    // Rules reordered.
    assert_eq!(
        mutate(&|r| {
            let mut lines: Vec<&str> = r.rules.lines().collect();
            lines.swap(1, 2);
            r.rules = lines.join("\n");
        }),
        Err("pf_rules_differ")
    );
    // A missing rule.
    assert_eq!(
        mutate(&|r| r.rules = r.rules.lines().skip(1).collect::<Vec<_>>().join("\n")),
        Err("pf_rules_differ")
    );
    // A missing or altered translation.
    assert_eq!(mutate(&|r| r.nat.clear()), Err("pf_nat_differs"));
    assert_eq!(
        mutate(&|r| r.nat = r.nat.replace("198.19.255.2", "192.168.64.1")),
        Err("pf_nat_differs")
    );
    // Tables: a wrong entry, an extra entry, a missing table, an extra table.
    assert_eq!(
        mutate(&|r| r.tables[0].1 = "   192.168.0.0/16\n".into()),
        Err("pf_table_entries_differ")
    );
    assert_eq!(
        mutate(&|r| r.tables[0].1.push_str("   10.0.0.0/8\n")),
        Err("pf_table_entries_differ")
    );
    assert_eq!(
        mutate(&|r| {
            r.tables.remove(0);
        }),
        Err("pf_table_missing")
    );
    assert_eq!(
        mutate(&|r| r.table_names.push_str("gw_extra\n")),
        Err("pf_tables_differ")
    );
    // The CLOSED read-back never verifies as ADMITTED, nor the inverse.
    let closed = render(&lan(), &clients(), None).unwrap();
    assert!(verify(&rendered, &printed(&closed)).is_err());
    assert!(verify(&closed, &good).is_err());
}

#[test]
fn gateway_pf_absent_anchor_and_main_ruleset_checks() {
    assert_eq!(verify_absent(&Readback::default()), Ok(()));
    let rendered = render(&lan(), &clients(), None).unwrap();
    assert_eq!(
        verify_absent(&printed(&rendered)).map_err(|m| m.code),
        Err("pf_anchor_rules_remain")
    );
    let only_tables = Readback {
        table_names: "gw_clients\n".into(),
        ..Default::default()
    };
    assert_eq!(
        verify_absent(&only_tables).map_err(|m| m.code),
        Err("pf_anchor_tables_remain")
    );
    // The stock /etc/pf.conf as `pfctl -sr` / `-sn` print it.
    let rules =
        "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n";
    let nat = "nat-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple/*\" all\n";
    assert_eq!(main_references_com_apple(rules, nat), Ok(()));
    assert_eq!(
        main_references_com_apple("anchor \"com.apple/*\" all\n", nat),
        Err("pf_main_scrub_anchor_missing")
    );
    assert_eq!(
        main_references_com_apple(
            "scrub-anchor \"com.apple/*\" all fragment reassemble\n",
            nat
        ),
        Err("pf_main_anchor_missing")
    );
    // Another product's anchor in place of Apple's does not count.
    assert_eq!(
        main_references_com_apple(&rules.replace("com.apple", "com.other"), nat),
        Err("pf_main_scrub_anchor_missing")
    );
    assert_eq!(
        main_references_com_apple(rules, "nat-anchor \"com.apple/*\" all\n"),
        Err("pf_main_rdr_anchor_missing")
    );
}

#[test]
fn gateway_pf_status_parsers() {
    assert_eq!(
        parse_enable_token("pf enabled\nToken : 12345678901234567\n"),
        Some(12345678901234567)
    );
    assert_eq!(
        parse_enable_token(
            "No ALTQ support in kernel\nALTQ related functions disabled\npf enabled\nToken : 42"
        ),
        Some(42)
    );
    assert_eq!(parse_enable_token("pf enabled\n"), None);
    assert_eq!(parse_enable_token("Token : 0\n"), None);
    assert_eq!(parse_enable_token("Token : x\n"), None);
    let references = "TOKENS:\nPID      Process Name                TOKEN                     TIMESTAMP\n431      pfctl                       12345678901234567         2 days ago\n";
    assert!(references_token(references, 12345678901234567));
    assert!(!references_token(references, 1234567890123456));
    assert!(info_enabled(
        "Status: Enabled for 0 days 00:01:02           Debug: Urgent\n"
    ));
    assert!(!info_enabled(
        "Status: Disabled                             Debug: Urgent\n"
    ));
}

#[test]
fn gateway_pf_argv_is_fixed_and_shell_free() {
    let all: Vec<Vec<String>> = vec![
        argv_enable(),
        argv_release(7),
        argv_load(),
        argv_flush(),
        argv_show("rules"),
        argv_show("nat"),
        argv_show("Tables"),
        argv_table("gw_clients"),
        argv_main("rules"),
        argv_main("nat"),
        argv_status("info"),
        argv_status("References"),
    ]
    .into_iter()
    .chain(argv_kill(&clients()[0]))
    .collect();
    for argv in &all {
        assert_eq!(argv[0], "/sbin/pfctl");
        for arg in argv {
            assert!(!arg.contains("pf.conf"), "{argv:?}");
            assert!(!arg.contains(['|', ';', '&', '$', '`', '\n']), "{argv:?}");
        }
    }
    // Every load, flush and anchor read names our anchor only.
    for argv in [argv_flush(), argv_show("rules"), argv_table("gw_local")] {
        assert_eq!(&argv[1..3], ["-a", ANCHOR]);
    }
    // The optimizer is off for every load (it reorders quick rules).
    assert_eq!(argv_load()[1..], ["-o", "none", "-a", ANCHOR, "-f", "-"]);
    assert_eq!(argv_flush()[3..], ["-F", "all"]);
    assert!(ANCHOR.starts_with("com.apple/250."));
    assert_eq!(
        argv_kill(&clients()[0]),
        [
            vec![
                "/sbin/pfctl".to_owned(),
                "-k".into(),
                "192.168.64.0/24".into()
            ],
            vec![
                "/sbin/pfctl".to_owned(),
                "-k".into(),
                "0.0.0.0/0".into(),
                "-k".into(),
                "192.168.64.0/24".into()
            ],
        ]
    );
}
