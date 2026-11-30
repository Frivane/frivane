//! B-06 macOS LAN gateway, step G4: the pf anchor renderer, the `pfctl`
//! argument vectors and the strict read-back verifier.
//!
//! The helper owns exactly one anchor, `com.apple/250.AegisGateway`. The
//! stock `/etc/pf.conf` evaluates every `com.apple/*` sub-anchor (scrub,
//! rdr and filter), so `/etc/pf.conf` is never edited or loaded here, and
//! the Internet Sharing, AirDrop and Application Firewall anchors are never
//! touched (design §5.2, §5.3).
//!
//! The renderer writes every rule in `pfctl`'s own print form, one rule per
//! protocol, so the text loaded and the text `pfctl -sr`/`-sn` prints back
//! are the same lines. The G0 parse-only probe on mac-builder (macOS 26.3.1,
//! kernel 25D2128, `pfctl -nvf`, no root) fixed that form:
//!
//! - `route-to (utun6)` is a syntax error on macOS; the bare form
//!   `route-to utun6` is accepted and printed back as is. With no address
//!   pf_route keeps the packet's destination as the next hop, which is the
//!   client itself on the bridge (ARP resolves the right host) and does not
//!   matter on the point-to-point utun.
//! - lists are expanded (`proto { tcp udp }` prints as two rules), ports
//!   print as `port = 53`, TCP `keep state` prints as `flags S/SA keep
//!   state` and `scrub ... max-mss` prints with `fragment reassemble`.
//!
//! The verifier rebuilds the expected lines from the same inputs and
//! compares them with the read-back, normalising whitespace only: an extra
//! or missing rule, a missing `quick`, another utun or bridge, or another
//! table entry each refuse (B-14's source-derived verifier).
use crate::gateway_scope::{utun_name, Ipv4Net, LanGeneration};
use sha2::{Digest, Sha256};
use std::net::Ipv4Addr;

/// The one anchor the helper owns.
pub const ANCHOR: &str = "com.apple/250.AegisGateway";
/// `pfctl`, the only program besides `sysctl` the helper runs, never
/// through a shell.
pub const PFCTL: &str = "/sbin/pfctl";
/// The engine's in-tunnel DNS anchor (`policy::DNS_ANCHOR_V4`).
pub const DNS_ANCHOR: Ipv4Addr = Ipv4Addr::new(198, 19, 255, 2);
/// The tunnel interface's own address (`policy::INTERFACE_V4`); the helper
/// cross-checks it on the provider-named utun before admitting.
pub const TUNNEL_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 19, 255, 1);
/// Tables the anchor defines.
pub const TABLES: [&str; 3] = ["gw_clients", "gw_local", "gw_self"];

/// The AEGIS utun the provider reported and the helper cross-checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelIdentity {
    pub name: String,
    pub index: u32,
    pub mtu: u16,
}

impl TunnelIdentity {
    /// `utunN`, a usable MTU (1280..=65535) and a non-zero index.
    pub fn admitted(&self) -> Result<(), &'static str> {
        if !utun_name(&self.name) {
            return Err("tunnel_name_invalid");
        }
        if self.index == 0 {
            return Err("tunnel_index_invalid");
        }
        if self.mtu < 1280 {
            return Err("tunnel_mtu_invalid");
        }
        Ok(())
    }
    /// TCP MSS the scrub rule clamps LAN SYNs to: the tunnel MTU less the
    /// IPv4 and TCP headers.
    pub fn max_mss(&self) -> u16 {
        self.mtu - 40
    }
    pub fn key(&self) -> String {
        format!("{}:{}:{}", self.name, self.index, self.mtu)
    }
}

/// What one render is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Closed,
    Admitted,
}

/// One rendered anchor: the text `pfctl -f -` loads and the lines each
/// read-back must print.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rendered {
    pub phase: Phase,
    /// The anchor file (`pfctl -a ANCHOR -f -` on stdin).
    pub text: String,
    /// `pfctl -a ANCHOR -sr`: scrub then filter rules.
    pub rules: Vec<String>,
    /// `pfctl -a ANCHOR -sn`: rdr rules.
    pub nat: Vec<String>,
    /// Every table and its entries, in `TABLES` order.
    pub tables: Vec<(&'static str, Vec<String>)>,
}

impl Rendered {
    /// SHA-256 of the loaded text, the journal's rule digest.
    pub fn digest(&self) -> String {
        crate::gateway_scope::hex(&Sha256::digest(self.text.as_bytes()))
    }
}

fn host(address: Ipv4Addr) -> String {
    address.to_string()
}

fn net(cidr: &Ipv4Net) -> String {
    if cidr.prefix() == 32 {
        cidr.network().to_string()
    } else {
        cidr.to_string()
    }
}

/// The anchor for `lan` and `clients`: CLOSED without a tunnel, ADMITTED
/// with one. CLOSED passes only DHCP to the Mac's server and the clients'
/// traffic to the Mac's own LAN addresses; everything else from the LAN is
/// dropped, IPv6 in both directions, and DNS to any address.
pub fn render(
    lan: &LanGeneration,
    clients: &[Ipv4Net],
    tunnel: Option<&TunnelIdentity>,
) -> Result<Rendered, &'static str> {
    if clients.is_empty() {
        return Err("render_no_clients");
    }
    if clients.iter().any(|cidr| !cidr.subnet_of(&lan.subnet)) {
        return Err("render_client_outside_lan");
    }
    if let Some(tunnel) = tunnel {
        tunnel.admitted()?;
    }
    let ifname = lan.name.as_str();
    let mut entries_clients: Vec<String> = clients.iter().map(net).collect();
    entries_clients.dedup();
    let local = vec![
        host(lan.address),
        host(lan.subnet.broadcast()),
        "255.255.255.255".to_owned(),
        "203.0.113.230/4".to_owned(),
    ];
    let own = vec![
        host(lan.address),
        host(lan.subnet.network()),
        host(lan.subnet.broadcast()),
    ];
    let tables = vec![
        ("gw_clients", entries_clients),
        ("gw_local", local),
        ("gw_self", own),
    ];
    let mut rules = Vec::new();
    let mut nat = Vec::new();
    if let Some(tunnel) = tunnel {
        rules.push(format!(
            "scrub in on {ifname} inet proto tcp from <gw_clients> to any max-mss {} fragment reassemble",
            tunnel.max_mss()
        ));
        for proto in ["udp", "tcp"] {
            nat.push(format!(
                "rdr on {ifname} inet proto {proto} from <gw_clients> to any port = 53 -> {DNS_ANCHOR} port 53"
            ));
        }
    }
    rules.push(format!("block drop in quick on {ifname} inet6 all"));
    rules.push(format!("block drop out quick on {ifname} inet6 all"));
    rules.push(format!(
        "pass in quick on {ifname} inet proto udp from any port = 68 to any port = 67 no state"
    ));
    rules.push(format!(
        "block drop in quick on {ifname} inet from <gw_self> to any"
    ));
    match tunnel {
        None => {
            for proto in ["tcp", "udp"] {
                rules.push(format!(
                    "block drop in quick on {ifname} inet proto {proto} from any to any port = 53"
                ));
            }
            rules.push(format!(
                "pass in quick on {ifname} inet from <gw_clients> to <gw_local> no state"
            ));
            rules.push(format!("block drop in quick on {ifname} all"));
        }
        Some(tunnel) => {
            let tun = tunnel.name.as_str();
            rules.push(format!(
                "block drop in quick on {ifname} inet from ! <gw_clients> to any"
            ));
            for reserved in ["127.0.0.0/8", "169.254.0.0/16"] {
                rules.push(format!(
                    "block drop in quick on {ifname} inet from any to {reserved}"
                ));
            }
            rules.push(format!(
                "pass in quick on {ifname} route-to {tun} inet proto udp from <gw_clients> to {DNS_ANCHOR} port = 53 keep state"
            ));
            rules.push(format!(
                "pass in quick on {ifname} route-to {tun} inet proto tcp from <gw_clients> to {DNS_ANCHOR} port = 53 flags S/SA keep state"
            ));
            rules.push(format!(
                "block drop in quick on {ifname} inet from any to 198.19.0.0/16"
            ));
            rules.push(format!(
                "pass in quick on {ifname} inet from <gw_clients> to <gw_local> no state"
            ));
            for proto in ["tcp", "udp"] {
                rules.push(format!(
                    "pass in quick on {ifname} route-to {tun} inet proto {proto} from <gw_clients> to any no state"
                ));
            }
            rules.push(format!("block drop in quick on {ifname} all"));
            for proto in ["tcp", "udp"] {
                rules.push(format!(
                    "pass in quick on {tun} route-to {ifname} inet proto {proto} from ! <gw_clients> to <gw_clients> no state"
                ));
            }
            rules.push(format!(
                "block drop in quick on {tun} inet from any to <gw_clients>"
            ));
        }
    }
    let mut text = String::new();
    for (name, entries) in &tables {
        text.push_str(&format!(
            "table <{name}> const {{ {} }}\n",
            entries.join(" ")
        ));
    }
    // pf requires scrub, then translation, then filter rules.
    let scrub = rules.iter().filter(|rule| rule.starts_with("scrub "));
    let filter = rules.iter().filter(|rule| !rule.starts_with("scrub "));
    for line in scrub.chain(nat.iter()).chain(filter) {
        text.push_str(line);
        text.push('\n');
    }
    Ok(Rendered {
        phase: if tunnel.is_some() {
            Phase::Admitted
        } else {
            Phase::Closed
        },
        text,
        rules,
        nat,
        tables,
    })
}

// ---------------------------------------------------------------------------
// pfctl argument vectors (fixed argv, rules on stdin, never a shell)

/// `pfctl -E`: enable pf and take a reference token.
pub fn argv_enable() -> Vec<String> {
    vec![PFCTL.into(), "-E".into()]
}
/// `pfctl -X TOKEN`: release our reference.
pub fn argv_release(token: u64) -> Vec<String> {
    vec![PFCTL.into(), "-X".into(), token.to_string()]
}
/// `pfctl -o none -a ANCHOR -f -`: load the anchor from stdin with the
/// rule optimizer off. The default `basic` optimizer reorders adjacent
/// `block quick` rules (G0: the CLOSED anchor printed back with the
/// port-53 blocks before the `<gw_self>` block), which the strict verifier
/// would refuse; with `-o none` the kernel holds the rendered order.
pub fn argv_load() -> Vec<String> {
    vec![
        PFCTL.into(),
        "-o".into(),
        "none".into(),
        "-a".into(),
        ANCHOR.into(),
        "-f".into(),
        "-".into(),
    ]
}
/// `pfctl -a ANCHOR -F all`: flush our anchor only.
pub fn argv_flush() -> Vec<String> {
    vec![
        PFCTL.into(),
        "-a".into(),
        ANCHOR.into(),
        "-F".into(),
        "all".into(),
    ]
}
/// The read-backs, in order: rules, translation, table names.
pub fn argv_show(what: &str) -> Vec<String> {
    vec![
        PFCTL.into(),
        "-a".into(),
        ANCHOR.into(),
        "-s".into(),
        what.into(),
    ]
}
pub fn argv_table(table: &str) -> Vec<String> {
    vec![
        PFCTL.into(),
        "-a".into(),
        ANCHOR.into(),
        "-t".into(),
        table.into(),
        "-T".into(),
        "show".into(),
    ]
}
/// The main ruleset's filter (`-sr`) and translation (`-sn`) rules.
pub fn argv_main(what: &str) -> Vec<String> {
    vec![PFCTL.into(), "-s".into(), what.into()]
}
/// `pfctl -s info` and `pfctl -s References`.
pub fn argv_status(what: &str) -> Vec<String> {
    vec![PFCTL.into(), "-s".into(), what.into()]
}
/// State kills for one client CIDR: states from it, and states to it.
pub fn argv_kill(cidr: &Ipv4Net) -> [Vec<String>; 2] {
    let cidr = net(cidr);
    [
        vec![PFCTL.into(), "-k".into(), cidr.clone()],
        vec![
            PFCTL.into(),
            "-k".into(),
            "0.0.0.0/0".into(),
            "-k".into(),
            cidr,
        ],
    ]
}

// ---------------------------------------------------------------------------
// Read-back parsing and the strict verifier

/// What `pfctl` printed for our anchor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Readback {
    /// `-a ANCHOR -s rules` stdout.
    pub rules: String,
    /// `-a ANCHOR -s nat` stdout.
    pub nat: String,
    /// `-a ANCHOR -s Tables` stdout.
    pub table_names: String,
    /// `-a ANCHOR -t T -T show` stdout per table name listed.
    pub tables: Vec<(String, String)>,
}

/// Lines with runs of whitespace collapsed, blank lines dropped. Nothing
/// else is normalised.
pub fn normalised_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|line| !line.is_empty())
        .collect()
}

/// Why a read-back differs; a stable code and the first differing line
/// index (never an address in logs: the caller logs the code only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mismatch {
    pub code: &'static str,
    pub index: usize,
}

fn same_lines(expected: &[String], printed: &str, code: &'static str) -> Result<(), Mismatch> {
    let printed = normalised_lines(printed);
    let first = expected
        .iter()
        .zip(printed.iter())
        .position(|(want, got)| want != got)
        .unwrap_or(expected.len().min(printed.len()));
    if printed.len() == expected.len() && first == expected.len() {
        Ok(())
    } else {
        Err(Mismatch { code, index: first })
    }
}

/// Compare a read-back with the rendered anchor. Rules and translations
/// compare line by line in order; the table names compare as a set (pfctl
/// lists them sorted); each table's entries compare as a set (pfctl prints
/// a radix walk).
pub fn verify(expected: &Rendered, readback: &Readback) -> Result<(), Mismatch> {
    same_lines(&expected.rules, &readback.rules, "pf_rules_differ")?;
    same_lines(&expected.nat, &readback.nat, "pf_nat_differs")?;
    let mut names = normalised_lines(&readback.table_names);
    names.sort();
    let mut want: Vec<String> = expected
        .tables
        .iter()
        .map(|(n, _)| (*n).to_owned())
        .collect();
    want.sort();
    if names != want {
        return Err(Mismatch {
            code: "pf_tables_differ",
            index: 0,
        });
    }
    for (index, (name, entries)) in expected.tables.iter().enumerate() {
        let printed = readback
            .tables
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, text)| text.as_str())
            .ok_or(Mismatch {
                code: "pf_table_missing",
                index,
            })?;
        let mut got = normalised_lines(printed);
        got.sort();
        let mut want = entries.clone();
        want.sort();
        if got != want {
            return Err(Mismatch {
                code: "pf_table_entries_differ",
                index,
            });
        }
    }
    Ok(())
}

/// An empty anchor (after a flush, or before any opt-in): no rule, no
/// translation and no table.
pub fn verify_absent(readback: &Readback) -> Result<(), Mismatch> {
    for (text, code) in [
        (&readback.rules, "pf_anchor_rules_remain"),
        (&readback.nat, "pf_anchor_nat_remains"),
        (&readback.table_names, "pf_anchor_tables_remain"),
    ] {
        if !normalised_lines(text).is_empty() {
            return Err(Mismatch { code, index: 0 });
        }
    }
    Ok(())
}

/// The main ruleset still evaluates every `com.apple/*` sub-anchor for
/// scrub, rdr and filter rules (design §7 item 5: refuse if missing). The
/// arguments are `pfctl -sr` and `pfctl -sn` of the main ruleset. Only the
/// rule kind and anchor path are compared: the stock `scrub-anchor` prints
/// with its `fragment reassemble` option.
pub fn main_references_com_apple(main_rules: &str, main_nat: &str) -> Result<(), &'static str> {
    let has = |text: &str, kind: &str| {
        normalised_lines(text).iter().any(|line| {
            let mut words = line.split_whitespace();
            words.next() == Some(kind) && words.next() == Some("\"com.apple/*\"")
        })
    };
    if !has(main_rules, "scrub-anchor") {
        return Err("pf_main_scrub_anchor_missing");
    }
    if !has(main_rules, "anchor") {
        return Err("pf_main_anchor_missing");
    }
    if !has(main_nat, "rdr-anchor") {
        return Err("pf_main_rdr_anchor_missing");
    }
    Ok(())
}

/// The token `pfctl -E` printed (`Token : N`, on stdout or stderr).
pub fn parse_enable_token(output: &str) -> Option<u64> {
    output.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        (key.trim() == "Token")
            .then(|| value.trim().parse::<u64>().ok())
            .flatten()
            .filter(|token| *token != 0)
    })
}

/// Whether `pfctl -s References` lists `token` (a whitespace-separated
/// field of a line; the header names the columns).
pub fn references_token(output: &str, token: u64) -> bool {
    let token = token.to_string();
    output
        .lines()
        .any(|line| line.split_whitespace().any(|field| field == token))
}

/// Whether `pfctl -s info` reports pf enabled.
pub fn info_enabled(output: &str) -> bool {
    output.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next() == Some("Status:") && words.next() == Some("Enabled")
    })
}

#[cfg(test)]
#[path = "gateway_pf_tests.rs"]
mod tests;
