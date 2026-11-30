use super::*;
use crate::gateway_pf::ANCHOR;
use std::collections::HashMap;

const VMNET: &str = r#"{"schema":1,"opt_in":true,"ip_families":["ipv4"],"capture":"macos_utun_route_to","lan":[{"interface":"bridge100","client_cidrs":["192.168.64.0/24"]}]}"#;
const NARROW: &str = r#"{"schema":1,"opt_in":true,"ip_families":["ipv4"],"capture":"macos_utun_route_to","lan":[{"interface":"bridge100","client_cidrs":["192.168.64.0/25"]}]}"#;
const STOCK_RULES: &str =
    "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n";
const STOCK_NAT: &str = "nat-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple/*\" all\n";

#[derive(Clone, Debug)]
pub(crate) enum Provider {
    Open(TunnelIdentity),
    Closed(&'static str),
    Down,
}

/// A simulated Mac: sysctls, a pf with tokens and one anchor, interfaces,
/// the provider and the helper's files. Every mutation is counted; with
/// `crash_at` set, that mutation and everything after it fails (the
/// helper process died there).
#[derive(Clone, Debug)]
pub(crate) struct Fake {
    pub kernel: String,
    pub forwarding: Forwarding,
    pub pf_enabled: bool,
    pub tokens: Vec<u64>,
    pub next_token: u64,
    pub anchor: Option<String>,
    pub main_rules: String,
    pub main_nat: String,
    pub foreign: Vec<String>,
    pub interfaces: HashMap<String, InterfaceView>,
    pub tunnels: HashMap<String, TunnelView>,
    pub primary: Option<String>,
    pub provider: Provider,
    pub requests: Vec<HeartbeatRequest>,
    pub files: HashMap<Stored, Vec<u8>>,
    pub now: u64,
    pub log: Vec<String>,
    pub mutations: usize,
    pub crash_at: Option<usize>,
    pub crashed: bool,
    /// `(argv substring, exit status)`: a pfctl run that fails.
    pub fail_argv: Vec<(String, i32)>,
    pub forwarding_on_load: bool,
    pub off_confirmations: usize,
    pub fail_off_confirmation: bool,
    pub unscoped_holds: usize,
    /// Hold returns `xpc_timeout` at the start of the wait. `route_to_at_hold`
    /// is whether ADMITTED `route-to` was still loaded at that instant.
    pub hang_hold: bool,
    pub route_to_at_hold: Option<bool>,
    /// Whether `route-to` was loaded when the unscoped provider hold ran.
    pub route_to_at_unscoped_hold: Option<bool>,
}

pub(crate) fn utun6() -> TunnelIdentity {
    TunnelIdentity {
        name: "utun6".into(),
        index: 31,
        mtu: 1280,
    }
}

fn utun_view(index: u32) -> TunnelView {
    TunnelView {
        index,
        mtu: 1280,
        up: true,
        point_to_point: true,
        ipv4: vec![TUNNEL_ADDRESS],
    }
}

fn bridge(index: u32, address: &str) -> InterfaceView {
    InterfaceView {
        name: "bridge100".into(),
        index,
        up: true,
        ipv4: vec![(address.parse().unwrap(), 24)],
        members: vec!["vmenet0".into()],
    }
}

impl Fake {
    pub(crate) fn new() -> Self {
        Self {
            kernel: "25D2128".into(),
            // Internet Sharing turned forwarding on when the VM started.
            forwarding: Forwarding::ON,
            pf_enabled: false,
            tokens: vec![],
            next_token: 9_000_000_000_000_000_001,
            anchor: None,
            main_rules: STOCK_RULES.into(),
            main_nat: STOCK_NAT.into(),
            foreign: vec![
                "com.apple".into(),
                "com.apple/200.AirDrop".into(),
                "com.apple/250.ApplicationFirewall".into(),
                "com.apple.internet-sharing".into(),
            ],
            interfaces: HashMap::from([("bridge100".into(), bridge(23, "192.168.64.1"))]),
            tunnels: HashMap::from([("utun6".into(), utun_view(31))]),
            primary: Some("en7".into()),
            provider: Provider::Open(utun6()),
            requests: vec![],
            files: HashMap::new(),
            now: 1_000,
            log: vec![],
            mutations: 0,
            crash_at: None,
            crashed: false,
            fail_argv: vec![],
            forwarding_on_load: false,
            off_confirmations: 0,
            fail_off_confirmation: false,
            unscoped_holds: 0,
            hang_hold: false,
            route_to_at_hold: None,
            route_to_at_unscoped_hold: None,
        }
    }

    fn alive(&self) -> Result<(), &'static str> {
        if self.crashed {
            Err("crashed")
        } else {
            Ok(())
        }
    }

    fn mutate(&mut self, what: String) -> Result<(), &'static str> {
        self.alive()?;
        self.mutations += 1;
        if self.crash_at == Some(self.mutations) {
            self.crashed = true;
            return Err("crashed");
        }
        self.log.push(what);
        Ok(())
    }

    fn anchor_lines(&self) -> Vec<&str> {
        self.anchor
            .as_deref()
            .map_or(vec![], |t| t.lines().collect())
    }

    pub(crate) fn anchor_has_route_to(&self) -> bool {
        self.anchor_lines().iter().any(|l| l.contains("route-to"))
    }

    /// Another product runs `pfctl -d`: pf off, every token invalid.
    pub(crate) fn other_product_disables_pf(&mut self) {
        self.pf_enabled = false;
        self.tokens.clear();
    }

    fn show(&self, what: &str) -> String {
        let lines = self.anchor_lines();
        match what {
            "rules" => lines
                .iter()
                .filter(|l| !l.starts_with("table ") && !l.starts_with("rdr "))
                .map(|l| format!("{l}\n"))
                .collect(),
            "nat" => lines
                .iter()
                .filter(|l| l.starts_with("rdr "))
                .map(|l| format!("{l}\n"))
                .collect(),
            "Tables" => {
                let mut names: Vec<String> = lines
                    .iter()
                    .filter_map(|l| l.strip_prefix("table <"))
                    .map(|l| l.split('>').next().unwrap().to_owned())
                    .collect();
                names.sort();
                names.iter().map(|n| format!("{n}\n")).collect()
            }
            _ => panic!("unexpected show {what}"),
        }
    }

    fn table(&self, name: &str) -> String {
        let prefix = format!("table <{name}> const {{ ");
        let Some(line) = self
            .anchor_lines()
            .into_iter()
            .find(|l| l.starts_with(&prefix))
        else {
            return String::new();
        };
        let mut entries: Vec<&str> = line[prefix.len()..]
            .trim_end_matches(" }")
            .split_whitespace()
            .collect();
        entries.sort();
        entries.iter().map(|e| format!("   {e}\n")).collect()
    }

    fn ok(stdout: impl Into<String>) -> PfOutput {
        PfOutput {
            status: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }
}

impl System for Fake {
    fn kernel_build(&self) -> Result<String, &'static str> {
        self.alive()?;
        Ok(self.kernel.clone())
    }
    fn forwarding(&self) -> Result<Forwarding, &'static str> {
        self.alive()?;
        Ok(self.forwarding)
    }
    fn set_forwarding(&mut self, value: Forwarding) -> Result<(), &'static str> {
        self.mutate(format!("sysctl {}/{}", value.v4, value.v6))?;
        self.forwarding = value;
        Ok(())
    }
    fn pfctl(&mut self, argv: &[String], stdin: Option<&[u8]>) -> Result<PfOutput, &'static str> {
        self.alive()?;
        assert_eq!(argv[0], PFCTL, "{argv:?}");
        assert!(!argv.iter().any(|a| a.contains("pf.conf")), "{argv:?}");
        let joined = argv[1..].join(" ");
        if let Some((_, status)) = self
            .fail_argv
            .iter()
            .find(|(s, _)| joined.contains(s.as_str()))
        {
            let status = *status;
            if joined.starts_with("-o none") || joined.contains("-F all") || joined == "-E" {
                self.mutate(format!("pfctl {joined} (fails)"))?;
            }
            return Ok(PfOutput {
                status,
                stdout: String::new(),
                stderr: "pfctl: failed".into(),
            });
        }
        let rest: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
        let anchor_args = ["-a", ANCHOR];
        Ok(match rest.as_slice() {
            ["-s", "info"] => Self::ok(if self.pf_enabled {
                "Status: Enabled for 0 days 00:00:01           Debug: Urgent\n"
            } else {
                "Status: Disabled                             Debug: Urgent\n"
            }),
            ["-s", "References"] => Self::ok(
                std::iter::once("TOKENS:\nPID      Process Name                TOKEN                     TIMESTAMP\n".to_owned())
                    .chain(self.tokens.iter().map(|t| format!("431      pfctl                       {t}         1 sec ago\n")))
                    .collect::<String>(),
            ),
            ["-s", "rules"] => Self::ok(self.main_rules.clone()),
            ["-s", "nat"] => Self::ok(self.main_nat.clone()),
            ["-v", "-s", "Anchors"] => {
                let mut anchors = self.foreign.clone();
                if self.anchor.is_some() {
                    anchors.push(ANCHOR.into());
                }
                Self::ok(anchors.iter().map(|a| format!("  {a}\n")).collect::<String>())
            }
            ["-E"] => {
                self.mutate("pfctl -E".into())?;
                let token = self.next_token;
                self.next_token += 1;
                self.tokens.push(token);
                self.pf_enabled = true;
                PfOutput {
                    status: 0,
                    stdout: String::new(),
                    stderr: format!("pf enabled\nToken : {token}\n"),
                }
            }
            ["-X", token] => {
                self.mutate(format!("pfctl -X {token}"))?;
                let token: u64 = token.parse().unwrap();
                match self.tokens.iter().position(|t| *t == token) {
                    Some(at) => {
                        self.tokens.remove(at);
                        if self.tokens.is_empty() {
                            self.pf_enabled = false;
                        }
                        Self::ok("")
                    }
                    None => PfOutput {
                        status: 1,
                        stdout: String::new(),
                        stderr: "pfctl: Token not found\n".into(),
                    },
                }
            }
            ["-o", "none", a, anchor, "-f", "-"] if [*a, *anchor] == anchor_args => {
                self.mutate("pfctl load".into())?;
                self.anchor = Some(String::from_utf8(stdin.unwrap().to_vec()).unwrap());
                if self.forwarding_on_load { self.forwarding = Forwarding::ON; }
                Self::ok("")
            }
            [a, anchor, "-F", "all"] if [*a, *anchor] == anchor_args => {
                self.mutate("pfctl flush".into())?;
                self.anchor = None;
                Self::ok("")
            }
            [a, anchor, "-s", what] if [*a, *anchor] == anchor_args => Self::ok(self.show(what)),
            [a, anchor, "-t", table, "-T", "show"] if [*a, *anchor] == anchor_args => {
                Self::ok(self.table(table))
            }
            ["-k", ..] => {
                self.mutate(format!("pfctl {joined}"))?;
                Self::ok("")
            }
            _ => panic!("unexpected pfctl argv {argv:?}"),
        })
    }
    fn interface(&self, name: &str) -> Result<Option<InterfaceView>, &'static str> {
        self.alive()?;
        Ok(self.interfaces.get(name).cloned())
    }
    fn tunnel(&self, name: &str) -> Result<Option<TunnelView>, &'static str> {
        self.alive()?;
        Ok(self.tunnels.get(name).cloned())
    }
    fn primary_interface(&self) -> Result<Option<String>, &'static str> {
        self.alive()?;
        Ok(self.primary.clone())
    }
    fn sharing_active(&self) -> bool {
        self.interfaces.values().any(|i| i.up)
    }
    fn heartbeat(
        &mut self,
        request: &HeartbeatRequest,
        scope: &[u8],
    ) -> Result<HeartbeatReport, &'static str> {
        self.alive()?;
        assert_eq!(
            GatewayScope::parse(scope).unwrap().digest(),
            request.scope_sha256
        );
        self.requests.push(request.clone());
        if self.hang_hold && matches!(request.mode, HeartbeatMode::Hold) {
            // The deadline stands in for a provider that never answers.
            // Rules still loaded here are the H1 failure.
            self.route_to_at_hold = Some(self.anchor_has_route_to());
            self.mutate("heartbeat hold".into())?;
            return Err("xpc_timeout");
        }
        if matches!(self.provider, Provider::Down) {
            return Err("xpc_unavailable");
        }
        if matches!(request.mode, HeartbeatMode::Close | HeartbeatMode::Hold) {
            return Ok(HeartbeatReport {
                gate_open: false,
                reason: "gateway_closed".into(),
                seq: request.seq,
                tunnel: None,
                authority: None,
            });
        }
        match &self.provider {
            Provider::Down => Err("xpc_unavailable"),
            Provider::Closed(reason) => Ok(HeartbeatReport {
                gate_open: false,
                reason: (*reason).into(),
                seq: request.seq,
                tunnel: None,
                authority: None,
            }),
            Provider::Open(tunnel) => Ok(HeartbeatReport {
                gate_open: true,
                reason: "gate_open".into(),
                seq: request.seq,
                tunnel: Some(tunnel.clone()),
                authority: Some(Authority::LocalAdministrator),
            }),
        }
    }
    fn read(&self, file: Stored) -> Result<Option<Vec<u8>>, &'static str> {
        self.alive()?;
        Ok(self.files.get(&file).cloned())
    }
    fn write(&mut self, file: Stored, bytes: &[u8]) -> Result<(), &'static str> {
        self.mutate(format!("write {file:?}"))?;
        self.files.insert(file, bytes.to_vec());
        Ok(())
    }
    fn remove(&mut self, file: Stored) -> Result<(), &'static str> {
        self.mutate(format!("remove {file:?}"))?;
        self.files.remove(&file);
        Ok(())
    }
    fn now_ms(&self) -> u64 {
        self.now
    }
    fn confirm_off(&mut self) -> Result<(), &'static str> {
        assert!(
            !self.files.contains_key(&Stored::Journal),
            "OFF cannot precede journal removal"
        );
        self.off_confirmations += 1;
        if self.fail_off_confirmation {
            Err("xpc_unavailable")
        } else {
            Ok(())
        }
    }
    fn hold_provider(&mut self) {
        self.unscoped_holds += 1;
        self.route_to_at_unscoped_hold = Some(self.anchor_has_route_to());
    }
}

fn helper() -> Helper<Fake> {
    Helper::new(Fake::new())
}

fn tick(helper: &mut Helper<Fake>, n: usize) {
    for _ in 0..n {
        helper.system_mut().now += 200;
        helper.tick();
    }
}

fn admitted() -> Helper<Fake> {
    let mut h = helper();
    h.start();
    h.enable(VMNET.as_bytes(), None).unwrap();
    tick(&mut h, 1);
    assert_eq!(h.state(), HelperState::Admitted, "{}", h.reason());
    h
}

fn journal(h: &Helper<Fake>) -> Option<Journal> {
    h.system()
        .files
        .get(&Stored::Journal)
        .map(|b| Journal::decode(b).unwrap())
}

#[test]
fn gateway_followup_selftest_rechecks_pf_before_first_admission() {
    let mut h = helper();
    h.enable(VMNET.as_bytes(), None).unwrap();
    h.system_mut()
        .anchor
        .as_mut()
        .unwrap()
        .push_str("pass all\n");
    tick(&mut h, 1);
    assert_eq!(h.state(), HelperState::Closed);
    assert_eq!(h.reason(), "pf_rules_differ");
    assert!(!h.system().anchor_has_route_to());
}

#[test]
fn gateway_followup_selftest_rechecks_forwarding_after_pf_load() {
    let mut h = helper();
    h.system_mut().forwarding_on_load = true;
    assert_eq!(
        h.enable(VMNET.as_bytes(), None),
        Err("selftest_forwarding_enabled")
    );
    assert_eq!(h.state(), HelperState::Closed);
    assert!(!h.closed_verified);
    assert!(!h.system().anchor_has_route_to());
}

#[test]
fn gateway_followup_selftest_rechecks_forwarding_after_admitted_load_too() {
    let mut h = helper();
    h.enable(VMNET.as_bytes(), None).unwrap();
    h.system_mut().forwarding_on_load = true;
    tick(&mut h, 1);
    assert_eq!(h.state(), HelperState::Closed);
    assert_eq!(h.reason(), "selftest_forwarding_enabled");
    assert!(!h.system().anchor_has_route_to());
    assert_eq!(h.system().forwarding, Forwarding::OFF);
}

#[test]
fn gateway_followup_optin_requires_provider_hold_before_durable_intent() {
    let mut h = helper();
    h.system_mut().provider = Provider::Down;
    assert_eq!(h.enable(VMNET.as_bytes(), None), Err("xpc_unavailable"));
    assert_eq!(h.state(), HelperState::Off);
    assert!(h.system().files.is_empty());
    assert!(h.system().log.is_empty());
    assert_eq!(h.system().forwarding, Forwarding::ON);
}

#[test]
fn gateway_followup_off_reconciliation_retries_after_provider_restart() {
    let mut h = helper();
    h.system_mut().fail_off_confirmation = true;
    h.start();
    assert_eq!(h.state(), HelperState::Off);
    assert_eq!(h.reason(), "provider_off_pending");
    tick(&mut h, 1);
    assert_eq!(h.system().off_confirmations, 2);
    h.system_mut().fail_off_confirmation = false;
    tick(&mut h, 1);
    assert_eq!(h.reason(), "not_enabled");
    tick(&mut h, 2);
    assert_eq!(
        h.system().off_confirmations,
        3,
        "stop retrying after durable OFF acknowledgement"
    );
    assert!(h.system().log.is_empty());
}

#[test]
fn gateway_followup_upgrade_v1_is_closed_and_rewritten_before_readmission() {
    let old = admitted();
    let mut sys = old.into_system();
    // Frozen previous-release format, not a round-trip through the new encoder.
    let legacy = br#"{"authority":"local_administrator","baseline":{"v4":1,"v6":1},"kernel_build":"25D2128","lan":"bridge100:23:192.168.64.1/24","pf_token":9000000000000000001,"reason":"provider_gate_open","rules_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema":"aegis_macos_gateway_journal_v1","scope_sha256":"500f39ead5bec5ff4587a98ef9e307b7698cd789885e79ada3b16aa39bee0d98","sequence":7,"state":"admitted","tamper":2,"tunnel":"utun6:31:1280"}"#;
    sys.files.insert(Stored::Journal, legacy.to_vec());
    let mut next = Helper::new(sys);
    next.start();
    assert_eq!(next.state(), HelperState::Closed);
    assert!(!next.system().anchor_has_route_to());
    assert_eq!(next.system().forwarding, Forwarding::OFF);
    let rewritten = std::str::from_utf8(&next.system().files[&Stored::Journal]).unwrap();
    assert!(rewritten.contains("aegis_macos_gateway_journal_v2"));
    tick(&mut next, 1);
    assert_eq!(next.state(), HelperState::Admitted);
    assert_eq!(journal(&next).unwrap().baseline, Forwarding::ON);
}

#[test]
fn gateway_followup_unknown_upgrade_requires_explicit_reenable() {
    let mut sys = admitted().into_system();
    let unknown = String::from_utf8(sys.files[&Stored::Journal].clone())
        .unwrap()
        .replace(
            "aegis_macos_gateway_journal_v2",
            "aegis_macos_gateway_journal_v99",
        );
    sys.files.insert(Stored::Journal, unknown.into_bytes());
    let mut next = Helper::new(sys);
    next.start();
    tick(&mut next, 10);
    assert_eq!(next.state(), HelperState::Locked);
    assert_eq!(next.reason(), "journal_schema_unsupported");
    assert_eq!(next.system().unscoped_holds, 1);
    assert_eq!(next.system().route_to_at_unscoped_hold, Some(false));
    assert_eq!(next.system().forwarding, Forwarding::OFF);
    assert!(!next.system().anchor_has_route_to());
    next.enable(VMNET.as_bytes(), None).unwrap();
    assert_eq!(next.state(), HelperState::Closed);
    tick(&mut next, 1);
    assert_eq!(next.state(), HelperState::Admitted);
}

#[test]
fn gateway_helper_off_changes_nothing() {
    let mut h = helper();
    h.start();
    assert_eq!(h.state(), HelperState::Off);
    tick(&mut h, 20);
    assert!(h.system().log.is_empty(), "{:?}", h.system().log);
    assert_eq!(h.system().forwarding, Forwarding::ON);
    assert!(h.system().anchor.is_none());
    assert!(h.system().requests.is_empty());
    // An opt-out of nothing is nothing.
    assert_eq!(h.disable(), Ok(()));
    assert!(h.system().log.is_empty());
    let status = h.status();
    assert_eq!(
        (status.state.as_str(), status.reason.as_str()),
        ("off", "not_enabled")
    );
    assert_eq!(status.forwarding_v4, 1);
}

#[test]
fn gateway_helper_refuses_before_any_change() {
    let capability_for_other_scope =
        GatewayCapability::render(&GatewayScope::parse(NARROW.as_bytes()).unwrap());
    type Case<'a> = (Box<dyn Fn(&mut Fake)>, &'a [u8], Option<&'a [u8]>, &'a str);
    let cases: Vec<Case> = vec![
        (Box::new(|_| {}), b"{}", None, "scope_fields"),
        (
            Box::new(|_| {}),
            VMNET.as_bytes(),
            Some(b"{}"),
            "capability_fields",
        ),
        (
            Box::new(|_| {}),
            VMNET.as_bytes(),
            Some(capability_for_other_scope.as_bytes()),
            "capability_scope_mismatch",
        ),
        (
            Box::new(|f| f.kernel = "24A335".into()),
            VMNET.as_bytes(),
            None,
            "os_build_not_allowlisted",
        ),
        (
            Box::new(|f| f.interfaces.clear()),
            VMNET.as_bytes(),
            None,
            "lan_interface_absent",
        ),
        (
            Box::new(|f| f.primary = Some("bridge100".into())),
            VMNET.as_bytes(),
            None,
            "lan_interface_is_primary",
        ),
        (
            Box::new(|f| {
                f.interfaces
                    .insert("bridge100".into(), bridge(23, "192.168.65.1"));
            }),
            VMNET.as_bytes(),
            None,
            "client_scope_outside_lan_subnet",
        ),
    ];
    for (setup, scope, capability, code) in cases {
        let mut h = helper();
        setup(h.system_mut());
        h.start();
        assert_eq!(h.enable(scope, capability), Err(code));
        assert_eq!(h.state(), HelperState::Off);
        assert!(h.system().log.is_empty(), "{code}: {:?}", h.system().log);
        assert!(h.system().files.is_empty());
        assert_eq!(h.system().forwarding, Forwarding::ON);
    }
}

#[test]
fn gateway_helper_opt_in_is_journalled_before_the_first_change_then_closed() {
    let mut h = helper();
    h.start();
    h.enable(VMNET.as_bytes(), None).unwrap();
    assert_eq!(h.state(), HelperState::Closed);
    assert_eq!(h.reason(), "opt_in");
    let log = &h.system().log;
    assert_eq!(log[0], "write Scope");
    assert_eq!(log[1], "remove Capability");
    assert_eq!(log[2], "write Journal");
    let first_system_change = log
        .iter()
        .position(|l| l.starts_with("sysctl") || l.starts_with("pfctl"))
        .unwrap();
    assert!(first_system_change > 2);
    // Forwarding is held before pf is touched, and pf is on before load.
    assert_eq!(log[first_system_change], "sysctl 0/0");
    let enable = log.iter().position(|l| l == "pfctl -E").unwrap();
    let load = log.iter().position(|l| l == "pfctl load").unwrap();
    assert!(first_system_change < enable && enable < load);
    assert!(log[load + 1..]
        .iter()
        .any(|l| l == "pfctl -k 192.168.64.0/24"));
    assert!(log[load + 1..]
        .iter()
        .any(|l| l == "pfctl -k 0.0.0.0/0 -k 192.168.64.0/24"));
    let fake = h.system();
    assert_eq!(fake.forwarding, Forwarding::OFF);
    assert!(fake.pf_enabled);
    assert!(!fake.anchor_has_route_to());
    let closed = render(&bridge_lan(), &clients(), None).unwrap();
    assert_eq!(fake.anchor.as_deref(), Some(closed.text.as_str()));
    let j = journal(&h).unwrap();
    assert_eq!(j.state, JournalState::Closed);
    assert_eq!(j.baseline, Forwarding::ON);
    assert_eq!(j.pf_token, Some(9_000_000_000_000_000_001));
    assert_eq!(j.rules_sha256.as_deref(), Some(closed.digest().as_str()));
    assert_eq!(j.authority, Authority::LocalAdministrator);
    assert_eq!(j.lan.as_deref(), Some("bridge100:23:192.168.64.1/24"));
}

fn bridge_lan() -> LanGeneration {
    LanGeneration::parse_key("bridge100:23:192.168.64.1/24").unwrap()
}

fn clients() -> Vec<crate::gateway_scope::Ipv4Net> {
    vec![crate::gateway_scope::Ipv4Net::parse("192.168.64.0/24").unwrap()]
}

#[test]
fn gateway_helper_admits_only_after_provider_gate_and_utun_check() {
    let mut h = helper();
    h.system_mut().provider = Provider::Closed("session_not_ready");
    h.start();
    h.enable(VMNET.as_bytes(), None).unwrap();
    tick(&mut h, 5);
    assert_eq!(h.state(), HelperState::Closed);
    assert_eq!(h.reason(), "provider_gate_closed");
    assert!(!h.system().anchor_has_route_to());
    // Gate open, but the named utun is not AEGIS's (no tunnel address).
    h.system_mut().provider = Provider::Open(utun6());
    h.system_mut().tunnels.get_mut("utun6").unwrap().ipv4 = vec!["10.0.0.1".parse().unwrap()];
    tick(&mut h, 3);
    assert_eq!(h.state(), HelperState::Closed);
    assert_eq!(h.reason(), "tunnel_address_mismatch");
    // Another index under the same name.
    h.system_mut().tunnels.insert("utun6".into(), utun_view(32));
    tick(&mut h, 1);
    assert_eq!(h.reason(), "tunnel_index_mismatch");
    h.system_mut().tunnels.insert("utun6".into(), utun_view(31));
    tick(&mut h, 1);
    assert_eq!(h.state(), HelperState::Admitted);
    let admitted = render(&bridge_lan(), &clients(), Some(&utun6())).unwrap();
    assert_eq!(h.system().anchor.as_deref(), Some(admitted.text.as_str()));
    let j = journal(&h).unwrap();
    assert_eq!(j.state, JournalState::Admitted);
    assert_eq!(j.tunnel.as_deref(), Some("utun6:31:1280"));
    assert_eq!(h.system().forwarding, Forwarding::OFF);
    let request = h.system().requests.last().unwrap();
    assert_eq!(request.lan, "bridge100:23:192.168.64.1/24");
    assert_eq!(request.mode, HeartbeatMode::Admit);
}

#[test]
fn gateway_helper_closes_on_every_lease_and_identity_loss() {
    type Event = fn(&mut Fake);
    let events: [(Event, &str); 6] = [
        (
            |f| {
                f.tunnels.clear();
            },
            "tunnel_departed",
        ),
        (
            |f| {
                f.tunnels.insert("utun6".into(), utun_view(40));
            },
            "tunnel_departed",
        ),
        (
            |f| f.provider = Provider::Closed("ack_lease_expired"),
            "provider_gate_closed",
        ),
        (
            |f| {
                f.interfaces
                    .insert("bridge100".into(), bridge(24, "192.168.64.1"));
            },
            "lan_generation_changed",
        ),
        (
            |f| {
                f.interfaces.clear();
            },
            "lan_interface_absent",
        ),
        (
            |f| f.primary = Some("bridge100".into()),
            "lan_interface_is_primary",
        ),
    ];
    for (event, reason) in events {
        let mut h = admitted();
        event(h.system_mut());
        // Keep the provider from re-admitting in the same tick.
        if !matches!(h.system().provider, Provider::Closed(_)) {
            h.system_mut().provider = Provider::Closed("session_not_ready");
        }
        tick(&mut h, 1);
        assert_eq!(h.state(), HelperState::Closed, "{reason}");
        assert_eq!(h.reason(), reason);
        assert!(!h.system().anchor_has_route_to(), "{reason}");
        assert_eq!(h.system().forwarding, Forwarding::OFF);
        assert_eq!(journal(&h).unwrap().state, JournalState::Closed);
    }
}

#[test]
fn gateway_helper_heartbeat_timeout_is_one_second() {
    let mut h = admitted();
    h.system_mut().provider = Provider::Down;
    // The last open reply was at the admitting tick.
    tick(&mut h, 4); // 800 ms
    assert_eq!(h.state(), HelperState::Admitted);
    tick(&mut h, 1); // 1000 ms
    assert_eq!(h.state(), HelperState::Closed);
    assert_eq!(h.reason(), "heartbeat_timeout");
    assert!(!h.system().anchor_has_route_to());
    // The provider back: re-admitted.
    h.system_mut().provider = Provider::Open(utun6());
    tick(&mut h, 1);
    assert_eq!(h.state(), HelperState::Admitted);
}

#[test]
fn gateway_helper_reconnect_with_a_new_utun_closes_then_admits_it() {
    let mut h = admitted();
    let utun9 = TunnelIdentity {
        name: "utun9".into(),
        index: 44,
        mtu: 1280,
    };
    h.system_mut().tunnels.insert("utun9".into(), utun_view(44));
    h.system_mut().provider = Provider::Open(utun9.clone());
    let before = h.system().log.len();
    tick(&mut h, 1);
    assert_eq!(h.state(), HelperState::Admitted);
    let log = &h.system().log[before..];
    let loads: Vec<usize> = log
        .iter()
        .enumerate()
        .filter(|(_, l)| *l == "pfctl load")
        .map(|(i, _)| i)
        .collect();
    assert_eq!(loads.len(), 2, "CLOSED then ADMITTED: {log:?}");
    let admitted = render(&bridge_lan(), &clients(), Some(&utun9)).unwrap();
    assert_eq!(h.system().anchor.as_deref(), Some(admitted.text.as_str()));
}

#[test]
fn gateway_helper_reasserts_forwarding_and_counts_tamper() {
    let mut h = admitted();
    h.system_mut().forwarding = Forwarding::ON;
    tick(&mut h, 1);
    assert_eq!(h.system().forwarding, Forwarding::OFF);
    assert_eq!(h.state(), HelperState::Admitted);
    assert_eq!(journal(&h).unwrap().tamper, 1);
    assert_eq!(h.status().tamper, 1);
}

#[test]
fn gateway_helper_recovers_from_third_party_pf_changes() {
    // `pfctl -d` by another product: every token invalid, rules kept.
    let mut h = admitted();
    h.system_mut().other_product_disables_pf();
    tick(&mut h, PF_VERIFY_EVERY_TICKS as usize);
    assert!(h.system().pf_enabled);
    assert_eq!(h.system().tokens.len(), 1);
    assert_eq!(journal(&h).unwrap().pf_token, Some(h.system().tokens[0]));
    assert!(journal(&h).unwrap().tamper >= 1);
    tick(&mut h, 1);
    assert_eq!(h.state(), HelperState::Admitted);
    // `pfctl -a ... -F all` (or `-F all`) by another product.
    h.system_mut().anchor = None;
    tick(&mut h, PF_VERIFY_EVERY_TICKS as usize);
    assert!(h.system().anchor.is_some());
    assert_eq!(h.state(), HelperState::Admitted);
    // An extra rule injected into our anchor.
    let text = h.system().anchor.clone().unwrap();
    h.system_mut().anchor = Some(format!("{text}pass in quick on bridge100 all\n"));
    tick(&mut h, PF_VERIFY_EVERY_TICKS as usize);
    let admitted_text = render(&bridge_lan(), &clients(), Some(&utun6()))
        .unwrap()
        .text;
    assert_eq!(h.system().anchor.as_deref(), Some(admitted_text.as_str()));
}

#[test]
fn gateway_helper_refuses_admission_without_com_apple_anchors() {
    let mut h = helper();
    h.system_mut().main_rules = "anchor \"other/*\" all\n".into();
    h.start();
    assert_eq!(
        h.enable(VMNET.as_bytes(), None),
        Err("pf_main_scrub_anchor_missing")
    );
    assert_eq!(h.state(), HelperState::Closed);
    // Fail closed: forwarding held, anchor flushed, never admitted.
    assert_eq!(h.system().forwarding, Forwarding::OFF);
    assert!(h.system().anchor.is_none());
    tick(&mut h, 10);
    assert_eq!(h.state(), HelperState::Closed);
    assert!(!h.system().anchor_has_route_to());
    // /etc/pf.conf restored by its owner: CLOSED verifies, then admits.
    h.system_mut().main_rules = STOCK_RULES.into();
    tick(&mut h, 1);
    assert_eq!(h.state(), HelperState::Admitted);
}

#[test]
fn gateway_helper_hung_hold_does_not_keep_admitted_rules() {
    // The fake answers Hold with the gateway deadline at the instant the
    // wait starts. ADMITTED route-to must already be gone, or a provider
    // that never replies would keep steering clients at the old utun.
    let mut h = admitted();
    assert!(h.system().anchor_has_route_to());
    h.system_mut().hang_hold = true;
    h.system_mut().tunnels.clear();
    tick(&mut h, 1);
    assert_eq!(h.system().route_to_at_hold, Some(false));
    assert!(!h.system().anchor_has_route_to());
    assert_eq!(h.state(), HelperState::Closed);
    assert_eq!(h.reason(), "tunnel_departed");
    assert_eq!(journal(&h).unwrap().state, JournalState::Closed);
    let log = &h.system().log;
    let hold = log
        .iter()
        .position(|line| line == "heartbeat hold")
        .unwrap();
    let load = log.iter().rposition(|line| line == "pfctl load").unwrap();
    assert!(load < hold, "{log:?}");

    // A CLOSED load that fails still flushes before the same wait, and
    // the timeout does not restore the ADMITTED rules.
    let mut h = admitted();
    h.system_mut().hang_hold = true;
    h.system_mut().fail_argv.push(("-o none".into(), 1));
    h.system_mut().tunnels.clear();
    tick(&mut h, 1);
    assert_eq!(h.system().route_to_at_hold, Some(false));
    assert!(h.system().anchor.is_none());
    assert_eq!(h.state(), HelperState::Closed);
    assert_eq!(h.reason(), "pf_load_failed");
    let log = &h.system().log;
    let hold = log
        .iter()
        .rposition(|line| line == "heartbeat hold")
        .unwrap();
    let flush = log.iter().rposition(|line| line == "pfctl flush").unwrap();
    assert!(flush < hold, "{log:?}");
}

#[test]
fn gateway_helper_failed_closed_load_flushes_the_route_to() {
    let mut h = admitted();
    h.system_mut().fail_argv.push(("-o none".into(), 1));
    h.system_mut().tunnels.clear();
    h.system_mut().provider = Provider::Closed("session_not_ready");
    tick(&mut h, 1);
    assert_eq!(h.state(), HelperState::Closed);
    assert_eq!(h.reason(), "pf_load_failed");
    assert!(h.system().anchor.is_none());
    assert_eq!(h.system().forwarding, Forwarding::OFF);
    // Retried every tick until it loads.
    h.system_mut().fail_argv.clear();
    tick(&mut h, 1);
    assert!(h.system().anchor.is_some());
    assert!(!h.system().anchor_has_route_to());
}

#[test]
fn gateway_helper_opt_out_restores_the_baseline_and_foreign_anchors() {
    let mut h = admitted();
    let foreign = h.system().foreign.clone();
    h.disable().unwrap();
    assert_eq!(h.state(), HelperState::Off);
    let fake = h.system();
    assert!(fake.anchor.is_none());
    assert!(fake.tokens.is_empty());
    assert!(!fake.pf_enabled);
    // Sharing is still up, so IPv4 forwarding returns to 1; v6 to baseline.
    assert_eq!(fake.forwarding, Forwarding::ON);
    assert!(fake.files.is_empty());
    assert_eq!(fake.foreign, foreign);
    assert_eq!(fake.requests.last().unwrap().mode, HeartbeatMode::Hold);
    assert!(
        fake.off_confirmations >= 2,
        "OFF is confirmed only after journal removal"
    );
    // Off again: ticks change nothing.
    let mutations = h.system().log.len();
    tick(&mut h, 10);
    assert_eq!(h.system().log.len(), mutations);
}

#[test]
fn gateway_helper_opt_out_without_sharing_restores_the_recorded_baseline() {
    let mut h = helper();
    h.system_mut().forwarding = Forwarding { v4: 0, v6: 0 };
    h.start();
    h.enable(VMNET.as_bytes(), None).unwrap();
    tick(&mut h, 1);
    h.system_mut().interfaces.get_mut("bridge100").unwrap().up = false;
    h.disable().unwrap();
    assert_eq!(h.system().forwarding, Forwarding::OFF);
    assert_eq!(h.state(), HelperState::Off);
}

#[test]
fn gateway_helper_reenable_keeps_the_original_baseline_and_closes_first() {
    let mut h = admitted();
    let baseline = journal(&h).unwrap().baseline;
    let before = h.system().log.len();
    h.enable(NARROW.as_bytes(), None).unwrap();
    assert_eq!(h.state(), HelperState::Closed);
    assert_eq!(journal(&h).unwrap().baseline, baseline);
    assert!(!h.system().anchor_has_route_to());
    assert!(h.system().log[before..].iter().any(|l| l == "pfctl load"));
    tick(&mut h, 1);
    assert_eq!(h.state(), HelperState::Admitted);
    assert!(h
        .system()
        .anchor
        .as_deref()
        .unwrap()
        .contains("192.168.64.0/25"));
}

#[test]
fn gateway_helper_locks_on_an_unreadable_journal() {
    let mut fake = Fake::new();
    fake.files.insert(Stored::Journal, b"{not json".to_vec());
    fake.anchor = Some(
        "pass in quick on bridge100 route-to utun6 inet proto tcp from any to any no state\n"
            .into(),
    );
    let mut h = Helper::new(fake);
    h.start();
    assert_eq!(h.state(), HelperState::Locked);
    assert_eq!(h.reason(), "journal_malformed");
    assert_eq!(h.system().route_to_at_unscoped_hold, Some(false));
    assert!(h.system().anchor.is_none());
    assert_eq!(h.system().forwarding, Forwarding::OFF);
    h.system_mut().forwarding = Forwarding::ON;
    tick(&mut h, 3);
    assert_eq!(h.system().forwarding, Forwarding::OFF);
    assert_eq!(h.state(), HelperState::Locked);
    assert!(h.system().requests.is_empty());
    // The administrator's opt-out ends it; sharing up, so v4 returns to 1.
    h.disable().unwrap();
    assert_eq!(h.state(), HelperState::Off);
    assert_eq!(h.system().forwarding, Forwarding { v4: 1, v6: 0 });
    assert!(h.system().files.is_empty());
}

#[test]
fn gateway_helper_resume_never_trusts_a_recorded_admission() {
    let h = admitted();
    let mut fake = h.into_system();
    // A new helper process (launchd restart, upgrade): CLOSED first.
    fake.provider = Provider::Down;
    let mut h = Helper::new(fake);
    h.start();
    assert_eq!(h.state(), HelperState::Closed);
    assert_eq!(h.reason(), "resumed");
    assert!(!h.system().anchor_has_route_to());
    assert_eq!(journal(&h).unwrap().state, JournalState::Closed);
    h.system_mut().provider = Provider::Open(utun6());
    tick(&mut h, 1);
    assert_eq!(h.state(), HelperState::Admitted);
}

#[test]
fn gateway_helper_os_update_off_the_allowlist_never_admits() {
    let h = admitted();
    let mut fake = h.into_system();
    fake.kernel = "25G5".into();
    let mut h = Helper::new(fake);
    h.start();
    tick(&mut h, 5);
    assert_eq!(h.state(), HelperState::Closed);
    assert_eq!(h.reason(), "os_build_not_allowlisted");
    assert!(!h.system().anchor_has_route_to());
    assert_eq!(h.status().build_status, "not_allowlisted");
}

/// The invariants after any restart: with a journal, forwarding is held
/// and a route-to exists only while ADMITTED to a live utun; without one,
/// nothing of the helper's remains.
fn assert_safe(h: &Helper<Fake>, baseline: Forwarding, point: usize) {
    let fake = h.system();
    if fake.files.contains_key(&Stored::Journal) {
        assert_eq!(
            fake.forwarding,
            Forwarding::OFF,
            "crash at {point}: {:?}",
            fake.log
        );
        if fake.anchor_has_route_to() {
            assert_eq!(h.state(), HelperState::Admitted, "crash at {point}");
            assert!(fake.tunnels.contains_key("utun6"), "crash at {point}");
        }
    } else {
        assert_eq!(h.state(), HelperState::Off, "crash at {point}");
        assert!(fake.anchor.is_none(), "crash at {point}");
        assert!(fake.tokens.len() <= 1, "crash at {point}");
        assert_eq!(fake.forwarding, baseline, "crash at {point}");
        assert!(fake.files.is_empty(), "crash at {point}");
    }
}

#[test]
fn gateway_helper_resumes_safely_from_a_crash_at_every_mutation() {
    // Count the mutations of one full lifecycle.
    let mut h = helper();
    h.start();
    h.enable(VMNET.as_bytes(), None).unwrap();
    tick(&mut h, 1);
    h.system_mut().tunnels.clear();
    tick(&mut h, 1);
    h.system_mut().tunnels.insert("utun6".into(), utun_view(31));
    tick(&mut h, 1);
    h.disable().unwrap();
    let total = h.system().mutations;
    assert!(total > 20, "{total}");
    for point in 1..=total {
        let mut fake = Fake::new();
        fake.crash_at = Some(point);
        let mut h = Helper::new(fake);
        h.start();
        let _ = h.enable(VMNET.as_bytes(), None);
        tick(&mut h, 1);
        h.system_mut().tunnels.clear();
        tick(&mut h, 1);
        h.system_mut().tunnels.insert("utun6".into(), utun_view(31));
        tick(&mut h, 1);
        let _ = h.disable();
        assert!(h.system().crashed, "crash point {point} never reached");
        // A death between `pfctl -E` and the journal write that records
        // its token leaks that one reference: pf stays enabled with our
        // anchor flushed (no rule of ours, no traffic effect). Nothing can
        // tell that token from another product's afterwards.
        let leaked = usize::from(h.system().log.last().map(String::as_str) == Some("pfctl -E"));
        // The process died; launchd starts a new one on the same Mac.
        let mut fake = h.into_system();
        fake.crashed = false;
        fake.crash_at = None;
        let mut h = Helper::new(fake);
        h.start();
        assert_safe(&h, Forwarding::ON, point);
        tick(&mut h, 2);
        assert_safe(&h, Forwarding::ON, point);
        // The administrator's opt-out always ends at the baseline.
        h.disable()
            .unwrap_or_else(|code| panic!("crash at {point}: {code}"));
        assert_eq!(h.state(), HelperState::Off, "crash at {point}");
        let fake = h.system();
        assert!(fake.anchor.is_none(), "crash at {point}");
        assert_eq!(
            fake.tokens.len(),
            leaked,
            "crash at {point}: {:?}",
            fake.tokens
        );
        assert_eq!(fake.forwarding, Forwarding::ON, "crash at {point}");
        assert!(
            fake.files.is_empty(),
            "crash at {point}: {:?}",
            fake.files.keys()
        );
    }
}

#[test]
fn gateway_helper_status_reports_the_admitted_generation() {
    let h = admitted();
    let status = h.status();
    assert_eq!(status.state, "admitted");
    assert_eq!(status.reason, "provider_gate_open");
    assert_eq!(status.lan.as_deref(), Some("bridge100:23:192.168.64.1/24"));
    assert_eq!(status.tunnel.as_deref(), Some("utun6:31:1280"));
    assert_eq!(status.clients, ["192.168.64.0/24"]);
    assert_eq!(status.build_status, "candidate");
    assert_eq!((status.forwarding_v4, status.forwarding_v6), (0, 0));
    assert!(status.pf_enabled);
    assert!(!status.mac_scope_enforceable);
    assert!(status.encode().is_ok());
}
