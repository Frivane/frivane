use super::*;
use std::sync::Mutex;

const SALT: [u8; 32] = [3; 32];
const ROUTES: &str =
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
    aegis0\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0\n\
    aegis0\t00000080\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0\n\
    wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
    eth0\t00000000\t010010AC\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
    eth0\t000010AC\t00000000\t0001\t0\t0\t100\t0000FFFF\t0\t0\t0\n";
const HEADER: &str =
    "IP address       HW type     Flags       HW address            Mask     Device\n";

/// Route and neighbour tables a test sets.
pub(in super::super) struct Tables {
    routes: Mutex<String>,
    neighbours: Mutex<String>,
    point_to_point: bool,
}

impl Tables {
    pub(in super::super) fn new() -> Arc<Self> {
        Arc::new(Self {
            routes: Mutex::new(ROUTES.into()),
            neighbours: Mutex::new(HEADER.into()),
            point_to_point: false,
        })
    }

    /// The neighbour entry of the gateway, in the kernel's words.
    pub(in super::super) fn neighbour(&self, flags: &str, hardware: &str) {
        *self.neighbours.lock().unwrap() = format!(
            "{HEADER}172.16.0.1       0x1         {flags}         {hardware}     *        eth0\n"
        );
    }

    pub(in super::super) fn forget_neighbours(&self) {
        *self.neighbours.lock().unwrap() = HEADER.into();
    }

    /// The default route moves to another interface, whose gateway answers.
    pub(in super::super) fn move_route(&self) {
        *self.routes.lock().unwrap() = ROUTES.replace("\t100\t00000000", "\t900\t00000000");
        *self.neighbours.lock().unwrap() = format!(
            "{HEADER}192.168.1.1      0x1         0x2         aa:bb:cc:00:11:44     *        wlan0\n"
        );
    }
}

impl Facts for Tables {
    fn routes(&self) -> Option<String> {
        Some(self.routes.lock().unwrap().clone())
    }

    fn neighbours(&self) -> String {
        self.neighbours.lock().unwrap().clone()
    }

    fn resolves_neighbours(&self, _: &str) -> bool {
        !self.point_to_point
    }
}

static PINNED: Mutex<Vec<([u8; 32], Arc<Tables>)>> = Mutex::new(Vec::new());

/// Make the profile `identity` observe `tables`.
pub(in super::super) fn pin(identity: [u8; 32], tables: &Arc<Tables>) {
    PINNED.lock().unwrap().push((identity, tables.clone()));
}

pub(in super::super) fn pinned(identity: &[u8; 32]) -> Option<Network> {
    let tables = PINNED
        .lock()
        .unwrap()
        .iter()
        .find(|(id, _)| id == identity)
        .map(|(_, tables)| tables.clone())?;
    Some(Network::observe(&SALT, tables))
}

fn key(network: &Network) -> NetworkKey {
    network.planned().expect("a known network")
}

#[test]
fn default_route_picks_lowest_metric_gateway_route_and_ignores_capture_halves() {
    let route = default_route(ROUTES).unwrap();
    assert_eq!(route.interface, "eth0");
    assert_eq!(route.gateway, Ipv4Addr::new(172, 16, 0, 1));
    assert!(default_route("Iface\tDestination\n").is_none());
}

/// The derived key is stable for the same network, distinguishes a different
/// gateway device and salt, and is UNKNOWN without a default route.
#[test]
fn a_resolved_gateway_gives_the_network_its_key() {
    let tables = Tables::new();
    tables.neighbour("0x2", "AA:BB:CC:00:11:22");
    let home = key(&Network::observe(&SALT, tables.clone()));
    assert_ne!(home, NetworkKey::UNKNOWN);
    assert_eq!(home, key(&Network::observe(&SALT, tables.clone())));
    assert_eq!(
        home,
        NetworkKey::derive(
            &SALT,
            &[b"eth0", &[172, 16, 0, 1], b"aa:bb:cc:00:11:22", b"other"]
        ),
        "the network type is part of the local fingerprint"
    );
    assert_ne!(home, key(&Network::observe(&[4; 32], tables.clone())));
    tables.neighbour("0x2", "AA:BB:CC:00:11:23");
    assert_ne!(home, key(&Network::observe(&SALT, tables.clone())));
    *tables.routes.lock().unwrap() = "Iface\tDestination\n".into();
    assert_eq!(key(&Network::observe(&SALT, tables)), NetworkKey::UNKNOWN);
}

#[test]
fn an_unresolved_gateway_is_no_network_until_it_answers_on_the_same_route() {
    let tables = Tables::new();
    tables.neighbour("0x2", "aa:bb:cc:00:11:22");
    let home = key(&Network::observe(&SALT, tables.clone()));
    for incomplete in [false, true] {
        if incomplete {
            tables.neighbour("0x0", "00:00:00:00:00:00");
        } else {
            tables.forget_neighbours();
        }
        let network = Network::observe(&SALT, tables.clone());
        assert_eq!(network.planned(), None);
        assert_eq!(network.key(), None);
        tables.neighbour("0x2", "aa:bb:cc:00:11:22");
        assert_eq!(network.planned(), None, "the plan is not made again");
        assert_eq!(network.key(), Some(home));
        tables.forget_neighbours();
        assert_eq!(network.key(), Some(home), "an answer is kept");
    }
    let network = Network::observe(&SALT, tables.clone());
    tables.move_route();
    assert!(Network::observe(&SALT, tables).planned().is_some());
    assert_eq!(network.key(), None, "the session started on another route");
}

#[test]
fn a_link_without_neighbours_keeps_its_key() {
    let tables = Arc::new(Tables {
        routes: Mutex::new(ROUTES.into()),
        neighbours: Mutex::new(HEADER.into()),
        point_to_point: true,
    });
    assert_eq!(
        key(&Network::observe(&SALT, tables)),
        NetworkKey::derive(&SALT, &[b"eth0", &[172, 16, 0, 1], b"", b"other"])
    );
}

#[cfg(target_os = "linux")]
#[test]
fn an_interface_the_system_does_not_know_is_assumed_to_resolve_neighbours() {
    assert!(System.routes().is_some());
    assert!(System.resolves_neighbours("no-such-interface"));
}

struct TypedFacts {
    tables: Arc<Tables>,
    kind: &'static str,
}

impl Facts for TypedFacts {
    fn routes(&self) -> Option<String> {
        self.tables.routes()
    }
    fn neighbours(&self) -> String {
        self.tables.neighbours()
    }
    fn resolves_neighbours(&self, interface: &str) -> bool {
        self.tables.resolves_neighbours(interface)
    }
    fn link_type(&self, _: &str) -> &'static str {
        self.kind
    }
}

#[test]
fn the_same_gateway_on_different_link_types_has_different_keys() {
    let tables = Tables::new();
    tables.neighbour("0x2", "aa:bb:cc:00:11:22");
    let observe = |kind| {
        key(&Network::observe(
            &SALT,
            Arc::new(TypedFacts {
                tables: tables.clone(),
                kind,
            }),
        ))
    };
    assert_ne!(observe("wifi"), observe("wired"));
    assert_eq!(observe("wifi"), observe("wifi"));
}

#[test]
fn a_known_or_cached_key_is_refused_after_the_route_moves() {
    for initially_known in [false, true] {
        let tables = Tables::new();
        if initially_known {
            tables.neighbour("0x2", "aa:bb:cc:00:11:22");
        }
        let network = Network::observe(&SALT, tables.clone());
        tables.neighbour("0x2", "aa:bb:cc:00:11:22");
        assert!(network.key().is_some());
        tables.move_route();
        assert_eq!(network.key(), None);
    }
}

#[test]
fn a_known_or_cached_key_is_refused_when_the_gateway_device_changes() {
    for initially_known in [false, true] {
        let tables = Tables::new();
        if initially_known {
            tables.neighbour("0x2", "aa:bb:cc:00:11:22");
        }
        let network = Network::observe(&SALT, tables.clone());
        tables.neighbour("0x2", "aa:bb:cc:00:11:22");
        assert!(network.key().is_some());
        tables.neighbour("0x2", "aa:bb:cc:00:11:33");
        assert_eq!(network.key(), None);
    }
}

#[test]
fn a_point_to_point_key_is_refused_when_its_route_disappears() {
    let tables = Arc::new(Tables {
        routes: Mutex::new(ROUTES.into()),
        neighbours: Mutex::new(HEADER.into()),
        point_to_point: true,
    });
    let network = Network::observe(&SALT, tables.clone());
    assert!(network.key().is_some());
    *tables.routes.lock().unwrap() = "Iface\tDestination\n".into();
    assert_eq!(network.key(), None);
}
