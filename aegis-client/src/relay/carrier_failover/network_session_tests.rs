//! Sessions opened right after a change of network, before the gateway's
//! link-layer address is known.

use super::network::tests::{pin, Tables};
use super::*;
use aegis_client::carrier_session::{memory_file, DialFailure};

struct Stand {
    settings: RelaySettings,
    endpoints: Vec<EffectiveRelayEndpoint>,
    identity: [u8; 32],
    tables: Arc<Tables>,
    dir: std::path::PathBuf,
}

impl Drop for Stand {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Stand {
    fn new() -> Self {
        let mut settings = tests::pool(false);
        settings.server_name = format!("relay-{:016x}.test", rand::random::<u64>());
        settings.endpoints[0].server_name = settings.server_name.clone();
        let endpoints = super::super::effective_relay_endpoints(&settings);
        let identity = profile_identity(&settings, &endpoints);
        let tables = Tables::new();
        pin(identity, &tables);
        let dir = std::env::temp_dir().join(format!("aegis-network-{}", hex::encode(identity)));
        std::fs::create_dir_all(&dir).unwrap();
        Self {
            settings,
            endpoints,
            identity,
            tables,
            dir,
        }
    }

    fn session(&self) -> Session {
        Session::prepare_in(
            &self.settings,
            &self.endpoints,
            Some(self.dir.clone()),
            SystemTime::now(),
        )
        .unwrap()
        .unwrap()
    }

    fn live_networks(&self) -> usize {
        self.session()
            .shared
            .controller
            .lock()
            .unwrap()
            .remembered_networks()
    }

    fn written_networks(&self) -> usize {
        let Ok(bytes) = std::fs::read(memory_file(&self.dir, &self.identity)) else {
            return 0;
        };
        let file: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        file["networks"].as_array().unwrap().len()
    }

    fn at_home(&self) {
        self.tables.neighbour("0x2", "aa:bb:cc:00:11:22");
    }

    fn away(&self) {
        self.tables.neighbour("0x2", "aa:bb:cc:00:11:33");
    }
}

fn dial_timeout() -> anyhow::Error {
    DialFailure::new(std::io::ErrorKind::TimedOut.into()).into()
}

#[test]
fn an_unresolved_network_reads_no_memory_and_writes_no_network() {
    let stand = Stand::new();
    stand.at_home();
    stand
        .session()
        .ticket(0)
        .failed_before_open(&dial_timeout());
    assert_eq!(stand.session().order(), &[1, 0], "the block at home");
    assert_eq!(stand.written_networks(), 1);

    // The same route and gateway address, another network, no answer yet.
    stand.tables.forget_neighbours();
    let first = stand.session();
    assert_eq!(first.order(), &[0, 1], "another network's memory was read");
    first.ticket(0).failed_before_open(&dial_timeout());
    assert_eq!(stand.live_networks(), 1, "a network no one is on");
    assert_eq!(stand.written_networks(), 1, "a network no one is on");

    // The first packet resolved the gateway: the outcome has a network.
    let first = stand.session();
    stand.away();
    first.ticket(0).opened();
    assert_eq!(stand.live_networks(), 2);
    assert_eq!(stand.written_networks(), 2);
    assert_eq!(stand.session().order(), &[0, 1]);
    stand.at_home();
    assert_eq!(stand.session().order(), &[1, 0], "home keeps its memory");
    assert_eq!(stand.live_networks(), 2);
}

#[test]
fn a_batch_begun_unresolved_is_one_failure_of_the_network_it_was_on() {
    let stand = Stand::new();
    let first = stand.session();
    let tickets: Vec<_> = (0..8).map(|_| first.ticket(0)).collect();
    std::thread::sleep(Duration::from_millis(5));
    stand.away();
    for ticket in &tickets {
        ticket.failed_before_open(&dial_timeout());
    }
    let network = first.shared.network.key().expect("resolved");
    let base = Duration::from_millis(CarrierFailoverSettings::default().base_cooldown_ms);
    let state = first
        .shared
        .controller
        .lock()
        .unwrap()
        .state(network, 0, monotonic_now());
    let aegis_core::brain::carrier_failover::CarrierState::Cooling { remaining } = state else {
        panic!("{state:?}");
    };
    assert!(remaining <= base, "{remaining:?}");
}

#[test]
fn an_outcome_is_dropped_when_the_route_moved_meanwhile() {
    let stand = Stand::new();
    let first = stand.session();
    stand.tables.move_route();
    first.ticket(0).failed_before_open(&dial_timeout());
    assert_eq!(
        first
            .shared
            .controller
            .lock()
            .unwrap()
            .remembered_networks(),
        0
    );
}
