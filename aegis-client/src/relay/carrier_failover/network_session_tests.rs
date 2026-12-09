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

#[test]
fn a_restarted_session_tries_the_last_opened_carrier_once() {
    let stand = Stand::new();
    stand.at_home();
    let first = stand.session();
    first.ticket(1).opened();
    drop(first);
    assert_eq!(stand.written_networks(), 1);
    REGISTRY
        .get()
        .unwrap()
        .lock()
        .unwrap()
        .retain(|(id, ..)| *id != stand.identity);
    let restored = stand.session();
    assert_eq!(restored.order(), &[1, 0]);
    assert_eq!(
        stand.session().order(),
        &[0, 1],
        "profile exploration resumes"
    );
    stand.away();
    assert_eq!(
        stand.session().order(),
        &[0, 1],
        "another network starts fresh"
    );
}

#[test]
fn service_confirmations_do_not_spend_the_first_traffic_choice() {
    let stand = Stand::new();
    stand.at_home();
    let now = monotonic_now();
    let network = Network::observe(&[3; 32], stand.tables.clone())
        .planned()
        .unwrap();
    let wall = SystemTime::now();
    let mut before = CarrierFailover::new(Default::default(), 2).unwrap();
    before.record(
        network,
        0,
        CarrierOutcome::Failed(CarrierSignal::DialTimeout),
        now,
    );
    before.record(network, 1, CarrierOutcome::Opened, now);
    let bytes = before
        .export_memory_at(now, wall - Duration::from_secs(600))
        .unwrap();
    std::fs::write(memory_file(&stand.dir, &stand.identity), &bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            memory_file(&stand.dir, &stand.identity),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    for _ in 0..2 {
        let confirmation = Session::prepare_with(
            &stand.settings,
            &stand.endpoints,
            Some(stand.dir.clone()),
            wall,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(confirmation.order(), &[1, 0]);
        assert!(confirmation.trial.is_none());
        confirmation.ticket(1).opened();
    }
    assert_eq!(stand.session().order(), &[1, 0]);
    let recovery = stand.session();
    assert_eq!(recovery.order(), &[0, 1]);
    assert_eq!(recovery.trial.as_ref().map(|(index, _)| *index), Some(0));
}

#[test]
fn outcomes_after_a_known_or_cached_route_moves_do_not_rewrite_home_memory() {
    for initially_known in [false, true] {
        let stand = Stand::new();
        if initially_known {
            stand.at_home();
        }
        let first = stand.session();
        stand.at_home();
        first.ticket(0).opened();
        let home = first.shared.network.key().unwrap();
        let path = memory_file(&stand.dir, &stand.identity);
        let saved = std::fs::read(&path).unwrap();
        stand.tables.move_route();
        first.ticket(1).opened();
        first.ticket(0).failed_before_open(&dial_timeout());
        let brain = first.shared.controller.lock().unwrap();
        assert_eq!(brain.active(home), Some(0));
        assert_eq!(brain.last_signal(home, 0), None);
        assert_eq!(brain.remembered_networks(), 1);
        assert_eq!(std::fs::read(&path).unwrap(), saved);
    }
}

#[test]
fn a_moved_route_releases_its_recovery_reservation_without_learning_an_outcome() {
    use aegis_core::brain::carrier_failover::CarrierState;
    for result in 0..3 {
        let stand = Stand::new();
        stand.at_home();
        let initial = stand.session();
        let home = initial.shared.network.key().unwrap();
        initial.shared.controller.lock().unwrap().record(
            home,
            0,
            CarrierOutcome::Failed(CarrierSignal::DialTimeout),
            monotonic_now() - Duration::from_secs(10),
        );
        drop(initial);
        let recovery = stand.session();
        assert_eq!(recovery.trial.as_ref().map(|(index, _)| *index), Some(0));
        let shared = recovery.shared.clone();
        stand.tables.move_route();
        match result {
            0 => recovery.ticket(0).opened(),
            1 => recovery.ticket(0).failed_before_open(&dial_timeout()),
            _ => {}
        }
        drop(recovery);
        let brain = shared.controller.lock().unwrap();
        assert_eq!(
            brain.state(home, 0, monotonic_now()),
            CarrierState::TrialReady
        );
        assert_eq!(brain.active(home), None);
        assert_eq!(brain.remembered_networks(), 1);
    }
}

#[tokio::test]
async fn fleet_refresh_preserves_first_remembered_traffic_choice() {
    let mut stand = Stand::new();
    stand.settings.ca_cert = Some(stand.dir.join("missing-outer-ca.pem"));
    stand.settings.transport_priority = vec![aegis_core::TunnelTransportFamily::GrpcStream];
    stand.settings.udp_transport_priority = Some(Vec::new());
    stand.settings.validate_inner_tls_transport().unwrap();
    stand.identity = profile_identity(&stand.settings, &stand.endpoints);
    pin(stand.identity, &stand.tables);
    stand.at_home();
    let now = monotonic_now();
    let wall = SystemTime::now();
    let network = Network::observe(&[3; 32], stand.tables.clone())
        .planned()
        .unwrap();
    let mut before = CarrierFailover::new(Default::default(), 2).unwrap();
    before.record(
        network,
        0,
        CarrierOutcome::Failed(CarrierSignal::DialTimeout),
        now,
    );
    before.record(network, 1, CarrierOutcome::Opened, now);
    let bytes = before
        .export_memory_at(now, wall - Duration::from_secs(600))
        .unwrap();
    let shared = controller(
        stand.identity,
        stand.settings.carrier_failover.as_ref().unwrap(),
        2,
        None,
        None,
    )
    .unwrap();
    shared
        .lock()
        .unwrap()
        .import_memory_at(&bytes, now, wall)
        .unwrap();
    // Missing fixture credentials refuse discovery before any network I/O.
    assert!(super::super::secure::fetch_fleet(&stand.settings)
        .await
        .is_err());
    assert_eq!(stand.session().order(), &[1, 0]);
}
