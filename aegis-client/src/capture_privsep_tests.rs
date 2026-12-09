//! The executor NO-GO (a): for the actual loaded configuration, the capture owner's
//! rendered `--exclude-v6` pins equal the literal IPv6 endpoints the worker
//! requires before it accepts a grant. No unit, route or worker is activated.

use super::{relay_ipv6_literal_excludes, Settings};
use crate::profile::{capture_units, CaptureUnitsArgs};
use aegis_core::wide_product::{inner_tls_device_ingress, WideProductMode};
use aegis_core::{Mode, RelayEndpointSettings, RelaySettings, TunnelTransportFamily};
use std::ffi::OsString;
use std::net::{IpAddr, Ipv6Addr};
use std::path::PathBuf;

fn endpoint(server: &str, masque_server: Option<&str>) -> RelayEndpointSettings {
    RelayEndpointSettings {
        server: server.into(),
        server_name: "relay.example.test".into(),
        masque_server: masque_server.map(str::to_owned),
        masque_server_name: masque_server.map(|_| "masque.example.test".into()),
    }
}

fn fullwide(relay: RelaySettings) -> (tempfile::TempDir, PathBuf, Settings) {
    let mut settings = Settings {
        mode: Mode::Relay,
        ingress: inner_tls_device_ingress(WideProductMode::FullWideTun, true).unwrap(),
        relay,
        ..Default::default()
    };
    settings.relay.inner_tls = None;
    settings.relay.server_name = "relay.example.test".into();
    settings.relay.auth_token = (0..32).map(|byte| format!("{byte:02x}")).collect();
    settings.relay.transport_priority = vec![TunnelTransportFamily::GrpcStream];
    settings.relay.udp_transport_priority = Some(vec![TunnelTransportFamily::MasqueDerived]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("aegis.toml");
    aegis_core::secret_file::write_private_new(
        &path,
        toml::to_string(&settings).unwrap().as_bytes(),
    )
    .unwrap();
    let loaded = crate::config::load_config(&path).unwrap();
    (directory, path, loaded)
}

fn args(config: PathBuf) -> CaptureUnitsArgs {
    CaptureUnitsArgs {
        config,
        client_bin: "/usr/local/bin/aegis-client".into(),
        worker_user: "aegis".into(),
        state_dir: "/var/lib/aegis-client".into(),
        events_dir: "/var/log/aegis-client".into(),
        json: true,
    }
}

fn owner_pins(owner_unit: &str) -> Vec<Ipv6Addr> {
    let line = owner_unit
        .lines()
        .find_map(|line| line.strip_prefix("ExecStart="))
        .expect("owner ExecStart");
    let words: Vec<OsString> = line.split(' ').skip(2).map(OsString::from).collect();
    let aegis_capture_privsep::cli::HelperCommand::Serve(serve) =
        aegis_capture_privsep::cli::parse(&words).unwrap();
    serve.excludes
}

fn worker_requirement(loaded: &Settings) -> Vec<Ipv6Addr> {
    relay_ipv6_literal_excludes(&loaded.relay)
        .into_iter()
        .map(|address| match address {
            IpAddr::V6(v6) => v6,
            IpAddr::V4(v4) => panic!("IPv4 {v4} is never a TUN pin"),
        })
        .collect()
}

#[test]
fn literal_ipv6_relay_and_masque_endpoints_are_owner_pins_and_worker_requirement() {
    let mut relay = Settings::default().relay;
    relay.server = "[2001:db8::10]:443".into();
    relay.masque_server = Some("[2001:db8::20]:443".into());
    relay.endpoints = vec![
        endpoint("192.0.2.12:443", Some("[2001:db8::21]:8443")),
        endpoint("192.0.2.11:443", None),
        endpoint("[2001:db8::10]:8443", None),
    ];
    let (_directory, path, loaded) = fullwide(relay);
    let value = capture_units(&args(path)).unwrap();
    assert_eq!(value["schema"], "aegis_client_capture_units_v1");
    let expected: Vec<Ipv6Addr> = ["2001:db8::10", "2001:db8::20", "2001:db8::21"]
        .iter()
        .map(|text| text.parse().unwrap())
        .collect();
    let listed: Vec<Ipv6Addr> = value["excludes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap().parse().unwrap())
        .collect();
    assert_eq!(listed, expected);
    assert_eq!(owner_pins(value["owner_unit"].as_str().unwrap()), expected);
    assert_eq!(worker_requirement(&loaded), expected);
    let worker = value["worker_dropin"].as_str().unwrap();
    assert!(worker.contains("\nUser=aegis\n"));
    assert!(worker.contains("\nReadWritePaths=/var/lib/aegis-client /var/log/aegis-client\n"));
}

#[test]
fn ipv4_relays_need_no_owner_pin() {
    // Full-wide dials only pinned numeric relay addresses; hostnames are
    // covered by the crate-level literal tests.
    let mut relay = Settings::default().relay;
    relay.server = "192.0.2.10:443".into();
    relay.masque_server = Some("192.0.2.41:443".into());
    relay.endpoints = vec![endpoint("192.0.2.11:443", Some("192.0.2.42:8443"))];
    let (_directory, path, loaded) = fullwide(relay);
    let value = capture_units(&args(path)).unwrap();
    assert!(value["excludes"].as_array().unwrap().is_empty());
    assert!(owner_pins(value["owner_unit"].as_str().unwrap()).is_empty());
    assert!(worker_requirement(&loaded).is_empty());
}

#[test]
fn missing_configuration_or_unsafe_account_is_refused() {
    let missing = tempfile::tempdir().unwrap().path().join("absent.toml");
    assert!(capture_units(&args(missing)).is_err());
    let mut relay = Settings::default().relay;
    relay.server = "[2001:db8::10]:443".into();
    let (_directory, path, _loaded) = fullwide(relay);
    let mut root = args(path);
    root.worker_user = "root".into();
    assert!(capture_units(&root).is_err());
}
