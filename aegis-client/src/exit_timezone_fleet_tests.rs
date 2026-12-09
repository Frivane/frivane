//! Signed-fleet integration without network, filesystem or system timezone I/O.
use super::{assess_fleet_exit_timezone, TimezoneAssessment, UnknownReason};
use aegis_core::own_fleet::{Error, Fleet, Manifest, SignedManifest, Trust};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::json;

const ZONES: &str = "ES\t+4024-00341\tEurope/Madrid\nFR\t+4852+00220\tEurope/Paris\n";

fn admitted(chain: bool, country: Option<&str>) -> Fleet {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let trust = Trust {
        fleet_id: "ab".repeat(32),
        signing_key: key.public_key_raw().try_into().unwrap(),
        mldsa65_key: None,
        device_ca_sha256: "cd".repeat(32),
    };
    let server = |id: &str, address: &str| {
        json!({
            "id": id, "relay": address, "enrollment": "192.0.2.1:9445",
            "outer_server_name": "relay.example.invalid",
            "inner_server_name": "inner.example.invalid",
            "enrollment_server_name": "enroll.example.invalid",
            "outer_ca_sha256": "ef".repeat(32),
            "inner_ca_sha256": "cd".repeat(32),
            "device_ca_sha256": trust.device_ca_sha256
        })
    };
    let mut entry = server("entry", "192.0.2.1:443");
    if chain {
        entry["role"] = json!({"kind": "first_hop", "next_server_id": "exit"});
    }
    let mut exit = server("exit", "192.0.2.2:443");
    if let Some(country) = country {
        exit["exit_country"] = json!(country);
    }
    let manifest: Manifest = serde_json::from_value(json!({
        "schema": "aegis_fleet_servers_v1", "fleet_id": trust.fleet_id,
        "revision": 1, "issued_at_unix_secs": 100, "expires_at_unix_secs": 200,
        "servers": [entry, exit],
        "home_exits": [{
            "id": "home", "role": "home_exit", "identity_sha256": "12".repeat(32),
            "rendezvous_server_id": "exit", "rendezvous_only": true,
            "limits": {"upload_bytes_per_sec": 100, "download_bytes_per_sec": 200,
                "quota_bytes": 1000, "quota_period_secs": 3600, "max_connections": 1},
            "exit_country": "FR"
        }]
    }))
    .unwrap();
    let signer = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            key.serialize_der(),
        )))
        .unwrap()
        .choose_scheme(&[rustls::SignatureScheme::ED25519])
        .unwrap();
    let signature = hex::encode(signer.sign(&manifest.signing_bytes().unwrap()).unwrap());
    trust
        .verify(
            &serde_json::to_vec(&SignedManifest {
                manifest,
                signature,
            })
            .unwrap(),
            100,
            None,
        )
        .unwrap()
}

#[test]
fn hint_uses_the_signed_final_exit_in_direct_chain_and_home_models() {
    let fleet = admitted(false, Some("ES"));
    assert_eq!(
        assess_fleet_exit_timezone(&fleet, "exit", 100, Some("Europe/Madrid"), ZONES).unwrap(),
        TimezoneAssessment::Compatible
    );
    assert_eq!(
        assess_fleet_exit_timezone(&fleet, "home", 100, Some("Europe/Madrid"), ZONES).unwrap(),
        TimezoneAssessment::CountryMismatch
    );
    let chain = admitted(true, Some("FR"));
    assert_eq!(
        assess_fleet_exit_timezone(&chain, "entry", 100, Some("Europe/Madrid"), ZONES).unwrap(),
        TimezoneAssessment::CountryMismatch
    );
    assert!(chain.attempts(100, None).is_err());
}

#[test]
fn missing_country_or_unknown_selection_does_not_invent_a_country() {
    let fleet = admitted(true, None);
    for id in ["entry", "exit", "missing"] {
        assert_eq!(
            assess_fleet_exit_timezone(&fleet, id, 100, Some("Europe/Madrid"), ZONES).unwrap(),
            TimezoneAssessment::Unknown(UnknownReason::MissingExitCountry)
        );
    }
}

#[test]
fn expired_or_rolled_back_time_cannot_produce_a_hint() {
    let fleet = admitted(false, Some("ES"));
    for now in [99, 200] {
        assert_eq!(
            assess_fleet_exit_timezone(&fleet, "exit", now, Some("Europe/Madrid"), ZONES)
                .unwrap_err(),
            Error::Time
        );
    }
}

#[test]
fn legacy_admission_cannot_claim_owner_signed_country_metadata() {
    let fleet = admitted(false, Some("ES"));
    let legacy = Fleet::from_legacy(fleet.servers()[1].clone()).unwrap();
    assert_eq!(
        assess_fleet_exit_timezone(&legacy, "exit", 100, Some("Europe/Madrid"), ZONES).unwrap(),
        TimezoneAssessment::Unknown(UnknownReason::MissingExitCountry)
    );
}
