//! Contracts for both optional roles in one owner-signed document.
use super::tests::{manifest, signed, trust};
use super::{Error, Manifest, ServerRole, SignedManifest};
use serde_json::json;

pub(super) fn combined() -> Manifest {
    let mut value = serde_json::to_value(manifest()).unwrap();
    value["servers"][0]["role"] = json!({
        "kind": "first_hop", "next_server_id": "second"
    });
    value["home_exits"] = json!([{
        "id": "home-one",
        "role": "home_exit",
        "identity_sha256": "12".repeat(32),
        "rendezvous_server_id": "second",
        "rendezvous_only": true,
        "limits": {
            "upload_bytes_per_sec": 125_000,
            "download_bytes_per_sec": 625_000,
            "quota_bytes": 5_000_000_000_u64,
            "quota_period_secs": 86_400,
            "max_connections": 16
        }
    }]);
    serde_json::from_value(value).unwrap()
}

#[test]
fn combined_roles_roundtrip_and_both_remain_signed() {
    let body = combined();
    let bytes = signed(body.clone());
    let fleet = trust().verify(&bytes, 100, None).unwrap();
    assert_eq!(fleet.servers(), body.servers);
    assert_eq!(fleet.home_exits(), body.home_exits);
    assert_eq!(
        fleet.attempts(100, None).err().unwrap(),
        Error::UnsupportedTopology
    );
    for change_chain in [false, true] {
        let mut envelope: SignedManifest = serde_json::from_slice(&bytes).unwrap();
        if change_chain {
            envelope.manifest.servers[0].role = ServerRole::FirstHop {
                next_server_id: "third".into(),
            };
        } else {
            envelope.manifest.home_exits[0].limits.max_connections += 1;
        }
        assert_eq!(
            trust()
                .verify(&serde_json::to_vec(&envelope).unwrap(), 100, None)
                .unwrap_err(),
            Error::Signature
        );
    }
}

#[test]
fn combined_roles_cannot_reference_each_other_or_hide_invalid_home_metadata() {
    let mut target_home = combined();
    target_home.servers[0].role = ServerRole::FirstHop {
        next_server_id: "home-one".into(),
    };
    let mut rendezvous_first_hop = combined();
    rendezvous_first_hop.home_exits[0].rendezvous_server_id = "first".into();
    let mut invalid_home = combined();
    invalid_home.home_exits[0].limits.max_connections = 0;
    let mut colliding_id = combined();
    colliding_id.home_exits[0].id = "first".into();
    for body in [
        target_home,
        rendezvous_first_hop,
        invalid_home,
        colliding_id,
    ] {
        assert_eq!(body.signing_bytes().unwrap_err(), Error::Format);
        let bytes = serde_json::to_vec(&SignedManifest {
            manifest: body,
            signature: "00".repeat(64),
        })
        .unwrap();
        assert_eq!(
            trust().verify(&bytes, 100, None).unwrap_err(),
            Error::Format
        );
    }
}
