use super::network::{Inventory, Protocol};
use super::tests::{manifest, signed, trust};
use super::{envelope, Error, Fleet, Manifest, SignedManifest};
use serde_json::json;

fn first_hop(body: Manifest, index: usize, next: &str) -> Manifest {
    let mut value = serde_json::to_value(body).unwrap();
    value["servers"][index]["role"] = json!({
        "kind": "first_hop", "next_server_id": next
    });
    serde_json::from_value(value).unwrap()
}

fn chain() -> Manifest {
    first_hop(manifest(), 0, "second")
}

fn rejected(body: Manifest) {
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

#[test]
fn signed_first_hop_roundtrips_with_its_second_hop_reference() {
    let body = chain();
    let bytes = signed(body.clone());
    let fleet = trust().verify(&bytes, 100, None).unwrap();
    assert_eq!(fleet.servers(), body.servers);
    assert_eq!(
        serde_json::to_value(&fleet.servers()[0]).unwrap()["role"],
        json!({"kind": "first_hop", "next_server_id": "second"})
    );
    let server = serde_json::to_string(&body.servers[0]).unwrap();
    assert!(server.ends_with(",\"role\":{\"kind\":\"first_hop\",\"next_server_id\":\"second\"}}"));
}

#[test]
fn old_lists_keep_the_same_bytes_and_direct_selection() {
    let body = manifest();
    let bytes = signed(body.clone());
    assert!(!String::from_utf8_lossy(&bytes).contains("\"role\""));
    let fleet = trust().verify(&bytes, 100, None).unwrap();
    let mut cycle = fleet.attempts(100, None).unwrap();
    assert_eq!(cycle.current(100).unwrap().unwrap().id, "first");
    let decoded: SignedManifest = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(serde_json::to_vec(&decoded).unwrap(), bytes);
    assert_eq!(decoded.manifest.signing_bytes(), body.signing_bytes());
}

#[test]
fn a_missing_target_self_link_or_cycle_is_rejected() {
    rejected(first_hop(manifest(), 0, "missing"));
    rejected(first_hop(manifest(), 0, "first"));
    rejected(first_hop(chain(), 1, "first"));
    rejected(first_hop(first_hop(chain(), 1, "third"), 2, "first"));
}

#[test]
fn more_than_two_hops_is_rejected_even_without_a_cycle() {
    rejected(first_hop(chain(), 1, "third"));
}

#[test]
fn multiple_ingress_nodes_may_share_one_exit_in_any_list_order() {
    let mut body = first_hop(chain(), 2, "second");
    body.servers.swap(0, 1);
    assert!(trust().verify(&signed(body), 100, None).is_ok());
}

#[test]
fn removing_or_renaming_a_referenced_exit_is_rejected() {
    let mut body = chain();
    body.servers.remove(1);
    rejected(body);
    let mut body = chain();
    body.servers[1].id = "replacement".into();
    rejected(body);
}

#[test]
fn role_and_target_changes_require_a_new_signature() {
    let original = signed(chain());
    let mut decoded: SignedManifest = serde_json::from_slice(&original).unwrap();
    decoded.manifest = first_hop(decoded.manifest, 0, "third");
    assert_eq!(
        trust()
            .verify(&serde_json::to_vec(&decoded).unwrap(), 100, None)
            .unwrap_err(),
        Error::Signature
    );
    for (bytes, replacement) in [(signed(manifest()), chain()), (original, manifest())] {
        let mut decoded: SignedManifest = serde_json::from_slice(&bytes).unwrap();
        decoded.manifest = replacement;
        assert_eq!(
            trust()
                .verify(&serde_json::to_vec(&decoded).unwrap(), 100, None)
                .unwrap_err(),
            Error::Signature
        );
    }
}

#[test]
fn topology_changes_need_a_higher_revision() {
    let previous = trust().verify(&signed(manifest()), 100, None).unwrap();
    assert_eq!(
        trust()
            .verify(&signed(chain()), 100, previous.checkpoint())
            .unwrap_err(),
        Error::Rollback
    );
    let mut next = chain();
    next.revision += 1;
    assert!(trust()
        .verify(&signed(next), 100, previous.checkpoint())
        .is_ok());
}

#[test]
fn unknown_incomplete_or_extra_role_fields_are_rejected() {
    let original = String::from_utf8(signed(manifest())).unwrap();
    let pin = format!("\"device_ca_sha256\":\"{}\"", trust().device_ca_sha256);
    for role in [
        json!(null),
        json!("first_hop"),
        json!({"kind": "unknown"}),
        json!({"kind": "first_hop"}),
        json!({"kind": "first_hop", "next_server_id": ""}),
        json!({"kind": "first_hop", "next_server_id": "second", "extra": true}),
        json!({"kind": "direct", "next_server_id": "second"}),
    ] {
        let invalid = original.replacen(&pin, &format!("{pin},\"role\":{role}"), 1);
        assert_eq!(
            trust().verify(invalid.as_bytes(), 100, None).unwrap_err(),
            Error::Format
        );
    }
}

#[test]
fn duplicate_role_members_and_noncanonical_role_order_are_rejected() {
    let text = String::from_utf8(signed(chain())).unwrap();
    for invalid in [
        text.replacen(
            "\"kind\":\"first_hop\"",
            "\"kind\":\"first_hop\",\"kind\":\"first_hop\"",
            1,
        ),
        text.replacen(
            "\"next_server_id\":\"second\"",
            "\"next_server_id\":\"second\",\"next_server_id\":\"second\"",
            1,
        ),
        text.replacen(
            "\"kind\":\"first_hop\",\"next_server_id\":\"second\"",
            "\"next_server_id\":\"second\",\"kind\":\"first_hop\"",
            1,
        ),
    ] {
        assert_eq!(
            trust().verify(invalid.as_bytes(), 100, None).unwrap_err(),
            Error::Format
        );
    }
}

#[test]
fn legacy_admission_cannot_smuggle_a_first_hop() {
    assert!(Fleet::from_legacy(chain().servers.remove(0)).is_err());
}

#[test]
fn chains_keep_direct_cycle_closed_and_inventory_contains_only_ingress() {
    let fleet = trust().verify(&signed(chain()), 100, None).unwrap();
    for preferred in [None, Some("first"), Some("second"), Some("third")] {
        assert!(fleet.attempts(100, preferred).is_err());
    }
    for protocol in [Protocol::Tcp, Protocol::Udp] {
        let inventory = Inventory::from_fleet(&fleet, 100, &[protocol]).unwrap();
        assert!(inventory.relay().contains(&fleet.servers()[0].relay));
        assert!(!inventory.relay().contains(&fleet.servers()[1].relay));
        assert!(!inventory
            .enrollment()
            .contains(&fleet.servers()[1].enrollment));
        assert!(!inventory.routes().contains(&fleet.servers()[1].relay.ip()));
    }
}

#[test]
fn envelope_import_projects_ingress_address_and_exit_identity() {
    let bytes = signed(chain());
    let text = envelope::issue(&bytes, &trust(), 100).unwrap();
    let prepared = envelope::prepare(text.as_bytes(), &trust(), 100, None).unwrap();
    assert_eq!(prepared.selected().id, "first");
    assert_eq!(prepared.selected().relay, chain().servers[0].relay);
    assert_eq!(
        prepared.selected().outer_ca_sha256,
        chain().servers[1].outer_ca_sha256
    );
}
