use super::*;

fn profile(carriers: Carriers, packet: bool) -> Vec<u8> {
    profile::profile_bytes(
        ProductMode::FullWideTun,
        "192.0.2.1".parse().unwrap(),
        443,
        9445,
        22,
        ProfileOffer {
            carriers,
            macos_packet: packet,
        },
        Lang::En,
    )
    .unwrap()
}

fn snapshot(profile: &[u8]) -> serde_json::Value {
    serde_json::json!({"profile_b64": base64::engine::general_purpose::STANDARD.encode(profile),
        "bundle_digest": "ab".repeat(32)})
}

#[test]
fn same_offer_assertion_preserves_exact_bytes_including_old_packet_omission() {
    let mut old = b" \n".to_vec();
    old.extend(profile(Carriers::TcpOnly, false));
    let checked = check(
        profile(Carriers::TcpOnly, false),
        Some(Carriers::TcpOnly),
        &snapshot(&old),
        Lang::En,
    )
    .unwrap();
    assert_eq!(checked.profile, old);
}

#[test]
fn carrier_change_and_any_other_pinned_change_refuse_before_materials() {
    let old = profile(Carriers::TcpOnly, false);
    assert!(check(old.clone(), Some(Carriers::Quic), &snapshot(&old), Lang::En).is_err());
    let mut changed: serde_json::Value = serde_json::from_slice(&old).unwrap();
    for field in ["relay_server", "product_mode"] {
        changed[field] = "incompatible".into();
        assert!(check(
            serde_json::to_vec(&changed).unwrap(),
            None,
            &snapshot(&old),
            Lang::En
        )
        .is_err());
    }
    assert!(check(old, None, &serde_json::json!({}), Lang::En).is_err());
}
