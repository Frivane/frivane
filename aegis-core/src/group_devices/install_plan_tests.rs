use super::test_support::{owner, NOW};
use super::*;

fn ca_pem() -> String {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.self_signed(&key).unwrap().pem()
}

pub(super) fn facts(id: &str, port: u16) -> ServerFacts {
    ServerFacts {
        server_id: id.into(),
        address: format!("192.0.2.1:{port}").parse().unwrap(),
        outer_server_name: format!("{id}.outer.test"),
        inner_server_name: format!("{id}.test"),
        outer_ca_pem: ca_pem(),
        inner_ca_pem: ca_pem(),
        server_spki_sha256: hex::encode([port as u8; 32]),
    }
}

#[test]
fn one_plan_signs_both_lists_for_every_server_and_invites_the_first_devices() {
    let center = owner();
    let (group, public, _) = center.record().unwrap().public().unwrap();
    let servers = [facts("a", 1), facts("b", 2), facts("c", 3)];
    let made = plan(&center, &servers, &["laptop"], 1, NOW).unwrap();
    let fleet = verify_server_list(&made.server_list, &group, &public, NOW, None).unwrap();
    assert_eq!(fleet.servers().len(), 3);
    assert_eq!(made.ca_files.len(), 6);
    let list = verify(&made.device_list, &public).unwrap();
    let servers_listed = list
        .list()
        .devices
        .iter()
        .filter(|d| d.role == Role::Server)
        .count();
    assert_eq!(servers_listed, 3);
    assert_eq!(list.list().slots.len(), 1);
    assert_eq!(made.invitations.len(), 1);
    let invite = &made.invitations[0];
    assert_eq!(invite.schema, INVITATION_SCHEMA);
    assert_eq!(invite.server_list.as_bytes(), made.server_list.as_slice());
    let code: [u8; 32] = hex::decode(&invite.code).unwrap().try_into().unwrap();
    assert_eq!(
        list.list().slots[0].code_sha256,
        hex::encode(slot_code_sha256(&code))
    );
    assert!(plan(&center, &[], &[], 1, NOW).is_err());
}
