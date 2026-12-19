use super::*;
use crate::owner_center::GroupPolicy;
use crate::secure_channel::{certificates, tests::fixture, Client, Server};
use std::path::Path;
use tokio::io::DuplexStream;

fn identity(center: &OwnerCenter, role: Role, path: &Path) -> Identity {
    let spki = spki_sha256(&certificates(path).unwrap()[0]).unwrap();
    let key = Mldsa65KeyPair::generate().unwrap();
    Identity {
        certificate: issue(center, role, &spki, &key.public_key().unwrap()).unwrap(),
        key,
        authority: center.public().unwrap(),
    }
}

async fn session(
    client: &Client,
    server: &Server,
) -> (
    client::TlsStream<DuplexStream>,
    server::TlsStream<DuplexStream>,
) {
    let (a, b) = tokio::io::duplex(32768);
    let (a, b) = tokio::join!(client.connect(a), server.accept(b));
    (a.unwrap(), b.unwrap())
}

#[tokio::test]
async fn mutual_proof_then_application_data() {
    let f = fixture();
    let center = OwnerCenter::for_tests(GroupPolicy::default()).unwrap();
    let client = Client::load(&f.client).unwrap();
    let server = Server::load(&f.server).unwrap();
    let responder = identity(&center, Role::Server, &f.server.cert);
    for role in [Role::Device, Role::Server] {
        let initiator = identity(&center, role, &f.client.cert);
        let (a, b) = session(&client, &server).await;
        let (a, b) = tokio::join!(initiator.connect(a), responder.accept(b, role));
        let (mut a, mut b) = (a.unwrap(), b.unwrap());
        a.write_u8(42).await.unwrap();
        a.flush().await.unwrap();
        assert_eq!(b.read_u8().await.unwrap(), 42);
    }
}

#[tokio::test]
async fn rejects_replay_on_new_tls_and_reflection() {
    let f = fixture();
    let center = OwnerCenter::for_tests(GroupPolicy::default()).unwrap();
    let client = Client::load(&f.client).unwrap();
    let server = Server::load(&f.server).unwrap();
    let device = identity(&center, Role::Device, &f.client.cert);
    let responder = identity(&center, Role::Server, &f.server.cert);
    let (a, b) = session(&client, &server).await;
    let mut captured = vec![0; FRAME];
    let (result, _) = tokio::join!(responder.accept(b, Role::Device), async {
        let mut a = a;
        a.read_exact(&mut captured).await.unwrap();
        let channel = a
            .get_ref()
            .1
            .export_keying_material([0; 32], LABEL, Some(b""))
            .unwrap();
        let peer = peer_spki(a.get_ref().1).unwrap();
        device
            .verify(&captured, &channel, false, Role::Server, &peer)
            .unwrap();
        assert!(device
            .verify(&captured, &channel, true, Role::Server, &peer)
            .is_err());
    });
    assert!(result.is_err());
    let (a, mut b) = session(&client, &server).await;
    b.write_all(&captured).await.unwrap();
    b.flush().await.unwrap();
    assert_eq!(
        device.connect(a).await.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[tokio::test]
async fn refuses_substitution_foreign_group_wrong_role_and_wrong_spki() {
    let f = fixture();
    let center = OwnerCenter::for_tests(GroupPolicy::default()).unwrap();
    let foreign = OwnerCenter::for_tests(GroupPolicy::default()).unwrap();
    let client = Client::load(&f.client).unwrap();
    let server = Server::load(&f.server).unwrap();
    let responder = identity(&center, Role::Server, &f.server.cert);
    let mut swapped = identity(&center, Role::Device, &f.client.cert);
    swapped.key = Mldsa65KeyPair::generate().unwrap();
    let mut other = identity(&foreign, Role::Device, &f.client.cert);
    other.authority = center.public().unwrap();
    let mut corrupt = identity(&center, Role::Device, &f.client.cert);
    corrupt.certificate.mldsa65[0] ^= 1;
    for device in [
        swapped,
        other,
        corrupt,
        identity(&center, Role::Server, &f.client.cert),
        identity(&center, Role::Device, &f.server.cert),
    ] {
        let (a, b) = session(&client, &server).await;
        let (a, b) = tokio::join!(device.connect(a), responder.accept(b, Role::Device));
        assert!(a.is_err());
        assert_eq!(b.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }
}
