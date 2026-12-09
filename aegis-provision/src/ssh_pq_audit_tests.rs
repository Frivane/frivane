//! Live negotiation with the installer SSH client configuration.
//! SSH is an operator-controlled compatibility exception, see
//! docs/security/pq-channels.md; it is not the TLS named group 0x11ec.
use super::*;

struct Observer(tokio::sync::mpsc::UnboundedSender<russh::kex::Name>);

impl client::Handler for Observer {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true) // Only the fresh in-memory fixture, never a network host.
    }

    async fn kex_done(
        &mut self,
        _: Option<&[u8]>,
        names: &russh::Names,
        _: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.0.send(names.kex).unwrap();
        Ok(())
    }
}

struct Peer;
impl russh::server::Handler for Peer {
    type Error = russh::Error;
}

#[tokio::test]
async fn pq_audit_ssh_hybrid_first_and_classical_server_exception() {
    timeout(Duration::from_secs(10), async {
        for expected in [russh::kex::MLKEM768X25519_SHA256, russh::kex::CURVE25519] {
            let key = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[0x41; 32]);
            let config = russh::server::Config {
                keys: vec![key.into()],
                preferred: Preferred {
                    // A capable server puts X25519 first. Client preference
                    // must still select the hybrid from the product config.
                    kex: Cow::Owned(if expected == russh::kex::MLKEM768X25519_SHA256 {
                        vec![russh::kex::CURVE25519, expected]
                    } else {
                        vec![expected]
                    }),
                    ..Default::default()
                },
                ..Default::default()
            };
            let (c, s) = tokio::io::duplex(128 * 1024);
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let (client, server) = tokio::join!(
                client::connect_stream(Arc::new(client_config()), c, Observer(tx)),
                russh::server::run_stream(Arc::new(config), s, Peer)
            );
            let (client, server) = (client.unwrap(), server.unwrap());
            assert_eq!(rx.recv().await.unwrap(), expected);
            println!("installer SSH: {}", expected.as_ref());
            client
                .disconnect(Disconnect::ByApplication, "done", "")
                .await
                .unwrap();
            server.await.unwrap();
        }
    })
    .await
    .expect("bounded SSH KX audit");
}
