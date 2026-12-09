//! The product TCP listener, pinned ECH and the production enrolled client.
use super::tests::configs;
use aegis_core::{secure_channel, RelayTlsBackend};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct Fixture {
    _dir: tempfile::TempDir,
    relay: aegis_core::RelaySettings,
    key: std::path::PathBuf,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Fixture {
    async fn new(enabled: bool, backend: RelayTlsBackend) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (mut client, mut server) = configs(dir.path(), "127.0.0.1:0");
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        std::fs::write(&server.cert, cert.cert.pem()).unwrap();
        std::fs::write(&server.key, cert.key_pair.serialize_pem()).unwrap();
        let key = dir.path().join("ech.json");
        let pin = aegis_ech_server::issue(&key, "cover.test").unwrap();
        let public = public_certificate();
        let public_cert = dir.path().join("public.pem");
        let public_key = dir.path().join("public.key");
        std::fs::write(&public_cert, public.cert.pem()).unwrap();
        aegis_core::secret_file::write_private_new(
            &public_key,
            public.key_pair.serialize_pem().as_bytes(),
        )
        .unwrap();
        // Both independently trusted identities are needed for authenticated retry.
        let ca = dir.path().join("ech-trust.pem");
        std::fs::write(&ca, format!("{}{}", cert.cert.pem(), public.cert.pem())).unwrap();
        client.relay.ca_cert = Some(ca);
        if enabled {
            server.transport.ech = Some(aegis_server::outer_tls::EchSettings {
                key_file: key.clone(),
                public_name: "cover.test".into(),
                public_cert,
                public_key,
            });
        } else {
            // The ordinary server authenticates the outer name so this control
            // reaches required-ECH refusal instead of failing certificate names.
            server.cert = public_cert;
            server.key = public_key;
        }
        server.transport.disable_legacy_paths = true;
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(aegis_server::run_server_with_bound_ready_and_shutdown(
            server,
            ready_tx,
            async {
                let _ = stop_rx.await;
            },
        ));
        let address = tokio::time::timeout(Duration::from_secs(10), ready_rx)
            .await
            .unwrap()
            .unwrap();
        client.relay.server = address.to_string();
        client.relay.tls_backend = backend;
        client.relay.ech_config_list_base64 = Some(pin);
        Self {
            _dir: dir,
            relay: client.relay,
            key,
            stop: Some(stop_tx),
            task,
        }
    }
    async fn close(mut self) {
        let _ = self.stop.take().unwrap().send(());
        tokio::time::timeout(Duration::from_secs(10), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

async fn transfer(relay: &aegis_core::RelaySettings) -> anyhow::Result<()> {
    let target = TcpListener::bind("127.0.0.1:0").await?;
    let address = target.local_addr()?;
    let task = tokio::spawn(async move {
        let (mut socket, _) = target.accept().await.unwrap();
        let mut bytes = vec![0; 256 * 1024];
        socket.read_exact(&mut bytes).await.unwrap();
        assert!(bytes.iter().all(|byte| *byte == 0x5a));
        socket.write_all(&bytes).await.unwrap();
    });
    let result = tokio::time::timeout(Duration::from_secs(10), async {
        let (mut tunnel, _driver) = super::open(
            relay,
            address.ip().to_string(),
            address.port(),
            secure_channel::Transport::Tcp,
        )
        .await?;
        tunnel.write_all(&vec![0x5a; 256 * 1024]).await?;
        tunnel.flush().await?;
        let mut reply = vec![0; 256 * 1024];
        tunnel.read_exact(&mut reply).await?;
        anyhow::ensure!(reply.iter().all(|byte| *byte == 0x5a));
        Ok(())
    })
    .await?;
    task.abort();
    result
}

#[tokio::test]
async fn own_server_ech_pinned_frivane_and_rustls_reach_device_tunnel() {
    for backend in [
        RelayTlsBackend::Rustls,
        RelayTlsBackend::ChromeLikeExperimental,
    ] {
        let f = Fixture::new(true, backend).await;
        transfer(&f.relay).await.unwrap();
        assert!(!aegis_client::ech_policy::has_rotation(&f.relay));
        f.close().await;
    }
}

#[tokio::test]
async fn own_server_ech_live_rotation_accepts_overlap_then_authenticated_retry() {
    for backend in [
        RelayTlsBackend::Rustls,
        RelayTlsBackend::ChromeLikeExperimental,
    ] {
        let f = Fixture::new(true, backend).await;
        aegis_ech_server::rotate(&f.key, 3600).unwrap();
        transfer(&f.relay).await.unwrap();
        assert!(
            !aegis_client::ech_policy::has_rotation(&f.relay),
            "old key accepted during overlap"
        );
        // Expire only this synthetic fixture's predecessor, without a clock-dependent sleep.
        let mut ring: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&f.key).unwrap()).unwrap();
        ring["previous"]["not_after"] = 1.into();
        std::fs::write(&f.key, serde_json::to_vec(&ring).unwrap()).unwrap();
        transfer(&f.relay).await.unwrap();
        assert!(
            aegis_client::ech_policy::has_rotation(&f.relay),
            "authenticated retry learned"
        );
        transfer(&f.relay).await.unwrap();
        aegis_client::ech_policy::forget_rotation(&f.relay);
        f.close().await;
    }
}

#[tokio::test]
async fn own_server_without_ech_refuses_required_before_target_dial() {
    for backend in [
        RelayTlsBackend::Rustls,
        RelayTlsBackend::ChromeLikeExperimental,
    ] {
        let f = Fixture::new(false, backend).await;
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let task = tokio::spawn(async move {
            if target.accept().await.is_ok() {
                count.fetch_add(1, Ordering::SeqCst);
            }
        });
        let error = match super::open(
            &f.relay,
            address.ip().to_string(),
            address.port(),
            secure_channel::Transport::Tcp,
        )
        .await
        {
            Err(error) => error,
            Ok(_) => panic!("required ECH unexpectedly accepted"),
        };
        assert!(
            format!("{error:#}").to_ascii_lowercase().contains("ech"),
            "{error:#}"
        );
        assert!(!aegis_client::ech_policy::has_rotation(&f.relay));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        task.abort();
        f.close().await;
    }
}

#[tokio::test]
async fn own_server_ech_rejects_wrong_ca_name_and_unusable_pin() {
    for backend in [
        RelayTlsBackend::Rustls,
        RelayTlsBackend::ChromeLikeExperimental,
    ] {
        let f = Fixture::new(true, backend).await;
        let mut wrong_name = f.relay.clone();
        wrong_name.server_name = "other.test".into();
        assert!(transfer(&wrong_name).await.is_err());
        let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let ca = f._dir.path().join("wrong-ca.pem");
        std::fs::write(&ca, other.cert.pem()).unwrap();
        let mut wrong_ca = f.relay.clone();
        wrong_ca.ca_cert = Some(ca);
        assert!(transfer(&wrong_ca).await.is_err());
        let mut unusable = f.relay.clone();
        unusable.ech_config_list_base64 = Some("AAAA".into());
        assert!(transfer(&unusable).await.is_err());
        f.close().await;
    }
}

#[tokio::test]
async fn own_server_ech_reloads_tls_identity_without_rotating_hpke_keys() {
    let mut f = Fixture::new(true, RelayTlsBackend::ChromeLikeExperimental).await;
    transfer(&f.relay).await.unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(f._dir.path().join("outer.pem"), cert.cert.pem()).unwrap();
    std::fs::write(
        f._dir.path().join("outer.key"),
        cert.key_pair.serialize_pem(),
    )
    .unwrap();
    let ca = f._dir.path().join("renewed-ca.pem");
    std::fs::write(&ca, cert.cert.pem()).unwrap();
    f.relay.ca_cert = Some(ca);
    transfer(&f.relay).await.unwrap();
    assert!(!aegis_client::ech_policy::has_rotation(&f.relay));
    f.close().await;
}

fn public_certificate() -> rcgen::CertifiedKey {
    let mut params = rcgen::CertificateParams::new(vec!["cover.test".into()]).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    rcgen::CertifiedKey { cert, key_pair }
}
