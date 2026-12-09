//! Installed owned Poisson control.
//!
//! The relay tunnel and `authenticated_shaping` do not call this module.
//! A public profile without `owned_poisson` keeps that path. A present policy
//! is one insertion or timing exchange over sockets named by egress custody.
use aegis_core::owned_poisson::{
    authorize_sockets, AdmittedPoissonPolicy, ControlFailure, ControlRevocation, CustodyRole,
    EgressCustody, PoissonVariant,
};
use aegis_core::secure_channel::{poisson_control, poisson_insertion, Client};
use aegis_core::traffic_privacy::poisson_insertion::OwnedApplicationInput;
use aegis_core::Settings;
use anyhow::Context;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::{timeout_at, Instant};
use zeroize::Zeroizing;

pub struct AuthorizedControlSession {
    pub client: Client,
    pub endpoint: SocketAddr,
}

/// Bytes the application itself supplied. This is not a captured third-party flow.
pub struct OwnedApplicationSource {
    pub application: Zeroizing<Vec<u8>>,
    pub message: Zeroizing<Vec<u8>>,
}

pub enum ControlRequest {
    Insertion(OwnedApplicationSource),
    Timing(Zeroizing<Vec<u8>>),
}

#[derive(Debug, PartialEq, Eq)]
pub struct ControlReceipt {
    pub variant: PoissonVariant,
    pub authenticated: bool,
    pub installed_full_wide: bool,
    pub switched_carrier: bool,
    pub original_bytes: usize,
    pub wire_records: usize,
}

pub async fn run_owned_control(
    session: AuthorizedControlSession,
    request: ControlRequest,
    policy: &AdmittedPoissonPolicy,
    egress: &EgressCustody,
    revocation: &ControlRevocation,
    deadline: Instant,
) -> Result<ControlReceipt, ControlFailure> {
    if revocation.is_revoked() {
        return Err(ControlFailure::Revoked);
    }
    let now = Instant::now();
    if deadline <= now {
        return Err(ControlFailure::Expired);
    }
    let left = deadline.saturating_duration_since(now);
    if left > Duration::from_millis(policy.deadline_ms()) {
        return Err(ControlFailure::Expired);
    }
    if session.endpoint != policy.carrier() {
        return Err(ControlFailure::UnownedEgress);
    }
    match (&request, policy.variant()) {
        (ControlRequest::Insertion(_), PoissonVariant::Insertion) => {}
        (ControlRequest::Timing(_), PoissonVariant::Timing) => {}
        _ => return Err(ControlFailure::PolicyMismatch),
    }
    // Every bind and connect the SDK will perform is named before the first one.
    authorize_sockets(egress, &policy.client_sockets())?;
    match request {
        ControlRequest::Insertion(source) => {
            let profile = policy
                .insertion()
                .ok_or(ControlFailure::PolicyMismatch)?
                .clone();
            if source.message.is_empty() || source.message.len() > profile.capacity {
                return Err(ControlFailure::Malformed);
            }
            let carrier = connect_owned(session.endpoint, deadline).await?;
            let application =
                OwnedApplicationInput::new(source.application, profile.max_wire_bytes)
                    .map_err(|_| ControlFailure::Stop)?;
            let receipt = poisson_insertion::send_owned(
                &session.client,
                carrier,
                application,
                profile,
                source.message,
                deadline,
            )
            .await
            .map_err(|_| ControlFailure::Stop)?;
            Ok(ControlReceipt {
                variant: PoissonVariant::Insertion,
                authenticated: true,
                installed_full_wide: false,
                switched_carrier: false,
                original_bytes: receipt.original_bytes,
                wire_records: receipt.wire_records,
            })
        }
        ControlRequest::Timing(input) => {
            let profile = policy
                .timing()
                .ok_or(ControlFailure::PolicyMismatch)?
                .clone();
            let original_bytes = input.len();
            let carrier = connect_owned(session.endpoint, deadline).await?;
            let origin = Instant::now();
            let receipt = poisson_control::send_once_with_ready(
                &session.client,
                &None,
                carrier,
                profile,
                input,
                poisson_control::ApplicationControl {
                    origin,
                    end: deadline,
                    ready: None,
                },
            )
            .await
            .map_err(|_| ControlFailure::Stop)?;
            if receipt.installed_full_wide || !receipt.timing_control_authenticated {
                return Err(ControlFailure::Stop);
            }
            Ok(ControlReceipt {
                variant: PoissonVariant::Timing,
                authenticated: true,
                installed_full_wide: false,
                switched_carrier: false,
                original_bytes,
                wire_records: 0,
            })
        }
    }
}

async fn connect_owned(
    endpoint: SocketAddr,
    deadline: Instant,
) -> Result<TcpStream, ControlFailure> {
    let stream = timeout_at(deadline, TcpStream::connect(endpoint))
        .await
        .map_err(|_| ControlFailure::Stop)?
        .map_err(|_| ControlFailure::Stop)?;
    stream.set_nodelay(true).map_err(|_| ControlFailure::Stop)?;
    aegis_core::set_chrome_tcp_keepalive(&stream).map_err(|_| ControlFailure::Stop)?;
    Ok(stream)
}

/// `Ok(false)` when the bundle is absent, unreadable, or has no control policy.
/// A present policy is not a tunnel and is not a carrier fallback.
pub fn bundle_requests_owned_control(bundle: &Path) -> anyhow::Result<bool> {
    Ok(crate::device_bundle_profile::load(bundle)
        .ok()
        .and_then(|profile| profile.owned_poisson)
        .is_some())
}

pub async fn run_installed(bundle: &Path, settings: &Settings) -> anyhow::Result<ControlReceipt> {
    let profile = crate::device_bundle_profile::load(bundle)?;
    let policy = profile
        .owned_poisson
        .context("owned poisson stopped")?
        .admit()
        .map_err(|error| anyhow::anyhow!(error))?;
    if profile.authenticated_shaping.is_some() {
        anyhow::bail!("owned poisson stopped");
    }
    let tls = settings
        .relay
        .inner_tls
        .as_ref()
        .context("owned poisson stopped")?;
    let client = Client::load(tls).map_err(|_| anyhow::anyhow!("owned poisson stopped"))?;
    let directory = tls.key.parent().context("owned poisson stopped")?;
    let deadline = Instant::now() + Duration::from_millis(policy.deadline_ms());
    let revocation = ControlRevocation::new();
    let egress = EgressCustody::from_admitted(&policy, CustodyRole::Client);
    let request = match policy.variant() {
        PoissonVariant::Insertion => {
            let insertion = policy.insertion().context("owned poisson stopped")?;
            ControlRequest::Insertion(OwnedApplicationSource {
                application: read_owned(
                    &directory.join("owned-application.bin"),
                    insertion.max_wire_bytes,
                )?,
                message: read_owned(&directory.join("owned-control.bin"), insertion.capacity)?,
            })
        }
        PoissonVariant::Timing => {
            let timing = policy.timing().context("owned poisson stopped")?;
            ControlRequest::Timing(read_owned(
                &directory.join("owned-control.bin"),
                usize::from(timing.timing.payload_capacity),
            )?)
        }
    };
    run_owned_control(
        AuthorizedControlSession {
            client,
            endpoint: policy.carrier(),
        },
        request,
        &policy,
        &egress,
        &revocation,
        deadline,
    )
    .await
    .map_err(|error| anyhow::anyhow!(error))
}

fn read_owned(path: &Path, limit: usize) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let bytes = std::fs::read(path).context("owned poisson stopped")?;
    if bytes.is_empty() || bytes.len() > limit {
        anyhow::bail!("owned poisson stopped");
    }
    Ok(Zeroizing::new(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carrier_session::classify_carrier_failure;
    use aegis_core::brain::carrier_failover::CarrierEstablishDecision;
    use aegis_core::owned_poisson::{agree, OwnedPoissonPolicy, PoissonBody};
    use aegis_core::secure_channel::poisson_control::Profile;
    use aegis_core::secure_channel::{ClientSettings, Server, ServerSettings};
    use aegis_core::traffic_privacy::poisson_channel::{
        ClockDriftPolicy, Settings as TimingSettings,
    };
    use aegis_core::traffic_privacy::poisson_insertion::InsertionProfile;
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    use sha2::{Digest, Sha256};
    use std::io::ErrorKind;
    use std::net::TcpListener as StdTcpListener;
    use tokio::net::{TcpListener, UdpSocket};

    struct Fixture {
        _dir: tempfile::TempDir,
        client: ClientSettings,
        server: ServerSettings,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let mut ca_params = CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, ca.pem()).unwrap();
        let mut identities = Vec::new();
        for (name, usage) in [
            ("inner.test", ExtendedKeyUsagePurpose::ServerAuth),
            ("device.test", ExtendedKeyUsagePurpose::ClientAuth),
        ] {
            let mut params = CertificateParams::new(vec![name.into()]).unwrap();
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![usage];
            let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
            let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
            let cert_path = dir.path().join(format!("{name}.pem"));
            let key_path = dir.path().join(format!("{name}.key"));
            std::fs::write(&cert_path, cert.pem()).unwrap();
            std::fs::write(&key_path, key.serialize_pem()).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
                    .unwrap();
            }
            identities.push((
                cert_path,
                key_path,
                hex::encode(Sha256::digest(cert.der().as_ref())),
            ));
        }
        Fixture {
            client: ClientSettings {
                kx_floor: None,
                server_name: "inner.test".into(),
                server_ca: ca_path.clone(),
                cert: identities[1].0.clone(),
                key: identities[1].1.clone(),
            },
            server: ServerSettings {
                kx_floor: None,
                device_registry: None,
                cert: identities[0].0.clone(),
                key: identities[0].1.clone(),
                client_ca: ca_path,
                allowed_client_sha256: vec![identities[1].2.clone()],
                admission: Default::default(),
                handshake_timeout_ms: 5000,
                idle_timeout_ms: 5000,
            },
            _dir: dir,
        }
    }

    fn insertion_profile() -> InsertionProfile {
        InsertionProfile {
            capacity: 64,
            horizon_ms: 150,
            insertion_rate_milli: 200_000,
            overt_rate_milli: 100_000,
            max_records: 128,
            max_wire_bytes: 128 * 83,
            io_timeout_ms: 500,
            max_lateness_ms: 100,
        }
    }

    fn policy_for(carrier: SocketAddr) -> OwnedPoissonPolicy {
        OwnedPoissonPolicy {
            body: PoissonBody::Insertion(insertion_profile()),
            carrier,
            deadline_ms: 5_000,
        }
    }

    #[tokio::test]
    async fn installed_owned_poisson_request_returns_receipt() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let materials = fixture();
        let client = Client::load(&materials.client).unwrap();
        let server = Server::load(&materials.server).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let carrier = listener.local_addr().unwrap();
        let admitted = agree(&policy_for(carrier), &policy_for(carrier)).unwrap();
        let client_egress = EgressCustody::from_admitted(&admitted, CustodyRole::Client);
        let server_egress = EgressCustody::from_admitted(&admitted, CustodyRole::Server);
        let started = Instant::now();
        let deadline = started + Duration::from_millis(admitted.deadline_ms());
        assert_eq!(
            deadline.duration_since(started),
            Duration::from_millis(admitted.deadline_ms()),
            "the fixture must exercise the admitted exchange budget"
        );
        assert!(materials.server.handshake_timeout_ms >= admitted.deadline_ms());
        assert!(materials.server.idle_timeout_ms >= admitted.deadline_ms());
        let revocation = ControlRevocation::new();
        let server_revocation = ControlRevocation::new();
        let server_policy = admitted.clone();
        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            aegis_server::session::poisson_control::serve_owned_control(
                &server,
                stream,
                carrier,
                &server_policy,
                &server_egress,
                &server_revocation,
                deadline,
            )
            .await
        });
        let receipt = run_owned_control(
            AuthorizedControlSession {
                client,
                endpoint: carrier,
            },
            ControlRequest::Insertion(OwnedApplicationSource {
                application: Zeroizing::new(vec![18; 199]),
                message: Zeroizing::new(b"installed control".to_vec()),
            }),
            &admitted,
            &client_egress,
            &revocation,
            deadline,
        )
        .await
        .unwrap_or_else(|error| {
            panic!(
                "owned Poisson fixture failed after {} ms: {error:?}",
                started.elapsed().as_millis()
            )
        });
        let served = server_task.await.unwrap().unwrap();
        assert!(receipt.authenticated);
        assert!(!receipt.installed_full_wide);
        assert!(!receipt.switched_carrier);
        assert_eq!(receipt.original_bytes, 199);
        assert!(receipt.wire_records > 1);
        assert_eq!(served.wire_records, receipt.wire_records);
        assert_eq!(served.control, b"installed control");
        assert!(!served.installed_full_wide);
    }

    /// The declared clock-drift bound the shared Poisson SDK requires.
    const DRIFT: ClockDriftPolicy = ClockDriftPolicy {
        max_relative_rate_ppb: 100_000,
    };

    fn timing_profile(addresses: &[SocketAddr], clock_drift: Option<ClockDriftPolicy>) -> Profile {
        Profile {
            resource_sha256: [1; 32],
            sender_application_bind: addresses[1],
            sender_application_peer: addresses[2],
            sender_packet_bind: addresses[3],
            receiver_packet_bind: addresses[4],
            receiver_application_bind: addresses[5],
            receiver_application_peer: addresses[6],
            timing: TimingSettings {
                lambda_pps: 200,
                delta_pps: 20,
                reference_epsilon_milli: 500,
                service_mu_pps: 2000,
                buffering_ms: 200,
                block_ms: 100,
                bits_per_block: 6,
                payload_capacity: 1,
                max_word_events: 128,
                fifo_packets: 2048,
                total_packets: 8192,
                packet_bytes: 128,
                ready_lead_ms: 200,
                clock_uncertainty_us: 10_000,
                release_lateness_us: 10_000,
                drain_ms: 200,
                finalize_ms: 1000,
                precision_poll_budget: 2_000_000,
            },
            clock_drift,
        }
    }

    /// The installed timing exchange carries the SDK's clock-drift requirement:
    /// a policy without the declared bound is refused at admission, before any
    /// identity, carrier or UDP socket.
    #[test]
    fn installed_timing_policy_without_clock_drift_is_refused_at_admission() {
        let addresses: Vec<SocketAddr> = (0..7)
            .map(|n| SocketAddr::from(([127, 0, 0, 1], 41_000 + n)))
            .collect();
        let policy = |clock_drift| OwnedPoissonPolicy {
            body: PoissonBody::Timing(Box::new(timing_profile(&addresses, clock_drift))),
            carrier: addresses[0],
            deadline_ms: 5_000,
        };
        assert_eq!(policy(None).validate(), Err(ControlFailure::Malformed));
        assert_eq!(policy(None).admit(), Err(ControlFailure::Malformed));
        assert_eq!(
            agree(&policy(None), &policy(None)),
            Err(ControlFailure::Malformed)
        );
        let admitted = agree(&policy(Some(DRIFT)), &policy(Some(DRIFT))).unwrap();
        assert_eq!(admitted.timing().unwrap().clock_drift, Some(DRIFT));
        let mut unbounded = DRIFT;
        unbounded.max_relative_rate_ppb = 0;
        assert_eq!(
            policy(Some(unbounded)).admit(),
            Err(ControlFailure::Malformed)
        );
    }

    #[tokio::test]
    async fn unowned_udp_egress_refuses_before_bind() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let materials = fixture();
        let client = Client::load(&materials.client).unwrap();
        let mut addresses = Vec::new();
        for _ in 0..7 {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            addresses.push(socket.local_addr().unwrap());
            drop(socket);
        }
        let carrier = addresses[0];
        let timing = timing_profile(&addresses, Some(DRIFT));
        let admitted = OwnedPoissonPolicy {
            body: PoissonBody::Timing(Box::new(timing)),
            carrier,
            deadline_ms: 5_000,
        }
        .admit()
        .unwrap();
        let listener = StdTcpListener::bind(carrier).unwrap();
        listener.set_nonblocking(true).unwrap();
        let omitted = addresses[3];
        let egress = EgressCustody::allowing(
            admitted
                .client_sockets()
                .into_iter()
                .filter(|address| *address != omitted),
        )
        .unwrap();
        let error = run_owned_control(
            AuthorizedControlSession {
                client,
                endpoint: carrier,
            },
            ControlRequest::Timing(Zeroizing::new(vec![1])),
            &admitted,
            &egress,
            &ControlRevocation::new(),
            Instant::now() + Duration::from_secs(3),
        )
        .await
        .unwrap_err();
        assert_eq!(error, ControlFailure::UnownedEgress);
        UdpSocket::bind(omitted)
            .await
            .expect("unowned udp was bound");
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            ErrorKind::WouldBlock,
            "refusal connected the carrier"
        );
        assert!(matches!(
            classify_carrier_failure(&anyhow::Error::from(error)),
            CarrierEstablishDecision::Stop
        ));
    }

    #[tokio::test]
    async fn security_refusal_stops_without_switching_carrier() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client_materials = fixture();
        let server_materials = fixture();
        let client = Client::load(&client_materials.client).unwrap();
        let server = Server::load(&server_materials.server).unwrap();
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backup = StdTcpListener::bind("127.0.0.1:0").unwrap();
        backup.set_nonblocking(true).unwrap();
        let carrier = first.local_addr().unwrap();
        let admitted = agree(&policy_for(carrier), &policy_for(carrier)).unwrap();
        let egress = EgressCustody::from_admitted(&admitted, CustodyRole::Client);
        let server_egress = EgressCustody::from_admitted(&admitted, CustodyRole::Server);
        let deadline = Instant::now() + Duration::from_secs(3);
        let server_policy = admitted.clone();
        let server_task = tokio::spawn(async move {
            let (stream, _) = tokio::time::timeout(Duration::from_secs(2), first.accept())
                .await
                .unwrap()
                .unwrap();
            aegis_server::session::poisson_control::serve_owned_control(
                &server,
                stream,
                carrier,
                &server_policy,
                &server_egress,
                &ControlRevocation::new(),
                deadline,
            )
            .await
        });
        let error = run_owned_control(
            AuthorizedControlSession {
                client,
                endpoint: carrier,
            },
            ControlRequest::Insertion(OwnedApplicationSource {
                application: Zeroizing::new(vec![18; 199]),
                message: Zeroizing::new(b"installed control".to_vec()),
            }),
            &admitted,
            &egress,
            &ControlRevocation::new(),
            deadline,
        )
        .await
        .unwrap_err();
        assert_eq!(error, ControlFailure::Stop);
        assert!(matches!(
            classify_carrier_failure(&anyhow::Error::from(error)),
            CarrierEstablishDecision::Stop
        ));
        assert_eq!(backup.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        let served = server_task.await.unwrap();
        assert_eq!(served, Err(ControlFailure::Stop));
    }
}
