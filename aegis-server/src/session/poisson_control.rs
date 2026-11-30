//! Server half of the installed owned Poisson control exchange.
//!
//! This is not a tunnel accept and it does not read `authenticated_shaping`.
//! Custody is checked before the SDK binds or connects any of its sockets.
use aegis_core::owned_poisson::{
    authorize_sockets, AdmittedPoissonPolicy, ControlFailure, ControlRevocation, CustodyRole,
    EgressCustody, PoissonVariant,
};
use aegis_core::secure_channel::{poisson_control, poisson_insertion, Server};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;

#[derive(Debug, PartialEq, Eq)]
pub struct ServedReceipt {
    pub variant: PoissonVariant,
    pub authenticated: bool,
    pub installed_full_wide: bool,
    pub switched_carrier: bool,
    pub wire_records: usize,
    pub control: Vec<u8>,
}

pub async fn serve_owned_control<C>(
    server: &Server,
    carrier: C,
    local: SocketAddr,
    policy: &AdmittedPoissonPolicy,
    egress: &EgressCustody,
    revocation: &ControlRevocation,
    deadline: Instant,
) -> Result<ServedReceipt, ControlFailure>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if revocation.is_revoked() {
        return Err(ControlFailure::Revoked);
    }
    if Instant::now() >= deadline {
        return Err(ControlFailure::Expired);
    }
    if local != policy.carrier() {
        return Err(ControlFailure::UnownedEgress);
    }
    authorize_sockets(egress, &policy.server_sockets())?;
    match policy.variant() {
        PoissonVariant::Insertion => {
            let profile = policy
                .insertion()
                .ok_or(ControlFailure::PolicyMismatch)?
                .clone();
            let (_sink, received) = poisson_insertion::receive_owned(
                server,
                carrier,
                Vec::<u8>::new(),
                profile,
                deadline,
            )
            .await
            .map_err(|_| ControlFailure::Stop)?;
            let control = received.control().to_vec();
            Ok(ServedReceipt {
                variant: PoissonVariant::Insertion,
                authenticated: true,
                installed_full_wide: false,
                switched_carrier: false,
                wire_records: received.receipt.wire_records,
                control,
            })
        }
        PoissonVariant::Timing => {
            let profile = policy
                .timing()
                .ok_or(ControlFailure::PolicyMismatch)?
                .clone();
            let origin = Instant::now();
            let received =
                poisson_control::receive_once(server, &None, carrier, profile, origin, deadline)
                    .await
                    .map_err(|_| ControlFailure::Stop)?;
            if received.receipt.installed_full_wide
                || !received.receipt.timing_control_authenticated
            {
                return Err(ControlFailure::Stop);
            }
            Ok(ServedReceipt {
                variant: PoissonVariant::Timing,
                authenticated: true,
                installed_full_wide: false,
                switched_carrier: false,
                wire_records: 0,
                control: received.payload.as_slice().to_vec(),
            })
        }
    }
}

/// One opted-in exchange on the configured listen address. The ordinary
/// `run_server` path does not call this.
pub async fn run_installed(config: &Path, policy_path: &Path) -> anyhow::Result<()> {
    let cfg = crate::config::load(config)?;
    if let Some(research) = &cfg.research {
        aegis_core::research_export::configure(research)?;
    }
    let policy: aegis_core::owned_poisson::OwnedPoissonPolicy =
        serde_json::from_slice(&std::fs::read(policy_path)?)?;
    let admitted = policy.admit().map_err(|error| anyhow::anyhow!(error))?;
    let inner = cfg
        .transport
        .inner_tls
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("owned poisson stopped"))?;
    let server = Server::load(inner).map_err(|_| anyhow::anyhow!("owned poisson stopped"))?;
    let local: SocketAddr = cfg
        .listen
        .parse()
        .map_err(|_| anyhow::anyhow!("owned poisson stopped"))?;
    if local != admitted.carrier() {
        anyhow::bail!("owned poisson unowned egress");
    }
    let egress = EgressCustody::from_admitted(&admitted, CustodyRole::Server);
    authorize_sockets(&egress, &admitted.server_sockets())
        .map_err(|error| anyhow::anyhow!(error))?;
    let listener = TcpListener::bind(local).await?;
    let accept_deadline = Instant::now() + Duration::from_millis(admitted.deadline_ms());
    let (stream, _) = accept_owned_peer(&listener, accept_deadline)
        .await
        .map_err(|error| anyhow::anyhow!(error))?;
    // Chrome sockets disable Nagle and use a 45 second keepalive before any byte.
    crate::tcp_nodelay::prepare(&stream).map_err(|_| anyhow::anyhow!("owned poisson stopped"))?;
    let deadline = Instant::now() + Duration::from_millis(admitted.deadline_ms());
    let receipt = serve_owned_control(
        &server,
        stream,
        local,
        &admitted,
        &egress,
        &ControlRevocation::new(),
        deadline,
    )
    .await
    .map_err(|error| anyhow::anyhow!(error))?;
    println!(
        "{}",
        serde_json::json!({
            "operation": "owned_poisson",
            "variant": format!("{:?}", receipt.variant),
            "authenticated": receipt.authenticated,
            "installed_full_wide": receipt.installed_full_wide,
            "switched_carrier": receipt.switched_carrier,
            "wire_records": receipt.wire_records
        })
    );
    Ok(())
}

/// Wait for the one owned-poisson connection, but only until the policy
/// deadline. The exchange that follows keeps a fresh deadline of the same
/// length. A client that never connects used to hold this slot forever,
/// because the deadline started only after accept.
async fn accept_owned_peer(
    listener: &TcpListener,
    deadline: Instant,
) -> Result<(TcpStream, SocketAddr), ControlFailure> {
    match tokio::time::timeout_at(deadline, listener.accept()).await {
        Ok(Ok(accepted)) => Ok(accepted),
        Ok(Err(_)) => Err(ControlFailure::Stop),
        Err(_) => Err(ControlFailure::Expired),
    }
}

#[cfg(test)]
mod tests {
    use super::{accept_owned_peer, ControlFailure};
    use std::time::Duration;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::Instant;

    #[tokio::test]
    async fn silent_peer_releases_the_owned_poisson_accept_at_the_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let deadline = Instant::now() + Duration::from_millis(200);
        let started = Instant::now();
        let result = tokio::time::timeout(
            Duration::from_millis(800),
            accept_owned_peer(&listener, deadline),
        )
        .await;
        assert!(
            matches!(result, Ok(Err(ControlFailure::Expired))),
            "a client that never connects must not hold the slot: {result:?}"
        );
        assert!(started.elapsed() < Duration::from_millis(700));
        let address = listener.local_addr().unwrap();
        let accepted = tokio::spawn(async move { listener.accept().await });
        let _client = TcpStream::connect(address).await.unwrap();
        assert!(accepted.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn a_peer_that_connects_within_the_deadline_is_accepted() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let accepted = tokio::spawn(async move { accept_owned_peer(&listener, deadline).await });
        let _client = TcpStream::connect(address).await.unwrap();
        let (stream, _) = accepted.await.unwrap().unwrap();
        assert!(stream.peer_addr().is_ok());
    }
}
