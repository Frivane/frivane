//! An enrolled TCP carrier accepts only more enrolled TCP CONNECTs. The
//! original admission clock stays in force until the first inner mTLS succeeds.
use super::*;
use futures::{stream::FuturesUnordered, FutureExt, StreamExt};
use std::task::Poll;

type Request = (
    http::Request<()>,
    h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
);
type Owner = h3::server::Connection<h3_quinn::Connection, Bytes>;

struct Carrier<'a> {
    cfg: &'a ServerConfig,
    auth_keyring: &'a TunnelAuthKeyring,
    rate_limiter: &'a RateLimiter,
    peer: std::net::SocketAddr,
    leaf: Option<CertificateDer<'static>>,
    conn: quinn::Connection,
    established: Arc<Semaphore>,
}

impl Carrier<'_> {
    async fn run(
        &self,
        (req, stream): Request,
        admission: &mut QuicAdmission,
    ) -> anyhow::Result<()> {
        let context = H3RequestContext {
            cfg: self.cfg,
            auth_keyring: self.auth_keyring,
            rate_limiter: self.rate_limiter,
            peer: self.peer,
            decoy_seed: self.peer.port(),
            admission,
        };
        Box::pin(handle_enrolled_quic_request(
            req,
            stream,
            context,
            self.leaf.clone(),
            self.conn.clone(),
            false,
        ))
        .await
    }

    async fn next(
        &self,
        resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
        permit: OwnedSemaphorePermit,
    ) -> Option<OwnedSemaphorePermit> {
        let deadline =
            tokio::time::Instant::now() + Duration::from_millis(self.cfg.limits.read_timeout_ms);
        let authenticated = Arc::new(AtomicBool::new(false));
        let mut admission = QuicAdmission {
            opening_connection: None,
            deadline,
            authenticated: authenticated.clone(),
            established: self.established.clone(),
            established_permit: Some(permit),
            unauthenticated_permit: None,
            source_permit: None,
        };
        let request = Box::pin(async {
            let (req, stream) = resolver.resolve_request().await?;
            if req.method() != http::Method::CONNECT
                || req.extensions().get::<Protocol>().is_some()
                || req.uri().path() != "/"
                || req.uri().authority().map(|a| a.as_str())
                    != Some(aegis_core::carrier_program::SECURE_QUIC_AUTHORITY)
                || req
                    .headers()
                    .contains_key(aegis_core::secure_channel::quic_datagram::HEADER)
                || self.rate_limiter.is_banned(self.peer.ip()).await
            {
                send_h3_decoy(stream, self.peer.port()).await;
                return Ok(());
            }
            self.run((req, stream), &mut admission).await
        });
        // A reset or refusal ends only this request. The H3 owner remains
        // polled and can flush the response while other streams make progress.
        let _ = await_quic_admitted_session(request, deadline, authenticated).await;
        admission.established_permit
    }
}

pub(super) async fn serve(
    mut owner: Owner,
    conn: quinn::Connection,
    context: H3RequestContext<'_>,
    leaf: Option<CertificateDer<'static>>,
    first: Request,
) -> anyhow::Result<()> {
    let H3RequestContext {
        cfg,
        auth_keyring,
        rate_limiter,
        peer,
        admission,
        ..
    } = context;
    let carrier = Carrier {
        cfg,
        auth_keyring,
        rate_limiter,
        peer,
        leaf,
        conn,
        established: admission.established.clone(),
    };
    let authenticated = admission.authenticated.clone();
    let shared = &carrier;
    let mut opening = Box::pin(async move {
        let result = Box::pin(shared.run(first, admission)).await;
        (result, admission.established_permit.take())
    });
    // Poll the original request up to promotion. No additional stream may
    // borrow its ingress permit or extend its deadline.
    let ended = std::future::poll_fn(|cx| match opening.poll_unpin(cx) {
        Poll::Ready(result) => Poll::Ready(Some(result)),
        Poll::Pending if authenticated.load(Ordering::Acquire) => Poll::Ready(None),
        Poll::Pending => Poll::Pending,
    })
    .await;
    let ended = match ended {
        Some((result, _)) if !authenticated.load(Ordering::Acquire) => {
            // Only a verified refusal needs delivery. An invalid outer
            // request must release its ingress slot immediately.
            if result
                .as_ref()
                .is_err_and(enrolled::EnrolledDeviceRefused::told)
            {
                let limit = Duration::from_millis(cfg.limits.write_timeout_ms);
                let _ = drain_h3_response(&carrier.conn, limit).await;
            }
            return result;
        }
        other => other,
    };
    let mut streams = FuturesUnordered::new();
    streams.push(
        async move {
            match ended {
                Some(value) => value,
                None => opening.await,
            }
            .1
        }
        .boxed(),
    );
    let mut spare = None;
    let idle = Duration::from_millis(cfg.transport.quic_max_idle_timeout_ms);
    loop {
        tokio::select! {
            result = streams.next(), if !streams.is_empty() => {
                if streams.is_empty() { spare = result.flatten(); }
            }
            result = owner.accept(), if streams.len() < 64 => {
                let Some(resolver) = result? else { break };
                // Hold one established slot while idle. Every concurrent
                // stream reserves another before reading even its headers.
                if let Some(permit) = spare.take().or_else(|| carrier.established.clone().try_acquire_owned().ok()) {
                    streams.push(carrier.next(resolver, permit).boxed());
                }
            }
            _ = tokio::time::sleep(idle), if streams.is_empty() && !idle.is_zero() => break,
        }
    }
    Ok(())
}
