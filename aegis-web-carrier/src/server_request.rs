//! HTTP request authentication, exchange and response delivery.
use super::*;

impl Server {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn request(
        &self,
        request: Request<h2::RecvStream>,
        mut respond: h2::server::SendResponse<Bytes>,
        ingress: SocketAddr,
        owner: u64,
        peer_ip: IpAddr,
        accepted: mpsc::Sender<AcceptedSession>,
        credit: Option<crate::rotation_io::WireBudget>,
    ) -> io::Result<()> {
        // One request_timeout for the body, the commit and the answer. Only a
        // held empty POST restarts it, after its own bounded hold.
        let mut deadline = Instant::now() + self.limits.request_timeout;
        let admitted = self
            .credential
            .admits(&request, &self.settings.client.authority);
        let fetch = !admitted
            && self.settings.fetch_contracts.iter().any(|contract| {
                crate::fetch::admits(contract, &request, &self.settings.client.authority)
            });
        let fetch_length = request
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        let path = request
            .uri()
            .path_and_query()
            .map(|p| p.as_str().to_owned());
        if !admitted && !fetch {
            let root = request.uri().scheme_str() == Some("https")
                && !request.headers().contains_key("host")
                && request
                    .uri()
                    .authority()
                    .is_some_and(|a| a.as_str() == self.settings.client.authority)
                && path.as_deref() == Some("/")
                && matches!(*request.method(), Method::GET | Method::HEAD);
            let head = request.method() == Method::HEAD;
            let body = if root {
                Bytes::copy_from_slice(self.settings.site_html.as_bytes())
            } else {
                Bytes::from_static(b"Not found\n")
            };
            let response = Response::builder()
                .status(if root { 200 } else { 404 })
                .header("content-type", "text/html; charset=utf-8")
                .header("content-length", body.len())
                .body(())
                .map_err(convert)?;
            let send = respond.send_response(response, head).map_err(convert)?;
            if !head {
                tokio::time::timeout_at(deadline, protocol::send(send, body))
                    .await
                    .map_err(convert)??;
            }
            return Ok(());
        }
        // Unauthenticated fetch bodies share the existing half-request reserve
        // with held polls. They cannot take every upload/legacy request slot.
        // No session/ledger entry or device receive-window grant exists yet.
        let pending_auth = if fetch {
            Some(
                self.held_polls
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| rejected())?,
            )
        } else {
            None
        };
        let body = tokio::time::timeout_at(
            deadline,
            protocol::collect(
                request.into_body(),
                protocol::HEADER
                    + self.limits.frame_bytes
                    + if fetch { crate::fetch::PREFIX } else { 0 },
            ),
        )
        .await
        .unwrap_or_else(|_| Err(rejected()));
        let body = if fetch {
            body.and_then(|body| {
                if body.len() != fetch_length {
                    return Err(crate::fetch::refused());
                }
                crate::fetch::unwrap(&self.credential, body)
            })
        } else {
            body
        };
        drop(pending_auth);
        let body = body.and_then(|body| rotation::preflight(body, &self.limits, credit.as_ref()));
        let result = match body {
            Ok(body)
                if path.as_deref() == Some(self.settings.client.descriptor_path.as_str())
                    && body.is_empty() =>
            {
                self.descriptor()
                    .and_then(|d| serde_json::to_vec(&d).map(Bytes::from).map_err(convert))
                    .map(|b| (b, "application/json"))
            }
            Ok(body) => self
                .exchange(
                    body,
                    path.as_deref().unwrap_or(""),
                    ingress,
                    owner,
                    peer_ip,
                    &accepted,
                    &mut deadline,
                )
                .await
                .map(|b| (b, CONTENT_TYPE)),
            Err(error) => Err(error),
        };
        let rotation_refusal = result
            .as_ref()
            .err()
            .and_then(crate::rotation_reply::refusal);
        let (status, body, content) = match result {
            Ok((body, content)) => (200, body, content),
            Err(_) => (
                match rotation_refusal {
                    Some(crate::rotation_reply::Refusal::Uncommitted) => 409,
                    Some(crate::rotation_reply::Refusal::Required) => 426,
                    None => 404,
                },
                Bytes::from_static(b"Not found\n"),
                "text/html; charset=utf-8",
            ),
        };
        let mut response = Response::builder().status(status);
        if let Some(refusal) = rotation_refusal {
            response = response.header(
                crate::rotation_reply::HEADER,
                match refusal {
                    crate::rotation_reply::Refusal::Uncommitted => "uncommitted",
                    crate::rotation_reply::Refusal::Required => "required",
                },
            );
        }
        let response = response
            .header(
                "content-type",
                if fetch && status == 200 {
                    "text/plain"
                } else {
                    content
                },
            )
            .header("content-length", body.len())
            .body(())
            .map_err(convert)?;
        tokio::time::timeout_at(
            deadline,
            protocol::send(
                respond.send_response(response, false).map_err(convert)?,
                body,
            ),
        )
        .await
        .map_err(convert)?
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn exchange(
        &self,
        body: Bytes,
        path: &str,
        ingress: SocketAddr,
        owner: u64,
        peer_ip: IpAddr,
        accepted: &mpsc::Sender<AcceptedSession>,
        deadline: &mut Instant,
    ) -> io::Result<Bytes> {
        let held = match tokio::time::timeout_at(
            *deadline,
            self.commit(body, path, ingress, owner, peer_ip, accepted),
        )
        .await
        .unwrap_or_else(|_| Err(rejected()))?
        {
            Committed::Reply(reply) => return Ok(reply),
            Committed::Held(held) => held,
        };
        wait_for_download(&held.session, held.epoch).await;
        drop(held.slot);
        // The hold is over. Answering it gets an ordinary request_timeout.
        *deadline = Instant::now() + self.limits.request_timeout;
        let Ok(_serial) =
            tokio::time::timeout_at(*deadline, held.session.exchange_lock.lock()).await
        else {
            return Ok(held.reply);
        };
        let mut data = held.session.data.lock().map_err(|_| failed())?;
        // Bytes may join this reply only while it is still the newest
        // committed one and no retry was answered with it. Otherwise a later
        // reply already took earlier bytes, or the client already has this
        // reply; either way these bytes belong to a later sequence.
        let newest = data.next == held.sequence.saturating_add(1)
            && data
                .recent
                .back()
                .is_some_and(|cached| cached.sequence == held.sequence && !cached.replayed);
        if !newest {
            return Ok(held.reply);
        }
        match recv_download(&mut data, &held.session)? {
            Some(download) => Ok(attach_download(&mut data, held.id, held.sequence, download)),
            None => Ok(held.reply),
        }
    }
}
