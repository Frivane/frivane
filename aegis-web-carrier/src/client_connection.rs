//! Outer TLS/H2 connection and finite request exchange.
use super::*;
use http::Request;

impl Connection {
    pub(super) async fn open(
        connector: Connector,
        address: SocketAddr,
        authority: &str,
        limits: &Limits,
        tasks: SessionTasks,
    ) -> io::Result<Self> {
        let name = rustls::pki_types::ServerName::try_from(authority.to_owned())
            .map_err(|_| rejected())?;
        tokio::time::timeout(limits.request_timeout, async {
            let tcp = Self::connect_prepared(address).await?;
            tasks.0.connections.fetch_add(1, Ordering::AcqRel);
            let mut connection =
                Self::handshake(connector.clone(), tcp, name, tasks, limits).await?;
            if limits.tcp_rotation.enabled {
                connection.redial = Some((connector, address, authority.to_owned()));
            }
            Ok(connection)
        })
        .await
        .map_err(convert)?
    }

    /// Bootstrap and ingress share this dial. Nagle is off and TCP keepalive
    /// matches Chrome's 45 second idle time before the socket is returned.
    pub(super) async fn connect_prepared(address: SocketAddr) -> io::Result<TcpStream> {
        let stream = TcpStream::connect(address).await?;
        Self::prepare_carrier_socket(&stream)?;
        Ok(stream)
    }

    fn prepare_carrier_socket(stream: &TcpStream) -> io::Result<()> {
        stream.set_nodelay(true)?;
        aegis_core::set_chrome_tcp_keepalive(stream)?;
        Ok(())
    }

    pub(super) async fn open_on(
        connector: Connector,
        tcp: TcpStream,
        authority: &str,
        limits: &Limits,
        tasks: SessionTasks,
    ) -> io::Result<Self> {
        if limits.tcp_rotation.enabled {
            // Caller-owned interface-bound sockets need an admitted redial
            // factory. Never replace one with an ordinary system-route dial.
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TCP rotation requires owned dials",
            ));
        }
        tasks.0.connections.fetch_add(1, Ordering::AcqRel);
        let name = rustls::pki_types::ServerName::try_from(authority.to_owned())
            .map_err(|_| rejected())?;
        tokio::time::timeout(
            limits.request_timeout,
            Self::handshake(connector, tcp, name, tasks, limits),
        )
        .await
        .map_err(convert)?
    }

    /// `tasks` counts the HTTP/2 driver this connection spawns (and the
    /// stream's pump and flights after an OPEN). Dropping the connection only
    /// aborts its driver; the owner of `tasks` observes the end.
    pub(super) async fn handshake(
        connector: Connector,
        tcp: TcpStream,
        name: rustls::pki_types::ServerName<'static>,
        tasks: SessionTasks,
        limits: &Limits,
    ) -> io::Result<Self> {
        Self::prepare_carrier_socket(&tcp)?;
        #[cfg(all(test, unix))]
        keepalive_tests::record(&tcp);
        // TLS failures (certificate, alert, ECH) are InvalidData from every
        // outer stack; a reset, abort or EOF stays an ended carrier.
        let connected = if limits.tcp_rotation.enabled {
            connector
                .0
                .connect_rotating(
                    name,
                    crate::RotationIo::with_accounting(
                        tcp,
                        limits.tcp_rotation.byte_limit,
                        limits.tcp_rotation.accounting,
                    ),
                )
                .await
        } else {
            connector.0.connect(name, tcp).await
        };
        let (tls, alpn) = connected.map_err(|error| {
            if let Some(refusal) = aegis_core::outer_tls_refusal::find(&error) {
                // A static, public reason the operator must act on (the
                // relay's outer key). It carries no address or credential.
                io::Error::new(io::ErrorKind::InvalidData, refusal)
            } else if error.kind() == io::ErrorKind::InvalidData {
                tls_refused()
            } else {
                failed()
            }
        })?;
        if alpn.as_deref() != Some(b"h2".as_slice()) {
            return Err(rejected());
        }
        let (send, connection) = chrome_profile_h2_builder_for(connector.1, true)
            .handshake::<_, Bytes>(tls)
            .await
            .map_err(convert)?;
        Ok(Self {
            fetch: None,
            redial: None,
            send,
            pending: Mutex::new(Some(connection)),
            driver: Mutex::new(None),
            tasks,
        })
    }

    /// Queueing the first request before the connection task runs lets the
    /// preface, SETTINGS and that POST leave in one flight.
    pub(super) fn arm(&self) {
        let pending = self.pending.lock().unwrap().take();
        if let Some(connection) = pending {
            let driver = self.tasks.spawn(async move {
                let _ = connection.await;
            });
            *self.driver.lock().unwrap() = Some(driver);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn request(
        &self,
        authority: &str,
        path: &str,
        credential: &Credential,
        body: Bytes,
        max: usize,
        timeout: std::time::Duration,
        refused: fn() -> io::Error,
    ) -> io::Result<Bytes> {
        let result = tokio::time::timeout(timeout, async {
            let (request, body) = if let Some(contract) = &self.fetch {
                let body = credential.fetch_body(body)?;
                let request = contract.request(authority, path, body.len())?;
                (request, body)
            } else {
                let request = Request::builder()
                    .method("POST")
                    .uri(format!("https://{authority}{path}"))
                    .header("content-type", CONTENT_TYPE)
                    .header(KEY_HEADER, credential.header_value())
                    .body(())
                    .map_err(convert)?;
                (request, body)
            };
            let mut send = self.send.clone();
            send = send.ready().await.map_err(convert)?;
            let (response, stream) = send.send_request(request, false).map_err(convert)?;
            self.arm();
            let response = if self.fetch.is_some() {
                // A legacy/unknown peer may answer 404 and reset the upload
                // before its body gets credit. Preserve that authenticated
                // HTTP refusal; do not turn it into a retryable send error.
                let (sent, answer) = tokio::join!(protocol::send(stream, body), response);
                let answer = answer.map_err(convert)?;
                if let Some(error) =
                    crate::rotation_reply::response(answer.status(), answer.headers())
                {
                    return Err(error);
                }
                if answer.status() != http::StatusCode::OK {
                    return Err(crate::fetch::refused());
                }
                sent?;
                answer
            } else {
                protocol::send(stream, body).await?;
                response.await.map_err(convert)?
            };
            if let Some(error) =
                crate::rotation_reply::response(response.status(), response.headers())
            {
                return Err(error);
            }
            if response.status() != http::StatusCode::OK {
                return Err(if self.fetch.is_some() {
                    crate::fetch::refused()
                } else {
                    rejected()
                });
            }
            let expected_length = if self.fetch.is_some() {
                if response.headers().get_all("content-type").iter().count() != 1
                    || response
                        .headers()
                        .get("content-type")
                        .is_none_or(|v| v != "text/plain")
                    || response.headers().get_all("content-length").iter().count() != 1
                {
                    return Err(crate::fetch::refused());
                }
                Some(
                    response
                        .headers()
                        .get("content-length")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse::<usize>().ok())
                        .ok_or_else(crate::fetch::refused)?,
                )
            } else {
                None
            };
            let body = protocol::collect_or(response.into_body(), max, refused).await?;
            if expected_length.is_some_and(|n| n != body.len()) {
                return Err(crate::fetch::refused());
            }
            Ok(body)
        })
        .await
        .unwrap_or_else(|error| Err(convert(error)));
        if self.fetch.is_some() {
            result.map_err(|error| {
                if crate::rotation_reply::refusal(&error).is_some() {
                    error
                } else {
                    crate::fetch::refused()
                }
            })
        } else {
            result
        }
    }
    pub(super) async fn exchange_once(
        &self,
        descriptor: &Descriptor,
        credential: &Credential,
        frame: Frame,
        limits: &Limits,
    ) -> io::Result<Reply> {
        let sequence = frame.sequence;
        let id = frame.id;
        // An empty poll is the long-poll. The server answers it within one
        // request_timeout to commit, its hold, and one more to answer. Every
        // other request keeps the short upload timeout.
        let timeout = if frame.data.is_empty() && frame.flags & (FIN | OPEN | CANCEL) == 0 {
            LONG_POLL_HOLD_MAX + limits.request_timeout * 2
        } else {
            limits.request_timeout
        };
        let body = self
            .request(
                &descriptor.authority,
                &descriptor.path,
                credential,
                frame.encode(),
                protocol::RESPONSE_HEADER + descriptor.frame_bytes,
                timeout,
                rejected,
            )
            .await?;
        let reply = Reply::decode(body, descriptor.frame_bytes)?;
        if reply.id != id || reply.sequence != sequence {
            return Err(rejected());
        }
        Ok(reply)
    }
}
