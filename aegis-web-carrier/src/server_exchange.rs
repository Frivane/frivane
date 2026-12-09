//! Ordered session commit, deduplication and bounded download replies.
use super::*;

impl Server {
    /// Admit, order and commit one request. Everything here is bounded by the
    /// caller's request_timeout; a quiet empty POST comes back as `Held`.
    pub(super) async fn commit(
        &self,
        body: Bytes,
        path: &str,
        ingress: SocketAddr,
        owner: u64,
        peer_ip: IpAddr,
        accepted: &mpsc::Sender<AcceptedSession>,
    ) -> io::Result<Committed> {
        let mut frame = Frame::decode(body.clone(), self.limits.frame_bytes)?;
        let rotating = frame.flags & protocol::ROTATE != 0;
        let open_reply = if rotating && frame.flags & OPEN != 0 {
            frame.data.clone()
        } else {
            Bytes::new()
        };
        let negotiated = rotation::negotiation(&mut frame, &self.limits)?;
        let frame_bytes = negotiated.unwrap_or(self.limits.frame_bytes);
        let digest: [u8; 32] = Sha256::digest(&body).into();
        if frame.flags == OPEN && frame.sequence == 0 && frame.ack == 0 && frame.data.is_empty() {
            let _open = self.open_lock.lock().await;
            let exists = {
                let sessions = self.sessions.lock().map_err(|_| failed())?;
                let exists = sessions.contains_key(&frame.id);
                if !exists && sessions.len() >= self.limits.max_sessions {
                    return Err(rejected());
                }
                exists
            };
            if !exists {
                if rotating {
                    self.rotation_open_available(owner)?;
                }
                let current = self.descriptor()?;
                if current.path != path
                    || current.ingress != ingress
                    || current.expires_unix_ms <= now_ms()?
                {
                    return Err(rejected());
                }
                let expires_ms = now_ms()?
                    .checked_add(self.limits.max_lifetime.as_millis() as u64)
                    .ok_or_else(rejected)?;
                if let Err(error) = self.ledger.claim(frame.id, owner, expires_ms).await {
                    // A backend can commit before its acknowledgement times
                    // out. Owner-scoped release is safe for that ambiguity.
                    let _ = self.ledger.release(frame.id, owner).await;
                    return Err(error);
                }
                let ledger_claim = ClaimedLedgerSession {
                    ledger: self.ledger.clone(),
                    id: frame.id,
                    owner,
                };
                // The backend may acknowledge an earlier claim after this ingress
                // rotates or its descriptor/session deadline expires.
                if now_ms()? >= expires_ms
                    || self.descriptor()? != current
                    || current.expires_unix_ms <= now_ms()?
                {
                    return Err(rejected());
                }
                let (application, carrier) = tokio::io::duplex(self.limits.frame_bytes * 2);
                let lifetime = Arc::new(Lifetime {
                    opened: Instant::now(),
                    state: AtomicU8::new(0),
                    completed_at_ns: AtomicU64::new(0),
                    limits: self.limits.clone(),
                });
                let application = AcceptedSession {
                    stream: ApplicationStream {
                        io: application,
                        lifetime: lifetime.clone(),
                    },
                    authentication: AuthenticationHandle(lifetime.clone()),
                    peer_ip,
                };
                accepted.try_send(application).map_err(|_| rejected())?;
                let depth = self.limits.in_flight.max(1);
                let (up, up_receive) = mpsc::channel(depth);
                let (down_send, down) = mpsc::channel(depth);
                let cancellation = Cancellation::default();
                let stop = cancellation.clone();
                let max = frame_bytes;
                let downloads = Arc::new(Downloads::default());
                let ready = downloads.clone();
                let worker = tokio::spawn(async move {
                    tokio::select! {_=stop.cancelled()=>{},_=prepare(carrier,up_receive,down_send,max,ready)=>{}}
                });
                let reply = Reply {
                    id: frame.id,
                    sequence: 0,
                    fin: false,
                    data: open_reply,
                }
                .encode();
                let session = Arc::new(Session {
                    rotation_peer: rotating.then_some(peer_ip),
                    frame_bytes,
                    _ledger_claim: ledger_claim,
                    owner,
                    ingress,
                    path: path.into(),
                    lifetime,
                    data: Mutex::new(SessionData {
                        next: 1,
                        previous_digest: digest,
                        previous_reply: reply.clone(),
                        recent: VecDeque::new(),
                        last_activity: Instant::now(),
                        up,
                        down,
                        input_closed: false,
                        output_closed: false,
                    }),
                    exchange_lock: tokio::sync::Mutex::new(()),
                    progress: Arc::new(Notify::new()),
                    downloads,
                    long_poll_held: AtomicBool::new(false),
                    worker,
                    cancellation,
                });
                if rotating {
                    self.remember_rotation(owner, &session)?;
                }
                self.sessions
                    .lock()
                    .map_err(|_| failed())?
                    .insert(frame.id, session);
                return Ok(Committed::Reply(reply));
            }
        }
        let session = self
            .sessions
            .lock()
            .map_err(|_| failed())?
            .get(&frame.id)
            .cloned()
            .ok_or_else(rejected)?;
        if session.ingress != ingress
            || session.path != path
            || rotating != session.rotation_peer.is_some()
            || frame.data.len() > session.frame_bytes
        {
            return Err(rejected());
        }
        if rotating {
            if session.rotation_peer != Some(peer_ip) {
                return Err(rejected());
            }
        } else if session.owner != owner {
            return Err(rejected());
        }
        // Ledger fencing belongs to the original logical session. Each new
        // authenticated outer connection gets only a weak lifetime reference.
        let connection_owner = owner;
        let owner = session.owner;
        // A held empty POST must not pin the client's in-order window for the
        // whole budget while this upload is already here. Waking it lets the
        // empty reply finish; bytes still leave on the reply that is in turn.
        if !frame.data.is_empty() || frame.flags & (FIN | OPEN | CANCEL) != 0 {
            session.downloads.wake();
        }
        let window = self.limits.in_flight as u64;
        loop {
            let notified = session.progress.notified();
            let _serial = session.exchange_lock.lock().await;
            let step = {
                let data = session.data.lock().map_err(|_| failed())?;
                if session.lifetime.expired(data.last_activity) {
                    session.lifetime.cancel();
                    return Err(rejected());
                }
                if let Some(cached) = data
                    .recent
                    .iter()
                    .find(|item| item.sequence == frame.sequence)
                {
                    if cached.digest != digest {
                        return Err(rejected());
                    }
                    // Do not mark the reply replayed until the ledger fence
                    // still confirms it. The exchange lock is held across that
                    // check, so a download cannot join the original meanwhile.
                    ExchangeStep::Cached {
                        fence: data.next,
                        sequence: cached.sequence,
                        reply: cached.reply.clone(),
                    }
                } else if frame.sequence.checked_add(1) == Some(data.next)
                    && digest == data.previous_digest
                {
                    ExchangeStep::Ready(None, Some((data.next, data.previous_reply.clone())))
                } else {
                    let queued = frame.sequence > data.next
                        && frame
                            .sequence
                            .checked_sub(data.next)
                            .is_some_and(|gap| gap < window)
                        && frame.ack == frame.sequence.saturating_sub(1)
                        && frame.flags & OPEN == 0
                        && !(data.input_closed
                            && (!frame.data.is_empty() || frame.flags & FIN != 0));
                    if frame.sequence != data.next
                        || frame.ack != data.next - 1
                        || frame.flags & OPEN != 0
                        || data.input_closed && (!frame.data.is_empty() || frame.flags & FIN != 0)
                    {
                        if queued {
                            ExchangeStep::Wait
                        } else {
                            return Err(rejected());
                        }
                    } else if frame.flags & CANCEL != 0 {
                        session.lifetime.cancel();
                        return Err(rejected());
                    } else {
                        ExchangeStep::Ready(
                            if !frame.data.is_empty() || frame.flags & FIN != 0 {
                                Some(data.up.clone())
                            } else {
                                None
                            },
                            None,
                        )
                    }
                }
            };
            let (upload, replay) = match step {
                ExchangeStep::Wait => {
                    drop(_serial);
                    if tokio::time::timeout(self.limits.request_timeout, notified)
                        .await
                        .is_err()
                    {
                        return Err(rejected());
                    }
                    continue;
                }
                ExchangeStep::Cached {
                    fence,
                    sequence,
                    reply,
                } => {
                    self.ledger.verify(frame.id, owner, fence).await?;
                    let mut data = session.data.lock().map_err(|_| failed())?;
                    if session.lifetime.expired(data.last_activity) || data.next != fence {
                        session.lifetime.cancel();
                        return Err(rejected());
                    }
                    let Some(item) = data
                        .recent
                        .iter_mut()
                        .find(|item| item.sequence == sequence)
                    else {
                        return Err(rejected());
                    };
                    if item.digest != digest {
                        return Err(rejected());
                    }
                    // This answer is now the client's. A held original keeps it.
                    item.replayed = true;
                    if rotating {
                        self.remember_rotation(connection_owner, &session)?;
                    }
                    return Ok(Committed::Reply(reply));
                }
                ExchangeStep::Ready(upload, replay) => (upload, replay),
            };
            if let Some((next, reply)) = replay {
                self.ledger.verify(frame.id, owner, next).await?;
                let data = session.data.lock().map_err(|_| failed())?;
                if session.lifetime.expired(data.last_activity)
                    || data.next != next
                    || data.previous_digest != digest
                {
                    session.lifetime.cancel();
                    return Err(rejected());
                }
                if rotating {
                    self.remember_rotation(connection_owner, &session)?;
                }
                return Ok(Committed::Reply(reply));
            }
            // Reserve bounded upload capacity before committing the sequence. A
            // cancelled wait cannot partly submit an upload. Once committed, the
            // infallible permit send and cached reply prevent duplicate submission.
            let permit = match upload {
                Some(up) => Some(up.reserve_owned().await.map_err(convert)?),
                None => None,
            };
            let expected_next = {
                let data = session.data.lock().map_err(|_| failed())?;
                if session.lifetime.expired(data.last_activity) {
                    session.lifetime.cancel();
                    return Err(rejected());
                }
                data.next
            };
            if rotating {
                self.remember_rotation(connection_owner, &session)?;
            }
            // No ordinary mutex is held across the potentially remote transaction.
            if let Err(error) = self.ledger.advance(frame.id, owner, expected_next).await {
                session.lifetime.cancel();
                return Err(error);
            }
            let mut data = session.data.lock().map_err(|_| failed())?;
            // A remote transaction can finish after the fixed session lifetime or
            // after owner cleanup. Its committed fence must not revive local I/O.
            if session.lifetime.expired(data.last_activity) {
                session.lifetime.cancel();
                return Err(rejected());
            }
            if data.next != expected_next {
                session.lifetime.cancel();
                return Err(rejected());
            }
            // Read before the download queue: any download or upload after this
            // point moves the epoch and ends a hold that starts below.
            let epoch = session.downloads.epoch.load(Ordering::Acquire);
            // Take only output prepared before this upload. Processing the current
            // upload runs in the owned worker and cannot synthesize these bytes.
            let download = if data.output_closed {
                None
            } else {
                match data.down.try_recv() {
                    Ok(d) => Some(d),
                    Err(mpsc::error::TryRecvError::Empty) => None,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        session.lifetime.cancel();
                        return Err(failed());
                    }
                }
            };
            let (payload, fin) =
                download.map_or((Bytes::new(), data.output_closed), |d| (d.data, d.fin));
            data.output_closed |= fin;
            let empty_poll = payload.is_empty()
                && !fin
                && frame.data.is_empty()
                && frame.flags & (FIN | OPEN | CANCEL) == 0;
            let reply = Reply {
                id: frame.id,
                sequence: frame.sequence,
                fin,
                data: payload,
            }
            .encode();
            data.next = data.next.checked_add(1).ok_or_else(rejected)?;
            data.previous_digest = digest;
            data.previous_reply = reply.clone();
            data.recent.push_back(CachedReply {
                sequence: frame.sequence,
                digest,
                reply: reply.clone(),
                replayed: false,
            });
            while data.recent.len() > self.limits.in_flight {
                data.recent.pop_front();
            }
            data.last_activity = Instant::now();
            if let Some(permit) = permit {
                data.input_closed |= frame.flags & FIN != 0;
                permit.send(Upload {
                    data: frame.data.clone(),
                    fin: frame.flags & FIN != 0,
                });
            }
            session.progress.notify_waiters();
            // The wake above this lock ran before the commit. A poll that was
            // still inside its own ledger advance then records this epoch and
            // sleeps. Nothing else wakes it when the upload carried no
            // download, so the hold runs out the full 10–25s. Wake again now
            // that the upload or FIN is actually committed.
            if !frame.data.is_empty() || frame.flags & (FIN | OPEN | CANCEL) != 0 {
                session.downloads.wake();
            }
            // A quiet empty POST is held until the application writes, an upload
            // arrives or the hold ends. Committing the sequence first lets later
            // uploads proceed. One hold per session, and the server-wide cap.
            if !empty_poll {
                return Ok(Committed::Reply(reply));
            }
            let Some(slot) = self.hold_slot(&session) else {
                return Ok(Committed::Reply(reply));
            };
            return Ok(Committed::Held(Held {
                session: session.clone(),
                id: frame.id,
                sequence: frame.sequence,
                reply,
                epoch,
                slot,
            }));
        }
    }
}
