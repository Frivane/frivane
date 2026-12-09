//! Ordered opaque byte-stream pump and request flight ownership.
use super::*;
use std::collections::VecDeque;

struct Flight {
    carried: bool,
    sequence: u64,
    flags: u8,
    data: Bytes,
    task: JoinHandle<io::Result<Reply>>,
}
/// A dropped JoinHandle detaches its task. Each flight owns the connection,
/// so a detached held poll would keep the TCP connection, and the server's
/// session, open for its whole hold after the stream was cancelled.
impl Drop for Flight {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// One poll of `read`. `None` means nothing is waiting.
///
/// This is not a timer. `timeout(Duration::ZERO)` still registers a runtime
/// deadline, and Windows delivers that clock about every 15.6ms. The echo of
/// an upload is a later empty POST, so a zero timeout on this read waits out
/// one tick per echo.
async fn poll_read_now<R>(read: &mut R, bytes: &mut [u8]) -> Option<io::Result<usize>>
where
    R: AsyncRead + Unpin,
{
    let mut polled = false;
    std::future::poll_fn(|cx| {
        if polled {
            return Poll::Ready(None);
        }
        polled = true;
        let mut buf = ReadBuf::new(bytes);
        match Pin::new(&mut *read).poll_read(cx, &mut buf) {
            Poll::Ready(Ok(())) => Poll::Ready(Some(Ok(buf.filled().len()))),
            Poll::Ready(Err(error)) => Poll::Ready(Some(Err(error))),
            Poll::Pending => Poll::Ready(None),
        }
    })
    .await
}

fn launch(
    connection: &Arc<Connection>,
    descriptor: &Descriptor,
    credential: &Credential,
    limits: &Limits,
    mut frame: Frame,
) -> Flight {
    frame.ack = frame.sequence - 1;
    let carried = !frame.data.is_empty() || frame.flags == FIN;
    let stored = frame.data.clone();
    let sequence = frame.sequence;
    let flags = frame.flags;
    let descriptor = descriptor.clone();
    let credential = credential.clone();
    let limits = limits.clone();
    let connection = Arc::clone(connection);
    let task = connection.tasks.clone().spawn(async move {
        connection
            .exchange(&descriptor, &credential, frame, &limits)
            .await
    });
    Flight {
        carried,
        sequence,
        flags,
        data: stored,
        task,
    }
}

pub(super) async fn pump(
    carrier: &mut DuplexStream,
    connection: Arc<Connection>,
    descriptor: Descriptor,
    credential: Credential,
    limits: Limits,
    id: [u8; 32],
    state: &StreamState,
) -> io::Result<()> {
    let (mut read, mut write) = tokio::io::split(carrier);
    let mut sequence = 1u64;
    let mut upload_closed = false;
    let mut download_closed = false;
    // The server answers with bytes queued before this upload, so the echo of
    // a frame is a later reply. Data POSTs fill the operator's in-flight
    // window; each one is still at most one frame. While a reply is still
    // outstanding or just carried bytes, empty POSTs may fill that same
    // window. A quiet stream keeps a single empty POST and, after two empty
    // replies, waits poll_interval.
    let mut await_remote = false;
    let mut bytes = vec![0; descriptor.frame_bytes];
    let window = descriptor.in_flight.max(1);
    let mut flights: VecDeque<Flight> = VecDeque::new();
    loop {
        while flights.len() < window {
            let empty_waiting = flights.iter().any(|flight| !flight.carried);
            if upload_closed {
                if download_closed {
                    break;
                }
                // A reply that just carried bytes, or a frame still unanswered,
                // is a busy stream: empty POSTs may fill the window, one frame
                // each. A quiet stream keeps a single empty POST and waits
                // poll_interval after two empty replies.
                if !await_remote && (empty_waiting || !flights.is_empty()) {
                    break;
                }
                if !await_remote {
                    tokio::time::sleep(limits.poll_interval).await;
                }
                flights.push_back(launch(
                    &connection,
                    &descriptor,
                    &credential,
                    &limits,
                    Frame {
                        id,
                        sequence,
                        ack: 0,
                        flags: 0,
                        data: Bytes::new(),
                    },
                ));
                sequence = sequence.checked_add(1).ok_or_else(failed)?;
                continue;
            }
            // A busy stream (a carried upload, or any reply still out) must
            // notice an idle application read without arming the runtime
            // clock. A quiet stream still waits poll_interval, so it does not
            // POST on every turn.
            let busy = await_remote || !flights.is_empty();
            let mut read_now = if busy {
                poll_read_now(&mut read, &mut bytes).await
            } else {
                tokio::time::timeout(limits.poll_interval, read.read(&mut bytes))
                    .await
                    .ok()
            };
            // The reply to a carried frame is the bytes queued before it, so
            // one empty POST has to leave once the application has stopped
            // writing. Yield once first: an open is two small writes, and an
            // empty POST between them costs a round trip. The yield is a
            // scheduler turn, not a timer.
            if read_now.is_none() && !empty_waiting && flights.iter().any(|flight| flight.carried) {
                tokio::task::yield_now().await;
                read_now = poll_read_now(&mut read, &mut bytes).await;
            }
            match read_now {
                Some(Ok(0)) => {
                    upload_closed = true;
                    flights.push_back(launch(
                        &connection,
                        &descriptor,
                        &credential,
                        &limits,
                        Frame {
                            id,
                            sequence,
                            ack: 0,
                            flags: FIN,
                            data: Bytes::new(),
                        },
                    ));
                    sequence = sequence.checked_add(1).ok_or_else(failed)?;
                }
                Some(Ok(n)) => {
                    let data = Bytes::copy_from_slice(&bytes[..n]);
                    flights.push_back(launch(
                        &connection,
                        &descriptor,
                        &credential,
                        &limits,
                        Frame {
                            id,
                            sequence,
                            ack: 0,
                            flags: 0,
                            data,
                        },
                    ));
                    sequence = sequence.checked_add(1).ok_or_else(failed)?;
                    await_remote = true;
                }
                Some(Err(error)) => return Err(error),
                None => {
                    if !empty_waiting
                        && (flights.iter().any(|flight| flight.carried) || flights.is_empty())
                    {
                        flights.push_back(launch(
                            &connection,
                            &descriptor,
                            &credential,
                            &limits,
                            Frame {
                                id,
                                sequence,
                                ack: 0,
                                flags: 0,
                                data: Bytes::new(),
                            },
                        ));
                        sequence = sequence.checked_add(1).ok_or_else(failed)?;
                    }
                    break;
                }
            }
        }
        let Some(mut front) = flights.pop_front() else {
            if upload_closed && download_closed {
                return Ok(());
            }
            continue;
        };
        // A held empty POST must not stall bytes the application already
        // wrote. Replies stay in order; the new POST just joins the window.
        let reply = loop {
            let room = !upload_closed && flights.len() + 1 < window;
            tokio::select! {
                biased;
                result = &mut front.task => {
                    break match result.map_err(|_| failed())? {
                        Ok(reply) => reply,
                        Err(error) => {
                            if limits.tcp_rotation.enabled {
                                // Ambiguous delivery is terminal: proactive rotation
                                // must never resend an already delivered upload.
                                return Err(error);
                            }
                            connection
                                .exchange(
                                    &descriptor,
                                    &credential,
                                    Frame {
                                        id,
                                        sequence: front.sequence,
                                        ack: front.sequence - 1,
                                        flags: front.flags,
                                        data: front.data.clone(),
                                    },
                                    &limits,
                                )
                                .await?
                        }
                    };
                }
                incoming = read.read(&mut bytes), if room => {
                    match incoming {
                        Ok(0) => {
                            upload_closed = true;
                            flights.push_back(launch(
                                &connection,
                                &descriptor,
                                &credential,
                                &limits,
                                Frame {
                                    id,
                                    sequence,
                                    ack: 0,
                                    flags: FIN,
                                    data: Bytes::new(),
                                },
                            ));
                            sequence = sequence.checked_add(1).ok_or_else(failed)?;
                        }
                        Ok(n) => {
                            let data = Bytes::copy_from_slice(&bytes[..n]);
                            flights.push_back(launch(
                                &connection,
                                &descriptor,
                                &credential,
                                &limits,
                                Frame {
                                    id,
                                    sequence,
                                    ack: 0,
                                    flags: 0,
                                    data,
                                },
                            ));
                            sequence = sequence.checked_add(1).ok_or_else(failed)?;
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
        };
        await_remote = front.carried || !reply.data.is_empty();
        if !reply.data.is_empty() {
            tokio::time::timeout(limits.request_timeout, write.write_all(&reply.data))
                .await
                .map_err(convert)??;
        }
        if reply.fin && !download_closed {
            // Only the protocol's explicit ordered FIN authorizes a clean EOF.
            state.received_fin.store(true, Ordering::Release);
            write.shutdown().await?;
            download_closed = true;
        }
        if upload_closed && download_closed && flights.is_empty() {
            return Ok(());
        }
    }
}
