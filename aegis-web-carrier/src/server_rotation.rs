//! Explicit connection-independent ownership, bounded by the original lifetime.
use super::*;

pub(super) fn negotiation(frame: &mut Frame, limits: &Limits) -> io::Result<Option<usize>> {
    let rotating = frame.flags & protocol::ROTATE != 0;
    if !rotating && limits.tcp_rotation.enabled && frame.flags & OPEN != 0 {
        return Err(crate::rotation_reply::error(
            crate::rotation_reply::Refusal::Required,
        ));
    }
    if rotating && !limits.tcp_rotation.enabled {
        return Err(rejected());
    }
    frame.flags &= !protocol::ROTATE;
    if rotating && frame.flags == OPEN {
        if frame.sequence != 0 || frame.ack != 0 || frame.data.len() != 8 {
            return Err(rejected());
        }
        let limit =
            u32::from_be_bytes(frame.data[..4].try_into().map_err(|_| rejected())?) as usize;
        let count =
            u32::from_be_bytes(frame.data[4..].try_into().map_err(|_| rejected())?) as usize;
        if limit != limits.tcp_rotation.negotiation_limit() as usize {
            return Err(rejected());
        }
        if count == 0 || count > limits.frame_bytes.min(limits.tcp_rotation.frame_bytes()) {
            return Err(rejected());
        }
        frame.data = Bytes::new();
        Ok(Some(count))
    } else {
        Ok(None)
    }
}

/// No session mutation, ledger advance, upload or queue removal precedes
/// this reservation. A conservative maximum also covers held poll replies.
pub(super) fn preflight(
    body: Bytes,
    limits: &Limits,
    credit: Option<&crate::rotation_io::WireBudget>,
) -> io::Result<Bytes> {
    if let Some(credit) = credit {
        if let Ok(frame) = Frame::decode(body.clone(), limits.frame_bytes) {
            if frame.flags & protocol::ROTATE != 0 {
                let payload = if frame.flags & OPEN != 0 {
                    8
                } else {
                    limits.frame_bytes.min(limits.tcp_rotation.frame_bytes())
                };
                if !credit.admit_response(crate::rotation_reply::reply_bound(payload)) {
                    return Err(crate::rotation_reply::error(
                        crate::rotation_reply::Refusal::Uncommitted,
                    ));
                }
            }
        }
    }
    Ok(body)
}

impl Server {
    pub(super) fn rotation_open_available(&self, owner: u64) -> io::Result<()> {
        if self
            .rotation_connections
            .lock()
            .map_err(|_| failed())?
            .contains_key(&owner)
        {
            return Err(rejected());
        }
        Ok(())
    }

    pub(super) fn remember_rotation(&self, owner: u64, session: &Arc<Session>) -> io::Result<()> {
        let mut connections = self.rotation_connections.lock().map_err(|_| failed())?;
        if let Some(previous) = connections.get(&owner).and_then(std::sync::Weak::upgrade) {
            if !Arc::ptr_eq(&previous, session) {
                return Err(rejected());
            }
        }
        connections.insert(owner, Arc::downgrade(session));
        Ok(())
    }

    pub(super) fn rotation_authenticated(&self, owner: u64) -> bool {
        self.rotation_connections.lock().is_ok_and(|connections| {
            connections
                .get(&owner)
                .and_then(std::sync::Weak::upgrade)
                .is_some_and(|session| {
                    matches!(session.lifetime.state.load(Ordering::Acquire), 1 | 3)
                })
        })
    }

    pub(super) fn close_rotation_ingress(&self, ingress: SocketAddr) {
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions
                .retain(|_, session| session.rotation_peer.is_none() || session.ingress != ingress);
        }
    }
}

#[cfg(test)]
#[path = "server_rotation_tests.rs"]
mod tests;
