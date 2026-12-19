//! Shared Android and Windows TCP admission under pressure.
use super::{tcp, Duration, HashMap, SocketHandle, SocketSet, TcpFlow};
use tokio::time::Instant;

const IDLE_FLOOR: Duration = Duration::from_secs(300);

/// smoltcp clears the tuple only after dispatching the RST. Count these
/// sockets against the listener budget even if the output queue fills.
#[derive(Default)]
pub(super) struct Resets(Vec<SocketHandle>);

impl Resets {
    pub(super) fn len(&self) -> usize {
        self.0.len()
    }

    pub(super) fn abort(&mut self, sockets: &mut SocketSet, handle: SocketHandle) {
        sockets.get_mut::<tcp::Socket>(handle).abort();
        self.0.push(handle);
    }

    pub(super) fn reap(&mut self, sockets: &mut SocketSet) {
        self.0.retain(|&handle| {
            if sockets
                .get::<tcp::Socket>(handle)
                .local_endpoint()
                .is_some()
            {
                return true;
            }
            sockets.remove(handle);
            false
        });
    }

    pub(super) fn evict_idle(
        &mut self,
        sockets: &mut SocketSet,
        flows: &mut HashMap<SocketHandle, TcpFlow>,
    ) -> bool {
        let now = Instant::now();
        let oldest = flows
            .values()
            .filter(|flow| now.duration_since(flow.last_active) > IDLE_FLOOR)
            .filter(|flow| {
                let socket = sockets.get::<tcp::Socket>(flow.handle);
                // Promotion precedes the pump. Protect payload arriving this pass.
                socket.state() == tcp::State::Established
                    && socket.recv_queue() == 0
                    && !matches!(flow.bridge.peek(&mut [0]), Ok(1))
            })
            .min_by_key(|flow| flow.last_active)
            .map(|flow| flow.handle);
        let Some(handle) = oldest else {
            return false;
        };
        // A bridge EOF alone can leave a half-open relay draining.
        let flow = flows.remove(&handle).unwrap();
        flow.relay.abort();
        self.abort(sockets, handle);
        true
    }
}
