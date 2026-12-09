//! One completed request/reply per outer TCP connection in rotation mode.
use super::*;

impl Connection {
    pub(super) fn retire(&self) {
        if let Some(driver) = self.driver.lock().unwrap().take() {
            driver.abort();
        }
        self.pending.lock().unwrap().take();
    }

    pub(super) async fn exchange(
        &self,
        descriptor: &Descriptor,
        credential: &Credential,
        mut frame: Frame,
        limits: &Limits,
    ) -> io::Result<Reply> {
        if !limits.tcp_rotation.enabled {
            return self
                .exchange_once(descriptor, credential, frame, limits)
                .await;
        }
        frame.flags |= protocol::ROTATE;
        let (connector, address, authority) = self.redial.as_ref().ok_or_else(rejected)?;
        // Only an authenticated explicit pre-commit refusal permits one retry.
        for attempt in 0..2 {
            let copied = Frame {
                id: frame.id,
                sequence: frame.sequence,
                ack: frame.ack,
                flags: frame.flags,
                data: frame.data.clone(),
            };
            let result = if attempt == 0 && frame.flags & OPEN != 0 {
                self.exchange_once(descriptor, credential, copied, limits)
                    .await
            } else {
                let mut next = Self::open(
                    connector.clone(),
                    *address,
                    authority,
                    limits,
                    self.tasks.clone(),
                )
                .await?;
                next.fetch = self.fetch.clone();
                next.exchange_once(descriptor, credential, copied, limits)
                    .await
            };
            if attempt == 1
                || !result.as_ref().err().is_some_and(|error| {
                    crate::rotation_reply::refusal(error)
                        == Some(crate::rotation_reply::Refusal::Uncommitted)
                })
            {
                return result;
            }
            // An OPEN that was refused must also retire its original socket.
            if frame.flags & OPEN != 0 {
                self.retire();
            }
        }
        unreachable!("bounded rotation attempts return")
    }
}
