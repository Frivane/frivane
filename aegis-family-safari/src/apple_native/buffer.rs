//! Bounded receive buffer and send credit of one connection.
//!
//! Receive: at most one `nw_connection_receive` is outstanding, and the next
//! one is armed only while a whole chunk still fits ([`RxBuffer::wants_more`]),
//! so unread data stays in the OS stack and TCP flow control slows the peer.
//! Send: `poll_write` takes at most the free credit; credit comes back when
//! the `nw_connection_send` completion arrives.

use std::collections::VecDeque;

/// Largest single `nw_connection_receive` request.
pub const RX_CHUNK: usize = 64 * 1024;
/// Most received bytes held for the reader.
pub const RX_LIMIT: usize = 256 * 1024;
/// Most bytes handed to `nw_connection_send` and not yet completed.
pub const TX_LIMIT: usize = 256 * 1024;

/// Received bytes waiting for the reader.
#[derive(Debug, Default)]
pub struct RxBuffer {
    chunks: VecDeque<Vec<u8>>,
    held: usize,
    receive_outstanding: bool,
    finished: bool,
}

/// The stack delivered more than was asked for or than fits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Overflow;

impl RxBuffer {
    pub fn held(&self) -> usize {
        self.held
    }

    pub fn is_finished(&self) -> bool {
        self.finished && self.held == 0
    }

    /// Whether the bridge may arm the next receive now.
    pub fn wants_more(&self) -> bool {
        !self.receive_outstanding && !self.finished && self.held + RX_CHUNK <= RX_LIMIT
    }

    /// The bridge armed a receive of at most [`RX_CHUNK`].
    pub fn armed(&mut self) {
        self.receive_outstanding = true;
    }

    /// A receive completion: `data` (possibly empty) and the final flag.
    pub fn deliver(&mut self, data: &[u8], is_complete: bool) -> Result<(), Overflow> {
        if !self.receive_outstanding || data.len() > RX_CHUNK || self.held + data.len() > RX_LIMIT {
            return Err(Overflow);
        }
        self.receive_outstanding = false;
        if !data.is_empty() {
            self.held += data.len();
            self.chunks.push_back(data.to_vec());
        }
        self.finished |= is_complete;
        Ok(())
    }

    /// Copy up to `out.len()` bytes for the reader; returns the count.
    pub fn read(&mut self, out: &mut [u8]) -> usize {
        let mut copied = 0;
        while copied < out.len() {
            let Some(front) = self.chunks.front_mut() else {
                break;
            };
            let take = front.len().min(out.len() - copied);
            out[copied..copied + take].copy_from_slice(&front[..take]);
            front.drain(..take);
            if front.is_empty() {
                self.chunks.pop_front();
            }
            copied += take;
        }
        self.held -= copied;
        copied
    }
}

/// Bytes in flight to the stack.
#[derive(Debug, Default)]
pub struct TxCredit {
    in_flight: usize,
}

/// A completion returned more credit than was taken.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreditMismatch;

impl TxCredit {
    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// How many of `wanted` bytes may be sent now (0 = wait for a completion).
    pub fn take(&mut self, wanted: usize) -> usize {
        let granted = wanted.min(TX_LIMIT - self.in_flight);
        self.in_flight += granted;
        granted
    }

    /// A send completion for `sent` bytes.
    pub fn complete(&mut self, sent: usize) -> Result<(), CreditMismatch> {
        self.in_flight = self.in_flight.checked_sub(sent).ok_or(CreditMismatch)?;
        Ok(())
    }
}
