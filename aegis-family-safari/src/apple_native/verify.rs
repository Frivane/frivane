//! Certificate decision of the verify block.
//!
//! `sec_protocol_options_set_verify_block` hands the bridge the chain; the
//! chain is checked by the client's own WebPKI verifier against the
//! session's explicit roots (never the system trust store), and here
//! against optional SPKI pins. `complete(bool)` must be called exactly once;
//! [`VerifyOnce`] enforces that and answers "no" when the decision is lost.

/// SHA-256 of a SubjectPublicKeyInfo, as the bridge computes it.
pub type SpkiDigest = [u8; 32];

/// The pin rule: no pins = WebPKI alone decides; otherwise some certificate
/// of the chain must carry a pinned key. An empty chain is always refused.
pub fn pins_match(chain_spki: &[SpkiDigest], pins: &[SpkiDigest]) -> bool {
    if chain_spki.is_empty() {
        return false;
    }
    pins.is_empty() || chain_spki.iter().any(|c| pins.iter().any(|p| eq_ct(c, p)))
}

/// Constant-time equality of two digests.
fn eq_ct(a: &SpkiDigest, b: &SpkiDigest) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The final answer: WebPKI result and pins together.
pub fn decide(webpki_ok: bool, chain_spki: &[SpkiDigest], pins: &[SpkiDigest]) -> bool {
    webpki_ok && pins_match(chain_spki, pins)
}

/// One-shot `complete` guard. Dropping it without an answer records "no".
#[derive(Debug, Default)]
pub struct VerifyOnce {
    answer: Option<bool>,
}

impl VerifyOnce {
    /// Record the answer; returns it only the first time (the value to pass
    /// to `complete`), `None` for every later call.
    pub fn answer(&mut self, accepted: bool) -> Option<bool> {
        if self.answer.is_some() {
            return None;
        }
        self.answer = Some(accepted);
        Some(accepted)
    }

    /// What the state machine sees at `ready`: accepted only if answered yes.
    pub fn accepted(&self) -> bool {
        self.answer == Some(true)
    }

    /// The block is being dropped: if nothing was answered yet, the answer
    /// is "no" (returned so the bridge can still call `complete(false)`).
    pub fn abandon(&mut self) -> Option<bool> {
        self.answer(false)
    }
}
