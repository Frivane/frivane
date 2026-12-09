//! Tests of the vendored AWS-LC family patches (`third_party/aws-lc-sys/
//! AEGIS-PATCH.md`: AEGIS-PATCH-5 and the Firefox sections of the cumulative
//! AEGIS-PATCH-1, -2, -6 and -7). Each patch is opt-in per connection. These
//! tests drive raw AWS-LC clients over memory BIOs, with an AWS-LC server
//! where a handshake must complete; no socket is opened.
//!
//! Two questions per patch:
//!
//! - inert: without the setter, and after the setter's removal form, the
//!   ClientHello is the upstream one (`inert`). The production Chrome 157
//!   hello against the literal captures is pinned separately by
//!   `chrome_outer_tls::tests::first_flight_is_the_chrome_157_capture_byte_for_byte`
//!   and the other Chrome tests named in the patch document;
//! - opt-in: the setter produces the Firefox wire form and refuses invalid
//!   arguments without changing the connection (`setters`, `key_shares`).

mod delegated_credential;
mod ech_order;
mod hello;
mod inert;
mod key_share_counts;
mod key_shares;
mod setters;
