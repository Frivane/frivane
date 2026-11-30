//! Supported-groups (key share) configuration for the Chrome-like QUIC
//! ClientHello.
//!
//! Kept identical to the measured Chrome-stable TCP profile
//! (`aegis-client/src/relay/tls_backend/aws_lc.rs`) so both transports present
//! the same group list — a mismatch between our TCP and QUIC handshakes would
//! itself be a fingerprint.

use std::ffi::CString;
use std::ptr::NonNull;

use crate::Error;

/// # Safety
/// `ctx` must be a valid `SSL_CTX*`.
pub unsafe fn configure(
    ctx: NonNull<aws_lc_sys::SSL_CTX>,
    profile: &aegis_chrome_profile::ChromeProfile,
) -> Result<(), Error> {
    let groups = CString::new(profile.quic.groups_string()).expect("group list has no NUL");
    if aws_lc_sys::SSL_CTX_set1_groups_list(ctx.as_ptr(), groups.as_ptr()) != 1 {
        return Err(Error::Ssl("set Chrome supported groups"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn post_quantum_group_is_first() {
        assert_eq!(
            aegis_chrome_profile::chrome_stable()
                .quic
                .groups
                .first()
                .map(String::as_str),
            Some("X25519MLKEM768")
        );
    }

    #[test]
    fn quic_groups_match_the_chrome_capture() {
        // Independent Chrome QUIC capture, 2026-11-06.
        const CAPTURED: [&str; 4] = ["X25519MLKEM768", "X25519", "P-256", "P-384"];
        let groups = &aegis_chrome_profile::chrome_stable().quic.groups;
        assert_eq!(
            groups.iter().map(String::as_str).collect::<Vec<_>>(),
            CAPTURED
        );
    }
}
