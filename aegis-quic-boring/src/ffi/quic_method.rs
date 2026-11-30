//! The `SSL_QUIC_METHOD` hooks (BoringSSL `ssl.h`).
//!
//! BoringSSL calls these synchronously from inside `SSL_do_handshake`; each one
//! reaches the [`SessionState`] through [`ex_data::with_state`] and records
//! what happened. All five return 1 on success and 0 to fail the handshake,
//! including when the state is missing or already entered.
//!
//! [`SessionState`]: crate::session::state::SessionState

use std::os::raw::c_int;
use std::slice;

use crate::crypto::suite::Suite;
use crate::ffi::ex_data;
use crate::level::Level;

/// Resolve the negotiated suite from a `SSL_CIPHER*`.
unsafe fn suite_of(cipher: *const aws_lc_sys::SSL_CIPHER) -> Option<Suite> {
    if cipher.is_null() {
        return None;
    }
    Suite::from_protocol_id(aws_lc_sys::SSL_CIPHER_get_protocol_id(cipher))
}

unsafe extern "C" fn set_read_secret(
    ssl: *mut aws_lc_sys::SSL,
    level: aws_lc_sys::ssl_encryption_level_t,
    cipher: *const aws_lc_sys::SSL_CIPHER,
    secret: *const u8,
    secret_len: usize,
) -> c_int {
    let (Some(level), Some(suite)) = (Level::from_native(level), suite_of(cipher)) else {
        return 0;
    };
    // SAFETY: BoringSSL calls this hook on a live `ssl` from inside an SSL call
    // made by the holder of the owning `Ssl`; `secret` is valid for the call.
    status(ex_data::with_state(ssl, |state| {
        state.set_read_secret(level, suite, slice::from_raw_parts(secret, secret_len))
    }))
}

unsafe extern "C" fn set_write_secret(
    ssl: *mut aws_lc_sys::SSL,
    level: aws_lc_sys::ssl_encryption_level_t,
    cipher: *const aws_lc_sys::SSL_CIPHER,
    secret: *const u8,
    secret_len: usize,
) -> c_int {
    let (Some(level), Some(suite)) = (Level::from_native(level), suite_of(cipher)) else {
        return 0;
    };
    // SAFETY: as in `set_read_secret`.
    status(ex_data::with_state(ssl, |state| {
        state.set_write_secret(level, suite, slice::from_raw_parts(secret, secret_len))
    }))
}

unsafe extern "C" fn add_handshake_data(
    ssl: *mut aws_lc_sys::SSL,
    level: aws_lc_sys::ssl_encryption_level_t,
    data: *const u8,
    len: usize,
) -> c_int {
    let Some(level) = Level::from_native(level) else {
        return 0;
    };
    // SAFETY: as in `set_read_secret`; `data` is valid for the call.
    status(ex_data::with_state(ssl, |state| {
        state.add_handshake_data(level, slice::from_raw_parts(data, len))
    }))
}

/// QUIC packetises on its own schedule, so there is nothing to flush here —
/// quinn pulls the buffered bytes out via `Session::write_handshake`.
unsafe extern "C" fn flush_flight(_ssl: *mut aws_lc_sys::SSL) -> c_int {
    1
}

unsafe extern "C" fn send_alert(
    ssl: *mut aws_lc_sys::SSL,
    _level: aws_lc_sys::ssl_encryption_level_t,
    alert: u8,
) -> c_int {
    // SAFETY: as in `set_read_secret`.
    status(ex_data::with_state(ssl, |state| state.set_alert(alert)))
}

/// The hooks' return convention: 1 if the state was reached and updated.
fn status(entered: Option<()>) -> c_int {
    c_int::from(entered.is_some())
}

/// The hook table handed to `SSL_set_quic_method`. Must outlive every `SSL`
/// that references it — being `'static` satisfies that.
pub static QUIC_METHOD: aws_lc_sys::SSL_QUIC_METHOD = aws_lc_sys::SSL_QUIC_METHOD {
    set_read_secret: Some(set_read_secret),
    set_write_secret: Some(set_write_secret),
    add_handshake_data: Some(add_handshake_data),
    flush_flight: Some(flush_flight),
    send_alert: Some(send_alert),
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ctx::{SslCtx, Trust};
    use crate::ffi::ssl::Ssl;
    use crate::session::state::SessionState;

    const TLS_AES_128_GCM_SHA256: u16 = 0x1301;

    fn ctx() -> SslCtx {
        SslCtx::new_chrome(&[b"h3"], &Trust::System).expect("build Chrome QUIC context")
    }

    fn add(ssl: *mut aws_lc_sys::SSL, level: Level, data: &[u8]) -> c_int {
        let hook = QUIC_METHOD.add_handshake_data.expect("hook");
        // SAFETY: tests pass a live SSL whose owner they hold on this thread.
        unsafe { hook(ssl, level.as_native(), data.as_ptr(), data.len()) }
    }

    /// Finding 57: a callback that fires while the owner holds the session
    /// state must not be handed a second `&mut SessionState`.
    #[test]
    fn callback_entry_is_refused_while_the_owner_holds_the_state() {
        let ctx = ctx();
        let mut ssl =
            Ssl::new_client(&ctx, SessionState::new(), None, ctx.profile()).expect("create SSL");
        let raw = ssl.as_ptr();
        let nested = ssl.with_state(|owner| {
            owner.set_alert(1);
            let nested = add(raw, Level::Initial, b"x");
            owner.set_alert(2);
            nested
        });
        assert_eq!(
            nested, 0,
            "a callback received a second &mut SessionState while the owner held one"
        );
        // The refused callback changed nothing.
        assert_eq!(
            ssl.with_state(|state| (state.alert, state.has_pending_data())),
            (Some(2), false)
        );
        // Once the owner entry has ended, the same callback is served again.
        assert_eq!(add(raw, Level::Initial, b"y"), 1);
        assert!(ssl.with_state(|state| state.has_pending_data()));
    }

    /// A callback that re-enters while another callback holds the state is
    /// refused the same way.
    #[test]
    fn callback_entry_is_refused_inside_another_callback() {
        let ctx = ctx();
        let ssl =
            Ssl::new_client(&ctx, SessionState::new(), None, ctx.profile()).expect("create SSL");
        let raw = ssl.as_ptr();
        // SAFETY: `raw` is live and its owner is held by this thread.
        let nested = unsafe {
            ex_data::with_state(raw, |outer| {
                let nested = add(raw, Level::Initial, b"x");
                outer.set_alert(9);
                nested
            })
        };
        assert_eq!(nested, Some(0));
        assert_eq!(add(raw, Level::Initial, b"y"), 1);
    }

    /// Two callbacks in a row, owner takes between them, then secrets and an
    /// alert: every path reaches the one state, in order.
    #[test]
    fn double_callbacks_and_repeated_owner_takes_share_one_state() {
        let ctx = ctx();
        let mut ssl =
            Ssl::new_client(&ctx, SessionState::new(), None, ctx.profile()).expect("create SSL");
        let raw = ssl.as_ptr();

        assert_eq!(add(raw, Level::Initial, b"one"), 1);
        assert_eq!(add(raw, Level::Initial, b"two"), 1);
        let mut out = Vec::new();
        ssl.with_state(|state| state.take_handshake_data(&mut out));
        assert_eq!(out, b"onetwo");
        assert_eq!(add(raw, Level::Initial, b"three"), 1);
        let mut out = Vec::new();
        ssl.with_state(|state| state.take_handshake_data(&mut out));
        assert_eq!(out, b"three");

        // SAFETY: the value names a static cipher table entry.
        let cipher = unsafe { aws_lc_sys::SSL_get_cipher_by_value(TLS_AES_128_GCM_SHA256) };
        assert!(!cipher.is_null());
        let secret = [7u8; 32];
        let read = QUIC_METHOD.set_read_secret.expect("hook");
        let write = QUIC_METHOD.set_write_secret.expect("hook");
        let handshake = Level::Handshake.as_native();
        // SAFETY: live SSL held by this thread; `secret` outlives the calls.
        unsafe {
            assert_eq!(
                write(raw, handshake, cipher, secret.as_ptr(), secret.len()),
                1
            );
            assert_eq!(
                read(raw, handshake, cipher, secret.as_ptr(), secret.len()),
                1
            );
        }
        assert!(ssl.with_state(|state| state.take_next_keys()).is_some());
        assert!(ssl.with_state(|state| state.take_next_keys()).is_none());

        let alert = QUIC_METHOD.send_alert.expect("hook");
        // SAFETY: as above.
        assert_eq!(unsafe { alert(raw, handshake, 40) }, 1);
        assert_eq!(ssl.with_state(|state| state.alert), Some(40));
    }

    /// The state follows its `Ssl` to another thread and back.
    #[test]
    fn the_state_follows_its_ssl_across_threads() {
        let ctx = ctx();
        let ssl =
            Ssl::new_client(&ctx, SessionState::new(), None, ctx.profile()).expect("create SSL");
        assert_eq!(add(ssl.as_ptr(), Level::Initial, b"a"), 1);
        let mut ssl = std::thread::spawn(move || {
            let mut ssl = ssl;
            assert_eq!(add(ssl.as_ptr(), Level::Initial, b"b"), 1);
            ssl.with_state(|state| state.add_handshake_data(Level::Initial, b"c"));
            ssl
        })
        .join()
        .expect("thread");
        assert_eq!(add(ssl.as_ptr(), Level::Initial, b"d"), 1);
        let mut out = Vec::new();
        ssl.with_state(|state| state.take_handshake_data(&mut out));
        assert_eq!(out, b"abcd");
    }
}
