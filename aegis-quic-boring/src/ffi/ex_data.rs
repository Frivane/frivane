//! Attaching the session state to a BoringSSL `SSL` object.
//!
//! The `SSL_QUIC_METHOD` and certificate callbacks receive only the `SSL*`, so
//! the state has to travel with it. One process-wide ex_data index carries the
//! alias of the [`OwnedState`] that the [`Ssl`](super::ssl::Ssl) wrapper owns.
//! The index is not an owner: `Ssl` frees the `SSL`, and with it the stored
//! alias, before it drops the state. [`with_state`] is the callbacks' only way
//! to the state; see `session::state_cell` for the full contract.

use std::os::raw::c_int;
use std::ptr;
use std::sync::OnceLock;

use crate::session::state::SessionState;
use crate::session::state_cell::{enter_alias, OwnedState};

static INDEX: OnceLock<c_int> = OnceLock::new();

/// The process-wide ex_data index used to attach [`SessionState`] to an `SSL`.
pub fn index() -> c_int {
    *INDEX.get_or_init(|| unsafe {
        aws_lc_sys::SSL_get_ex_new_index(0, ptr::null_mut(), ptr::null_mut(), None, None)
    })
}

/// Store `state`'s alias on `ssl`.
///
/// # Safety
/// `ssl` must be a valid `SSL*`, and the caller must free `ssl` before it drops
/// `state`, so that no callback can reach a released state.
pub(crate) unsafe fn attach(ssl: *mut aws_lc_sys::SSL, state: &OwnedState) -> bool {
    aws_lc_sys::SSL_set_ex_data(ssl, index(), state.alias()) == 1
}

/// Run `f` with exclusive access to the state attached to `ssl`.
///
/// The reference cannot outlive `f`. Returns `None` when no state is attached
/// or the state is already entered (a re-entrant callback); callers then fail
/// the handshake instead of aliasing.
///
/// # Safety
/// `ssl` must be a valid `SSL*` whose state, if any, was attached by
/// [`attach`] and is still owned. The call must come from a BoringSSL callback
/// running inside an SSL call made by the thread that holds the owning `Ssl`
/// (`BoringSession` makes every such call under its mutex).
pub(crate) unsafe fn with_state<R>(
    ssl: *mut aws_lc_sys::SSL,
    f: impl FnOnce(&mut SessionState) -> R,
) -> Option<R> {
    enter_alias(aws_lc_sys::SSL_get_ex_data(ssl, index()), f)
}
