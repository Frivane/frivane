//! Owned storage for the [`SessionState`] shared by the BoringSSL callbacks
//! and the quinn `Session`, with one point that issues `&mut SessionState`.
//!
//! # Why not `Box<SessionState>` and `Box::as_mut` (audit finding 57)
//!
//! The replaced design kept a `Box<SessionState>` in the session and stored a
//! raw pointer derived from `Box::as_mut` in the `SSL` ex_data. Every later
//! owner-side `&mut *box` (for example in `write_handshake`), and every move of
//! the box, is a write or retag through the box's own unique tag. Stacked
//! Borrows then pops the stored pointer's tag and Tree Borrows disables it, so
//! the next callback wrote through an invalidated pointer. That is undefined
//! behaviour even though no current compiler output was observed to break.
//!
//! # Contract
//!
//! - **Ownership.** [`OwnedState::new`] moves the state into a heap allocation
//!   and gives up the `Box` at once with `Box::into_raw`. The owning `NonNull`
//!   is the only owner. No `Box` or `&mut` to the allocation exists outside an
//!   entry, so moving the owner never retags the allocation. `Drop` rebuilds
//!   the `Box` exactly once.
//! - **Alias.** [`OwnedState::alias`] returns a copy of that same pointer for C
//!   storage. Owner and alias carry identical provenance.
//! - **Uniqueness.** `&mut SessionState` is created only in the private `enter`,
//!   lives only for the closure it is passed to, and only if no other entry is
//!   live. A nested entry, through the owner or an alias, gets `None`; it is
//!   never given a second reference.
//! - **Lifetime.** An alias is valid from [`OwnedState::new`] until the owner is
//!   dropped. Whoever stores an alias must stop using it first. `Ssl` does this
//!   by calling `SSL_free` before it drops its `OwnedState`.
//! - **Threads.** `OwnedState` is `Send`, because moving it moves a
//!   `SessionState`, which is `Send`. It is not `Sync`. Entries are serialized
//!   by whoever holds the owner: `Ssl` sits behind `BoringSession`'s mutex, and
//!   aliases are entered only by callbacks running inside an SSL call made by
//!   that holder, on its thread.

use std::cell::{Cell, UnsafeCell};
use std::ffi::c_void;
use std::marker::PhantomData;
use std::ptr::NonNull;

use crate::session::state::SessionState;

/// The heap allocation shared with C. Every byte written after construction
/// lives inside a `Cell` or `UnsafeCell`, so a shared `&StateCell` never claims
/// that memory another entry may be writing is immutable.
struct StateCell {
    /// Set while one `&mut SessionState` issued by [`enter`] is live.
    entered: Cell<bool>,
    state: UnsafeCell<SessionState>,
}

/// The sole owner of a [`SessionState`] whose alias is stored in C.
pub(crate) struct OwnedState {
    cell: NonNull<StateCell>,
    /// Logically owns a `StateCell`, for drop check and auto traits.
    _owns: PhantomData<StateCell>,
}

// SAFETY: `OwnedState` exclusively owns its allocation. Sending it moves a
// `SessionState` (asserted `Send` below) and a `Cell<bool>` that no other
// thread can reach: the module contract only allows an alias to be entered by
// the thread that currently holds the owner. It is deliberately not `Sync`.
unsafe impl Send for OwnedState {}

const _: () = {
    const fn assert_send<T: Send>() {}
    assert_send::<SessionState>();
};

impl OwnedState {
    pub(crate) fn new(state: SessionState) -> Self {
        let raw = Box::into_raw(Box::new(StateCell {
            entered: Cell::new(false),
            state: UnsafeCell::new(state),
        }));
        // SAFETY: `Box::into_raw` never returns null.
        let cell = unsafe { NonNull::new_unchecked(raw) };
        Self {
            cell,
            _owns: PhantomData,
        }
    }

    /// The pointer to store in C. It is the owner's own pointer, with the same
    /// provenance, and it is valid until `self` is dropped.
    pub(crate) fn alias(&self) -> *mut c_void {
        self.cell.as_ptr().cast()
    }

    /// Owner-side exclusive access for the duration of `f`.
    ///
    /// Returns `None` only if an entry is already live. `&mut self` rules that
    /// out for owner entries; an alias entry can only be live inside an SSL
    /// call, which the owner's holder cannot be making at the same time.
    pub(crate) fn enter<R>(&mut self, f: impl FnOnce(&mut SessionState) -> R) -> Option<R> {
        // SAFETY: the allocation is live while `self` is, and `&mut self`
        // means this thread holds the owner.
        unsafe { enter(self.cell, f) }
    }
}

impl Drop for OwnedState {
    fn drop(&mut self) {
        // SAFETY: `cell` came from `Box::into_raw` in `new` and is released only
        // here. `&mut self` means no owner entry is live, and the module
        // contract requires every stored alias to be retired before this drop.
        let cell = unsafe { Box::from_raw(self.cell.as_ptr()) };
        debug_assert!(!cell.entered.get(), "session state dropped while entered");
        drop(cell);
    }
}

/// Exclusive access, for the duration of `f`, to the state behind an alias.
///
/// Returns `None` for a null alias or when an entry is already live, so a
/// re-entrant callback fails instead of aliasing.
///
/// # Safety
/// `alias` must be null or a value returned by [`OwnedState::alias`] whose
/// owner has not been dropped. The call must come from the thread that
/// currently holds that owner, in practice a BoringSSL callback running inside
/// an SSL call made through the owning `Ssl`.
pub(crate) unsafe fn enter_alias<R>(
    alias: *mut c_void,
    f: impl FnOnce(&mut SessionState) -> R,
) -> Option<R> {
    let cell = NonNull::new(alias.cast::<StateCell>())?;
    // SAFETY: forwarded from this function's contract.
    unsafe { enter(cell, f) }
}

/// The single point that issues `&mut SessionState`.
///
/// # Safety
/// `cell` must point to a live `StateCell` created by [`OwnedState::new`], and
/// the call must come from the thread that holds its owner.
unsafe fn enter<R>(cell: NonNull<StateCell>, f: impl FnOnce(&mut SessionState) -> R) -> Option<R> {
    // SAFETY: the cell is live per the caller. A shared reference is sound even
    // while an outer entry holds `&mut SessionState`: everything mutable is in
    // `Cell`/`UnsafeCell`, and this frame reads only `entered` until the flag
    // shows that no entry is live.
    let cell = unsafe { cell.as_ref() };
    if cell.entered.get() {
        return None;
    }
    cell.entered.set(true);
    let _exit = Exit(&cell.entered);
    // SAFETY: `entered` was clear, so no other `&mut SessionState` exists. It
    // stays set until `_exit` drops after `f` returns or unwinds, so no other
    // one can be created while this one lives, and `f`'s higher-ranked
    // signature keeps the reference from escaping.
    let state = unsafe { &mut *cell.state.get() };
    Some(f(state))
}

/// Clears the entry flag when an entry ends, including by unwinding.
struct Exit<'a>(&'a Cell<bool>);

impl Drop for Exit<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

#[cfg(test)]
mod tests {
    //! Callback-independent provenance regressions for finding 57. They need no
    //! BoringSSL and are written to run under Miri as well as natively; see the
    //! change log for the Miri commands.

    use std::sync::Arc;

    use super::*;
    use crate::level::Level;
    use crate::verify::PeerVerifier;

    /// A raw alias that a test may hand to the thread the owner moves to.
    struct SendAlias(*mut c_void);

    // SAFETY: the alias is only entered by the thread that holds the owner.
    unsafe impl Send for SendAlias {}

    impl SendAlias {
        fn get(self) -> *mut c_void {
            self.0
        }
    }

    fn push(alias: *mut c_void, bytes: &[u8]) -> Option<()> {
        // SAFETY: every caller keeps the owner alive on the calling thread.
        unsafe {
            enter_alias(alias, |state| {
                state.add_handshake_data(Level::Initial, bytes)
            })
        }
    }

    #[test]
    fn owner_and_alias_entries_interleave_across_moves() {
        let mut owner = OwnedState::new(SessionState::new());
        let alias = owner.alias();

        assert_eq!(push(alias, b"a"), Some(()));
        owner
            .enter(|state| state.add_handshake_data(Level::Initial, b"b"))
            .unwrap();

        // Moves of the owner must not invalidate the stored alias.
        let boxed = Box::new(owner);
        assert_eq!(push(alias, b"c"), Some(()));
        let mut moved = vec![*boxed];
        let owner = moved.pop().unwrap();

        let sent = SendAlias(alias);
        let mut owner = std::thread::spawn(move || {
            let mut owner = owner;
            let alias = sent.get();
            assert_eq!(push(alias, b"d"), Some(()));
            owner
                .enter(|state| state.add_handshake_data(Level::Initial, b"e"))
                .unwrap();
            owner
        })
        .join()
        .unwrap();
        assert_eq!(push(alias, b"f"), Some(()));

        let mut out = Vec::new();
        owner.enter(|state| state.take_handshake_data(&mut out));
        assert_eq!(out, b"abcdef");
        let mut again = Vec::new();
        owner.enter(|state| state.take_handshake_data(&mut again));
        assert!(again.is_empty(), "a repeated take finds nothing new");
    }

    #[test]
    fn nested_entries_are_refused_and_released() {
        let mut owner = OwnedState::new(SessionState::new());
        let alias = owner.alias();

        let nested = owner.enter(|outer| {
            outer.set_alert(1);
            // SAFETY: the owner is alive on this thread; the entry must fail.
            let inner = unsafe { enter_alias(alias, |state| state.set_alert(2)) };
            outer.set_alert(3);
            inner
        });
        assert_eq!(nested, Some(None));

        // SAFETY: the owner is alive on this thread, for the outer entry and
        // for the inner one, which must fail too.
        let nested = unsafe {
            enter_alias(alias, |outer| {
                let inner = enter_alias(alias, |state| state.alert);
                outer.set_alert(4);
                inner
            })
        };
        assert_eq!(nested, Some(None));
        assert_eq!(owner.enter(|state| state.alert), Some(Some(4)));
    }

    #[test]
    fn an_unwinding_entry_releases_the_state() {
        let mut owner = OwnedState::new(SessionState::new());
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _: Option<()> = owner.enter(|_| panic!("entry unwinds"));
        }));
        assert!(unwound.is_err());
        assert_eq!(owner.enter(|state| state.alert), Some(None));
    }

    #[test]
    fn a_null_alias_has_no_state() {
        // SAFETY: a null alias is explicitly allowed.
        assert_eq!(
            unsafe { enter_alias(std::ptr::null_mut(), |state| state.alert) },
            None
        );
    }

    struct Refuse;

    impl PeerVerifier for Refuse {
        fn verify(&self, _chain: &[&[u8]], _server_name: &str) -> Result<(), u8> {
            Err(42)
        }
    }

    #[test]
    fn dropping_the_owner_releases_the_state_once() {
        let verifier: Arc<dyn PeerVerifier> = Arc::new(Refuse);
        let mut state = SessionState::new();
        state.peer_verifier = Some((verifier.clone(), "probe.invalid".to_string()));
        let owner = OwnedState::new(state);
        assert_eq!(Arc::strong_count(&verifier), 2);
        drop(owner);
        assert_eq!(Arc::strong_count(&verifier), 1);
    }

    /// The replaced design, kept as a Miri-only reproduction of finding 57: an
    /// alias derived from `Box::as_mut`, an owner-side `&mut` through the box
    /// (as `write_handshake` took it), then the alias again (the next
    /// callback). Miri is expected to report undefined behaviour at the last
    /// write under both Stacked and Tree Borrows. It is ignored and never built
    /// natively: it is evidence, not a gate.
    #[cfg(miri)]
    #[test]
    #[ignore = "finding 57 reproduction: Miri is expected to report undefined behaviour"]
    fn legacy_box_as_mut_alias_is_invalidated() {
        let mut owner = Box::new(SessionState::new());
        let alias: *mut SessionState = owner.as_mut();
        // SAFETY: none; this deliberately repeats the replaced pattern.
        unsafe { (*alias).set_alert(1) };
        owner.set_alert(2);
        // SAFETY: none; Miri should stop here.
        unsafe { (*alias).set_alert(3) };
        assert_eq!(owner.alert, Some(3));
    }
}
