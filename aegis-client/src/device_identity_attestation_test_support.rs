//! Test-only interception at the real product call site, isolated per thread.
use super::*;
use std::cell::RefCell;

type Callback = Box<dyn FnMut(&Store, &SavedResponse)>;
thread_local! { static CALLBACK: RefCell<Option<Callback>> = const { RefCell::new(None) }; }

pub(in crate::device_identity::store::online) struct Capture;

pub(in crate::device_identity::store::online) fn capture(
    callback: impl FnMut(&Store, &SavedResponse) + 'static,
) -> Capture {
    CALLBACK.with(|slot| assert!(slot.borrow_mut().replace(Box::new(callback)).is_none()));
    Capture
}

impl Drop for Capture {
    fn drop(&mut self) {
        CALLBACK.with(|slot| {
            slot.borrow_mut().take();
        });
    }
}

pub(super) fn dispatch(store: &Store, response: &SavedResponse) -> bool {
    CALLBACK.with(|slot| {
        let mut slot = slot.borrow_mut();
        if let Some(callback) = slot.as_mut() {
            callback(store, response);
            true
        } else {
            false
        }
    })
}

pub(super) fn config(predecessor: &str, successor: &str) -> Config {
    let time = transport::now().unwrap();
    Config {
        schema: "aegis_qualification_completion_config_v0".into(),
        channel_fd: 3,
        peer_pid: unsafe { libc::getpid() },
        peer_uid: unsafe { libc::geteuid() },
        peer_gid: unsafe { libc::getegid() },
        plan_sha256: "11".repeat(32),
        attempt_nonce: "22".repeat(32),
        challenge: "33".repeat(32),
        predecessor_profile_sha256: predecessor.into(),
        successor_profile_sha256: successor.into(),
        not_before_unix_secs: time.saturating_sub(1),
        not_after_unix_secs: time + 3600 - 1,
    }
}

pub(in crate::device_identity::store::online) fn public_frame(
    store: &Store,
    response: &SavedResponse,
) -> Vec<u8> {
    let statement = response.profile_transition.as_ref().unwrap();
    snapshot(
        store,
        response,
        &config(
            &statement.predecessor_profile_sha256,
            &statement.successor_profile_sha256,
        ),
        1,
    )
    .unwrap()
}
