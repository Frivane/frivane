//! `SSL_PRIVATE_KEY_METHOD` for a key that never enters the process.
//!
//! BoringSSL calls `sign` on the handshake thread with the same bytes
//! `EVP_DigestSign` would hash. The private-key operation itself runs on a
//! thread named `aegis-external-sign`.
//!
//! Quinn's `Session` callbacks are synchronous and are not polled again until
//! another packet arrives, so a QUIC handshake waits on its own driver thread
//! for that result. A caller that bound a task waker (Chrome TCP TLS) gets
//! `ssl_private_key_retry` immediately; `complete` finishes the operation
//! after the waker runs. Neither path calls `SSL_CTX_set_signing_algorithm_prefs`:
//! that would change the ClientHello.

use std::collections::HashMap;
use std::ffi::c_int;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::task::Waker;

use crate::verify::{ExternalSigner, ECDSA_SECP256R1_SHA256};
use crate::Error;

const SUCCESS: c_int = 0;
const RETRY: c_int = 1;
const FAILURE: c_int = 2;
const MAX_MESSAGE: usize = 64 * 1024;

thread_local! {
    static HANDSHAKE_WAKER: std::cell::RefCell<Option<Waker>> = const { std::cell::RefCell::new(None) };
}

pub(crate) fn bind_handshake_waker(waker: Option<&Waker>) {
    HANDSHAKE_WAKER.with(|slot| *slot.borrow_mut() = waker.cloned());
}

fn handshake_waker() -> Option<Waker> {
    HANDSHAKE_WAKER.with(|slot| slot.borrow().clone())
}

enum Phase {
    Idle,
    Pending,
    Ready(Vec<u8>),
    Failed,
}

struct Slot {
    signer: Arc<dyn ExternalSigner>,
    state: Mutex<Phase>,
    cv: Condvar,
}

fn slots() -> &'static Mutex<HashMap<usize, Arc<Slot>>> {
    static SLOTS: OnceLock<Mutex<HashMap<usize, Arc<Slot>>>> = OnceLock::new();
    SLOTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lock_map() -> std::sync::MutexGuard<'static, HashMap<usize, Arc<Slot>>> {
    slots().lock().unwrap_or_else(|poison| poison.into_inner())
}

pub(crate) fn attach(ssl: *mut aws_lc_sys::SSL, signer: Arc<dyn ExternalSigner>) {
    let slot = Arc::new(Slot {
        signer,
        state: Mutex::new(Phase::Idle),
        cv: Condvar::new(),
    });
    lock_map().insert(ssl as usize, slot);
}

pub(crate) fn detach(ssl: *mut aws_lc_sys::SSL) {
    lock_map().remove(&(ssl as usize));
}

fn lookup(ssl: *mut aws_lc_sys::SSL) -> Option<Arc<Slot>> {
    lock_map().get(&(ssl as usize)).cloned()
}

/// Install the certificate chain and the static method. `signer` is checked
/// against the leaf here; the `SSL` that will call it is attached later.
///
/// # Safety
/// `ctx` must be a live context exclusively owned by the caller.
pub(crate) unsafe fn install(
    ctx: *mut aws_lc_sys::SSL_CTX,
    chain: &[Vec<u8>],
    signer: &Arc<dyn ExternalSigner>,
) -> Result<(), Error> {
    if chain.is_empty() || chain.iter().any(Vec::is_empty) {
        return Err(Error::Ssl("client certificate chain is empty"));
    }
    let point = signer
        .public_point()
        .map_err(|_| Error::Ssl("signer unavailable"))?;
    if !chain[0].windows(point.len()).any(|window| window == point) {
        return Err(Error::Ssl("signer does not match the certificate"));
    }
    let mut buffers = Vec::with_capacity(chain.len());
    for der in chain {
        let buffer = aws_lc_sys::CRYPTO_BUFFER_new(der.as_ptr(), der.len(), std::ptr::null_mut());
        if buffer.is_null() {
            break;
        }
        buffers.push(buffer);
    }
    let installed = buffers.len() == chain.len()
        && aws_lc_sys::SSL_CTX_set_chain_and_key(
            ctx,
            buffers.as_ptr(),
            buffers.len(),
            std::ptr::null_mut(),
            method_ptr(),
        ) == 1;
    for buffer in buffers {
        aws_lc_sys::CRYPTO_BUFFER_free(buffer);
    }
    if !installed {
        return Err(Error::Ssl("install client certificate"));
    }
    Ok(())
}

fn method_ptr() -> *const aws_lc_sys::SSL_PRIVATE_KEY_METHOD {
    &METHOD as *const Method as *const aws_lc_sys::SSL_PRIVATE_KEY_METHOD
}

#[repr(C)]
struct Method {
    sign: extern "C" fn(
        *mut aws_lc_sys::SSL,
        *mut u8,
        *mut usize,
        usize,
        u16,
        *const u8,
        usize,
    ) -> c_int,
    decrypt:
        extern "C" fn(*mut aws_lc_sys::SSL, *mut u8, *mut usize, usize, *const u8, usize) -> c_int,
    complete: extern "C" fn(*mut aws_lc_sys::SSL, *mut u8, *mut usize, usize) -> c_int,
}

static METHOD: Method = Method {
    sign: sign_cb,
    decrypt: decrypt_cb,
    complete: complete_cb,
};

extern "C" fn sign_cb(
    ssl: *mut aws_lc_sys::SSL,
    out: *mut u8,
    out_len: *mut usize,
    max_out: usize,
    algorithm: u16,
    input: *const u8,
    input_len: usize,
) -> c_int {
    match std::panic::catch_unwind(AssertUnwindSafe(|| {
        sign_inner(ssl, out, out_len, max_out, algorithm, input, input_len)
    })) {
        Ok(code) => code,
        Err(_) => FAILURE,
    }
}

extern "C" fn decrypt_cb(
    _ssl: *mut aws_lc_sys::SSL,
    _out: *mut u8,
    _out_len: *mut usize,
    _max_out: usize,
    _input: *const u8,
    _input_len: usize,
) -> c_int {
    FAILURE
}

extern "C" fn complete_cb(
    ssl: *mut aws_lc_sys::SSL,
    out: *mut u8,
    out_len: *mut usize,
    max_out: usize,
) -> c_int {
    match std::panic::catch_unwind(AssertUnwindSafe(|| {
        complete_inner(ssl, out, out_len, max_out)
    })) {
        Ok(code) => code,
        Err(_) => FAILURE,
    }
}

fn sign_inner(
    ssl: *mut aws_lc_sys::SSL,
    out: *mut u8,
    out_len: *mut usize,
    max_out: usize,
    algorithm: u16,
    input: *const u8,
    input_len: usize,
) -> c_int {
    if algorithm != ECDSA_SECP256R1_SHA256 || input_len > MAX_MESSAGE {
        return FAILURE;
    }
    let message = if input_len == 0 {
        Vec::new()
    } else {
        if input.is_null() {
            return FAILURE;
        }
        // SAFETY: BoringSSL passes `input_len` initialized bytes.
        unsafe { std::slice::from_raw_parts(input, input_len).to_vec() }
    };
    let Some(slot) = lookup(ssl) else {
        return FAILURE;
    };
    {
        let mut phase = slot
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if !matches!(*phase, Phase::Idle) {
            return FAILURE;
        }
        *phase = Phase::Pending;
    }
    let worker = Arc::clone(&slot);
    let waker = handshake_waker();
    let asynchronous = waker.is_some();
    let spawned = std::thread::Builder::new()
        .name("aegis-external-sign".into())
        .spawn(move || finish_sign(worker, algorithm, message, waker));
    if spawned.is_err() {
        let mut phase = slot
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        *phase = Phase::Idle;
        return FAILURE;
    }
    if asynchronous {
        return RETRY;
    }
    wait_for_signature(&slot, out, out_len, max_out)
}

fn finish_sign(slot: Arc<Slot>, algorithm: u16, message: Vec<u8>, waker: Option<Waker>) {
    let outcome =
        std::panic::catch_unwind(AssertUnwindSafe(|| slot.signer.sign(algorithm, &message)));
    let next = match outcome {
        Ok(Ok(signature)) if !signature.is_empty() => Phase::Ready(signature),
        _ => Phase::Failed,
    };
    {
        let mut phase = slot
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if matches!(*phase, Phase::Pending) {
            *phase = next;
        }
    }
    slot.cv.notify_all();
    if let Some(waker) = waker {
        waker.wake();
    }
}

fn wait_for_signature(slot: &Slot, out: *mut u8, out_len: *mut usize, max_out: usize) -> c_int {
    let mut phase = slot
        .state
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    loop {
        match &*phase {
            Phase::Pending => {
                phase = slot
                    .cv
                    .wait(phase)
                    .unwrap_or_else(|poison| poison.into_inner());
            }
            Phase::Ready(_) => {
                let Phase::Ready(signature) = std::mem::replace(&mut *phase, Phase::Idle) else {
                    return FAILURE;
                };
                drop(phase);
                return write_signature(out, out_len, max_out, &signature);
            }
            Phase::Failed => {
                *phase = Phase::Idle;
                return FAILURE;
            }
            Phase::Idle => return FAILURE,
        }
    }
}

fn complete_inner(
    ssl: *mut aws_lc_sys::SSL,
    out: *mut u8,
    out_len: *mut usize,
    max_out: usize,
) -> c_int {
    let Some(slot) = lookup(ssl) else {
        return FAILURE;
    };
    let mut phase = slot
        .state
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    match &*phase {
        Phase::Pending => RETRY,
        Phase::Ready(_) => {
            let Phase::Ready(signature) = std::mem::replace(&mut *phase, Phase::Idle) else {
                return FAILURE;
            };
            drop(phase);
            write_signature(out, out_len, max_out, &signature)
        }
        Phase::Failed => {
            *phase = Phase::Idle;
            FAILURE
        }
        Phase::Idle => FAILURE,
    }
}

fn write_signature(out: *mut u8, out_len: *mut usize, max_out: usize, signature: &[u8]) -> c_int {
    if signature.len() > max_out || out.is_null() || out_len.is_null() {
        return FAILURE;
    }
    // SAFETY: `out` has room for `signature.len()` bytes and `out_len` is writable.
    unsafe {
        std::ptr::copy_nonoverlapping(signature.as_ptr(), out, signature.len());
        *out_len = signature.len();
    }
    SUCCESS
}
