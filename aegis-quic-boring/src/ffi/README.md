# BoringSSL callback ownership

Private bindings, SSL RAII and QUIC callbacks bridge the native handshake to Rust-owned session state when boring is enabled.

### Contracts and limits

Unsafe code must retain the lifetime of ex_data/session pointers and buffers for each callback. The process-wide ex_data index is not a session owner. Do not let native callbacks outlive SSL/session custody or export borrowed pointers.

`Ssl` owns the session state through `session::state_cell::OwnedState`: one `NonNull` from `Box::into_raw`, never a `Box` or `&mut` held across calls. ex_data stores a copy of that pointer. `&mut SessionState` exists only inside `Ssl::with_state` or `ex_data::with_state`, for the closure's duration, and a nested entry gets `None` (the callback returns 0) instead of a second reference. `Ssl::drop` calls `SSL_free` before the state is dropped. `Ssl` is `Send` but not `Sync`; `BoringSession` makes every SSL call and state access under its mutex. This is the repair for audit finding 57.

### Entry points and maintenance

Read ssl.rs, ex_data.rs and quic_method.rs together with session/tls_session.rs before altering callback order or error handling.

### Local map

- [ex_data.rs](ex_data.rs)
- [mod.rs](mod.rs)
- [quic_method.rs](quic_method.rs)
- [ssl.rs](ssl.rs)
- [verify.rs](verify.rs) — `Trust::Verifier` certificate callback (verifier taken from the session state; none means refuse) and client certificate/key installation.

See the [parent guide](../README.md) for the enclosing component and runtime scope.
