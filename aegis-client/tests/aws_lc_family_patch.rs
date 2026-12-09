//! Firefox-family patches of the vendored AWS-LC (`third_party/aws-lc-sys/
//! AEGIS-PATCH.md`), driven through the raw `aws-lc-sys` API. Only built with
//! `chrome-like-tls`, the feature that links the vendored library:
//!
//! `cargo test --locked -p aegis-client --no-default-features --features
//! chrome-like-tls --test aws_lc_family_patch -- --test-threads=1`

// Linux build.rs passes `-Wl,--wrap=fork -u __wrap_fork` to every package
// target. The shared harness names `__wrap_fork`, as the neighbouring
// integration tests do (`tests/common/mod.rs`).
mod common;

#[cfg(feature = "chrome-like-tls")]
#[path = "aws_lc_family_patch/mod.rs"]
mod family;
