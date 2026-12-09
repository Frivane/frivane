//! Only TLS ALPN/SNI and public QUIC limits are configured; handshake bytes
//! remain Apple's. Verification is synchronous, Rust-owned and fail closed.
use super::{
    ffi::{self, Object, Raw},
    offered,
    stream::Shared,
    verify, Protocol,
};
use block2::RcBlock;
use dispatch2::{DispatchObject, DispatchQueue};
use std::{
    ffi::CString,
    io,
    sync::{Arc, Mutex},
};
use tokio_rustls::rustls::{client::danger::ServerCertVerifier, pki_types::ServerName};

pub(super) fn parameters(
    verifier: Arc<dyn ServerCertVerifier>,
    shared: Arc<Mutex<Shared>>,
    name: &ServerName<'static>,
    protocol: Protocol,
    queue: &DispatchQueue,
) -> io::Result<Object> {
    let verify = verification(verifier, shared, name.clone());
    let name = name.clone();
    let queue = queue.retain();
    let configure = RcBlock::new(move |options: Raw| {
        // SAFETY: NW lends this protocol options object during configuration.
        unsafe {
            let sec = if protocol == Protocol::Tls {
                ffi::nw_tls_copy_sec_protocol_options(options)
            } else {
                tune_quic(options);
                ffi::nw_quic_copy_sec_protocol_options(options)
            };
            let Ok(sec) = Object::security_owned(sec) else {
                return;
            };
            if let ServerName::DnsName(dns) = &name {
                if let Ok(dns) = CString::new(dns.as_ref()) {
                    ffi::sec_protocol_options_set_tls_server_name(sec.raw(), dns.as_ptr());
                }
            }
            for alpn in offered(protocol) {
                let alpn = CString::new(*alpn).expect("fixed ALPN without NUL");
                ffi::sec_protocol_options_add_tls_application_protocol(sec.raw(), alpn.as_ptr());
            }
            ffi::sec_protocol_options_set_verify_block(sec.raw(), &verify, &queue);
        }
    });
    let tcp = RcBlock::new(|_: Raw| {});
    // SAFETY: each block owns its captured values; NW retains/copies any
    // block it keeps beyond this call. No borrowed stack value escapes.
    let parameters = unsafe {
        Object::owned(if protocol == Protocol::Tls {
            ffi::nw_parameters_create_secure_tcp(&configure, &tcp)
        } else {
            ffi::nw_parameters_create_quic(&configure)
        })?
    };
    drop(configure);
    Ok(parameters)
}

fn verification(
    verifier: Arc<dyn ServerCertVerifier>,
    shared: Arc<Mutex<Shared>>,
    name: ServerName<'static>,
) -> block2::RcBlock<super::ffi::VerifyFn> {
    let verify_shared = shared;
    let verify_name = name;
    RcBlock::new(
        move |_: Raw, trust: Raw, complete: *mut block2::Block<dyn Fn(objc2::runtime::Bool)>| {
            let accepted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                // SAFETY: Security lends trust during this synchronous callback.
                unsafe { verify::accepted(trust, &verify_name, verifier.as_ref()) }
            }))
            .unwrap_or(false);
            verify_shared
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .certificate_result(accepted);
            // SAFETY: Security supplies a live completion, called exactly once.
            if let Some(complete) = unsafe { complete.as_ref() } {
                complete.call((objc2::runtime::Bool::new(accepted),));
            }
        },
    )
}

/// URLSession's measured public QUIC limits. The private tail and its rotation
/// are left to Network.framework; they are not implemented or qualified here.
unsafe fn tune_quic(options: Raw) {
    ffi::nw_quic_set_idle_timeout(options, 0);
    ffi::nw_quic_set_initial_max_streams_bidirectional(options, 0);
    ffi::nw_quic_set_initial_max_streams_unidirectional(options, 8);
    ffi::nw_quic_set_initial_max_data(options, 16_777_216);
    ffi::nw_quic_set_initial_max_stream_data_bidirectional_local(options, 2_097_152);
    ffi::nw_quic_set_initial_max_stream_data_bidirectional_remote(options, 2_097_152);
    ffi::nw_quic_set_initial_max_stream_data_unidirectional(options, 2_097_152);
}
