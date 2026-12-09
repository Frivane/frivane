//! Backend-private invariants, moved with the shared implementation.
use super::*;

/// Finding 15: a panic inside the AWS-LC certificate callback becomes a
/// failed decompression (0) on this thread; the process keeps running.
#[test]
fn certificate_decompression_panic_fails_the_handshake_not_the_process() {
    use std::io::Write;
    let chain = b"compressed certificate chain ".repeat(16);
    let mut compressed = Vec::new();
    {
        let mut writer = brotli::CompressorWriter::new(&mut compressed, 4096, 5, 22);
        writer.write_all(&chain).unwrap();
    }
    let decompress = |out: &mut *mut ssl::CRYPTO_BUFFER| unsafe {
        brotli_decompress(
            std::ptr::null_mut(),
            out,
            chain.len(),
            compressed.as_ptr(),
            compressed.len(),
        )
    };
    let mut out = std::ptr::null_mut();
    assert_eq!(decompress(&mut out), 1, "the real decoder still works");
    assert!(!out.is_null());
    unsafe { ssl::CRYPTO_BUFFER_free(out) };

    INJECT_CERT_DECOMPRESS_PANIC.with(|inject| inject.set(true));
    let mut out = std::ptr::null_mut();
    let refused = decompress(&mut out);
    INJECT_CERT_DECOMPRESS_PANIC.with(|inject| inject.set(false));
    assert_eq!(refused, 0);
    assert!(out.is_null());
}

/// A setup refusal after ex_data attachment must free the SSL object before
/// releasing the callback state that SSL still points to.
#[test]
fn setup_error_frees_ssl_before_ex_data_state() {
    let certified = rcgen::generate_simple_self_signed(vec!["outer.invalid".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certified.cert.der().clone()).unwrap();
    let verifier = WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()
    .unwrap();
    let mut config = Config {
        #[cfg(feature = "browser-family-firefox")]
        firefox: None,
        verifier,
        alpn: vec![b"h2".to_vec()],
        ech_config_list: Some(vec![1]),
        profile: aegis_chrome_profile::chrome_stable(),
        #[cfg(feature = "external-identity")]
        external: None,
    };
    let ip = ServerName::try_from("127.0.0.1").unwrap();
    assert!(matches!(ip, ServerName::IpAddress(_)));
    DROP_TRACE.with(|trace| *trace.borrow_mut() = Some(Vec::new()));
    let result = Session::new(&config, &ip);
    let events = DROP_TRACE.with(|trace| trace.borrow_mut().take().unwrap());
    assert!(result.is_err(), "ECH with an IP name must refuse");
    assert_eq!(events.first(), Some(&"ex_data_attached"));
    assert_eq!(
        events.len(),
        3,
        "exactly one SSL and one state are released"
    );
    assert_eq!(events[1..], ["ssl_freed", "verify_dropped"]);

    config.ech_config_list = None;
    let dns = ServerName::try_from("outer.invalid").unwrap();
    DROP_TRACE.with(|trace| *trace.borrow_mut() = Some(Vec::new()));
    let session = Session::new(&config, &dns).unwrap();
    drop(session);
    let events = DROP_TRACE.with(|trace| trace.borrow_mut().take().unwrap());
    assert_eq!(events, ["ex_data_attached", "ssl_freed", "verify_dropped"]);
}

#[test]
fn trust_anchor_answers_must_be_well_formed() {
    assert!(trust_anchor_list(&[0, 2, 1, 17]));
    assert!(trust_anchor_list(&[0, 5, 1, 17, 2, 18, 19]));
    for malformed in [
        &[][..],
        &[0, 0],
        &[0, 1, 0],
        &[0, 2, 2, 1],
        &[0, 2, 1, 17, 18],
    ] {
        assert!(!trust_anchor_list(malformed));
    }
    let profile = &aegis_chrome_profile::chrome_stable().tls.opaque_extensions;
    let anchors = profile.iter().find(|ext| ext.id == TRUST_ANCHORS).unwrap();
    assert!(
        trust_anchor_list(&anchors.body),
        "Chrome's own list is valid"
    );
}

/// Every opaque profile extension is one AWS-LC accepts as a custom
/// extension, so a profile that builds cannot fail at its first dial.
#[test]
fn every_profile_opaque_extension_registers() {
    ssl::init();
    // SAFETY: a fresh context owned by this test.
    unsafe {
        let ctx = ssl::SSL_CTX_new(ssl::TLS_method());
        assert!(!ctx.is_null());
        let result = add_opaque_extensions(
            ctx,
            &aegis_chrome_profile::chrome_stable().tls.opaque_extensions,
        );
        ssl::SSL_CTX_free(ctx);
        result.unwrap();
    }
}

#[allow(non_snake_case)]
extern "C" {
    /// Defined only by the vendored, patched AWS-LC
    /// (`third_party/aws-lc-sys/AEGIS-PATCH.md`).
    fn AEGIS_aws_lc_sys_chrome157_patch() -> *const std::ffi::c_char;
}

/// The AWS-LC linked here is the vendored Chrome 157 patch, not a stock or
/// system build: those lack the marker and this test binary does not link.
/// Another patch revision returns another string.
#[test]
fn linked_aws_lc_is_the_vendored_chrome_157_patch() {
    // SAFETY: the marker returns a pointer to a static NUL-terminated string.
    let marker = unsafe { std::ffi::CStr::from_ptr(AEGIS_aws_lc_sys_chrome157_patch()) };
    assert_eq!(
        marker.to_str().unwrap(),
        "aegis-aws-lc-sys-0.44.0-chrome157-r2"
    );
}
