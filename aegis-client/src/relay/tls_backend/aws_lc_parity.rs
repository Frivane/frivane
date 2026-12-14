//! Same opaque-extension implementation/version domain as the main connector.
pub(super) unsafe fn configure(
    ctx: *mut aws_lc_sys::SSL_CTX,
    profile: &'static aegis_chrome_profile::ChromeProfile,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        aws_lc_sys::SSL_CTX_set_min_proto_version(ctx, 0x0303) == 1
            && aws_lc_sys::SSL_CTX_set_max_proto_version(ctx, 0x0304) == 1,
        "set Chrome TLS version range"
    );
    // SAFETY: caller owns the live context; catalog profile data is immutable.
    for extension in profile
        .tls
        .opaque_extensions
        .iter()
        .filter(|entry| entry.id != 0xca34)
    {
        // Legacy custom-root policy deliberately omits certificate-selection
        // hints. Entries retain immutable catalog lifetime for the callbacks.
        aegis_core::chrome_outer_tls::opaque::add_opaque_extensions(
            ctx,
            std::slice::from_ref(extension),
        )?;
    }
    Ok(())
}

/// Chrome with hardware AES on every CPU (OpenWrt r8, 13.12.2026).
///
/// The cipher lists are pinned AES-first, the order BoringSSL gives a client
/// with hardware AES (`ssl/ssl_cipher.cc`, `ssl_create_default_tls13_cipher_list`).
/// The GREASE ECH AEAD is picked by the same CPU check
/// (`ssl/encrypted_client_hello.cc`, `setup_ech_grease`). Without this
/// override a CPU without AES (armv7 routers, older ARMv7 Android, aarch64
/// without the crypto extension) declared ChaCha20-Poly1305 there next to the
/// AES-first list: a pair real Chrome never sends. GREASE carries random bytes,
/// so nothing is encrypted with the declared AEAD; real ECH then also prefers
/// AES-128-GCM, as Chrome with hardware AES does.
///
/// # Safety
/// `ctx` must be a live `SSL_CTX`.
pub(super) unsafe fn chrome_aes_hardware(ctx: *mut aws_lc_sys::SSL_CTX) -> anyhow::Result<()> {
    // The vendored AWS-LC exports the C++-only setter with C linkage
    // (third_party/aws-lc-sys/AEGIS-PATCH.md, AEGIS-PATCH-5).
    extern "C" {
        fn AEGIS_SSL_CTX_set_aes_hw_override(
            ctx: *mut aws_lc_sys::SSL_CTX,
            value: std::ffi::c_int,
        ) -> std::ffi::c_int;
    }
    anyhow::ensure!(
        AEGIS_SSL_CTX_set_aes_hw_override(ctx, 1) == 1,
        "aws-lc AES-hardware override failed"
    );
    Ok(())
}
