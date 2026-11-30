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
