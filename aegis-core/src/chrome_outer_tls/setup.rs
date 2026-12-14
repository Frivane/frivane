//! Construction of the shared outer TLS session.
use super::*;

impl Session {
    pub(super) fn new(config: &Config, name: &ServerName<'static>) -> anyhow::Result<Self> {
        #[cfg(feature = "browser-family-firefox")]
        if config.firefox.is_some() {
            return super::firefox::new_session(config, name);
        }
        ssl::init();
        let tls = &config.profile.tls;
        // SAFETY: every pointer below is checked for null before use and is
        // owned by ContextOwner/SslOwner from allocation on.
        unsafe {
            let ctx = ContextOwner(
                NonNull::new(ssl::SSL_CTX_new(ssl::TLS_method()))
                    .ok_or_else(|| anyhow::anyhow!("SSL_CTX_new failed"))?,
            );
            let c = ctx.0.as_ptr();
            anyhow::ensure!(
                ssl::SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION) == 1
                    && ssl::SSL_CTX_set_max_proto_version(c, TLS1_3_VERSION) == 1,
                "set TLS version range"
            );
            ssl::SSL_CTX_set_grease_enabled(c, flag(tls.grease));
            ssl::SSL_CTX_set_permute_extensions(c, flag(tls.permute_extensions));
            // Inherited environment variables never enable a key log.
            ssl::SSL_CTX_set_keylog_callback(c, None);
            let tls13 = CString::new(tls.tls13_cipher_string())?;
            anyhow::ensure!(
                ssl::SSL_CTX_set_ciphersuites(c, tls13.as_ptr()) == 1,
                "set TLS 1.3 cipher suites"
            );
            let tls12 = CString::new(tls.tls12_cipher_string())?;
            anyhow::ensure!(
                ssl::SSL_CTX_set_strict_cipher_list(c, tls12.as_ptr()) == 1,
                "set TLS 1.2 cipher suites"
            );
            // Chrome with hardware AES on every CPU: the GREASE ECH AEAD follows
            // the same CPU check as BoringSSL's default cipher order, and the
            // lists above are pinned AES-first (see `chrome_aes_hardware` in
            // aegis-client relay/tls_backend/aws_lc_parity.rs).
            anyhow::ensure!(
                AEGIS_SSL_CTX_set_aes_hw_override(c, 1) == 1,
                "set AES-hardware override"
            );
            let groups = CString::new(tls.groups_string())?;
            anyhow::ensure!(
                ssl::SSL_CTX_set1_groups_list(c, groups.as_ptr()) == 1,
                "set supported groups"
            );
            anyhow::ensure!(
                ssl::SSL_CTX_set_verify_algorithm_prefs(
                    c,
                    tls.signature_algorithms.as_ptr(),
                    tls.signature_algorithms.len(),
                ) == 1,
                "set signature algorithms"
            );
            if tls.ocsp_stapling {
                ssl::SSL_CTX_enable_ocsp_stapling(c);
            }
            if tls.signed_cert_timestamps {
                ssl::SSL_CTX_enable_signed_cert_timestamps(c);
            }
            if tls.cert_compression.iter().any(|name| name == "brotli") {
                anyhow::ensure!(
                    ssl::SSL_CTX_add_cert_compression_alg(
                        c,
                        ssl::TLSEXT_cert_compression_brotli as u16,
                        None,
                        Some(brotli_decompress),
                    ) == 1,
                    "enable brotli certificate decompression"
                );
            }
            add_opaque_extensions(c, &tls.opaque_extensions)?;
            #[cfg(feature = "external-identity")]
            external::install(c, config)?;
            let wire = alpn_wire(&config.alpn)?;
            // Returns 0 on success, unlike most of the API.
            anyhow::ensure!(
                ssl::SSL_CTX_set_alpn_protos(c, wire.as_ptr(), wire.len()) == 0,
                "set ALPN"
            );

            Self::from_prepared(config, name, ctx, None)
        }
    }

    pub(super) fn from_prepared(
        config: &Config,
        name: &ServerName<'static>,
        ctx: ContextOwner,
        prepared: Option<SslOwner>,
    ) -> anyhow::Result<Self> {
        let tls = &config.profile.tls;
        // SAFETY: owners keep the context/session and callback state live.
        unsafe {
            // Locals drop in reverse declaration order on every setup error.
            // Create callback state before SSL so SSL_free can never observe a
            // freed ex_data target, including when a later ECH/BIO step fails.
            let verify = Box::new(VerifyState {
                verifier: config.verifier.clone(),
                name: name.clone(),
                certificate_seen: Cell::new(false),
                failure: Cell::new(None),
            });
            let session = match prepared {
                Some(session) => session,
                None => SslOwner(
                    NonNull::new(ssl::SSL_new(ctx.0.as_ptr()))
                        .ok_or_else(|| anyhow::anyhow!("SSL_new failed"))?,
                ),
            };
            let s = session.0.as_ptr();
            #[cfg(feature = "external-identity")]
            external::attach(s, config);
            anyhow::ensure!(
                ssl::SSL_set_ex_data(
                    s,
                    verify_index()?,
                    std::ptr::from_ref(verify.as_ref()).cast_mut().cast()
                ) == 1,
                "attach certificate verifier"
            );
            #[cfg(test)]
            trace_drop("ex_data_attached");
            ssl::SSL_set_custom_verify(s, SSL_VERIFY_PEER, Some(verify_peer));
            ssl::SSL_set_mode(s, ssl::SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER as u32);
            #[cfg(not(feature = "browser-family-firefox"))]
            let is_firefox = false;
            #[cfg(feature = "browser-family-firefox")]
            let is_firefox = config.firefox.is_some();
            let mut ech_grease = is_firefox;
            if let Some(list) = &config.ech_config_list {
                anyhow::ensure!(
                    matches!(name, ServerName::DnsName(_)),
                    "required ECH needs a DNS server name"
                );
                anyhow::ensure!(
                    ssl::SSL_set1_ech_config_list(s, list.as_ptr(), list.len()) == 1,
                    "AWS-LC rejected the ECH config list"
                );
            } else if tls.ech_grease {
                ssl::SSL_set_enable_ech_grease(s, 1);
                ech_grease = true;
            }
            if !is_firefox
                && tls.alps_new_codepoint
                && config.alpn.iter().any(|proto| proto == b"h2")
            {
                ssl::SSL_set_alps_use_new_codepoint(s, 1);
                let settings: [u8; 0] = [];
                anyhow::ensure!(
                    ssl::SSL_add_application_settings(
                        s,
                        b"h2".as_ptr(),
                        2,
                        settings.as_ptr(),
                        settings.len(),
                    ) == 1,
                    "enable ALPS for h2"
                );
            }
            // Chrome omits SNI for a literal IP; the certificate is still
            // verified against that IP by the callback.
            if let ServerName::DnsName(dns) = name {
                let host = CString::new(dns.as_ref())?;
                anyhow::ensure!(
                    ssl::SSL_set_tlsext_host_name(s, host.as_ptr()) == 1,
                    "set SNI"
                );
            }
            let input = NonNull::new(ssl::BIO_new(ssl::BIO_s_mem()))
                .ok_or_else(|| anyhow::anyhow!("allocate TLS input BIO"))?;
            let Some(output) = NonNull::new(ssl::BIO_new(ssl::BIO_s_mem())) else {
                ssl::BIO_free(input.as_ptr());
                anyhow::bail!("allocate TLS output BIO");
            };
            // An empty input BIO is "retry later", never EOF.
            ssl::BIO_ctrl(
                input.as_ptr(),
                ssl::BIO_C_SET_BUF_MEM_EOF_RETURN,
                -1,
                std::ptr::null_mut(),
            );
            // SSL_set_bio takes ownership of both references.
            ssl::SSL_set_bio(s, input.as_ptr(), output.as_ptr());
            ssl::SSL_set_connect_state(s);
            Ok(Self {
                ssl: session,
                _ctx: ctx,
                verify,
                input,
                output,
                ech_required: config.ech_config_list.is_some(),
                ech_grease,
                #[cfg(feature = "browser-family-firefox")]
                firefox: is_firefox,
            })
        }
    }
}

// The vendored AWS-LC exports the C++-only SSL_CTX_set_aes_hw_override_for_testing
// with C linkage (third_party/aws-lc-sys/AEGIS-PATCH.md, AEGIS-PATCH-5).
extern "C" {
    fn AEGIS_SSL_CTX_set_aes_hw_override(
        ctx: *mut ssl::SSL_CTX,
        value: std::ffi::c_int,
    ) -> std::ffi::c_int;
}
