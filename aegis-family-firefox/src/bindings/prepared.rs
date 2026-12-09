//! Owned configuration boundary: no raw SSL borrow is needed in a driver.
use super::*;
use crate::apply::AppliedTls;
use std::{ffi::CString, ptr::NonNull};

pub struct PreparedContext {
    ctx: Option<NonNull<ssl::SSL_CTX>>,
    plan: AppliedTls,
}

impl PreparedContext {
    pub fn new(plan: AppliedTls, alpn: &[Vec<u8>]) -> Result<Self, &'static str> {
        let hello = &plan.plan().hello;
        let allowed = [
            &hello.alpn,
            &plan.plan().carrier_alpn_h2,
            &plan.plan().carrier_alpn_http11,
        ]
        .iter()
        .any(|names| {
            !names.is_empty()
                && names
                    .iter()
                    .map(|name| name.as_bytes())
                    .eq(alpn.iter().map(Vec::as_slice))
        });
        if !allowed {
            return Err("Firefox ALPN contradicts applied plan");
        }
        let mut wire = Vec::new();
        for protocol in alpn {
            if protocol.is_empty() || protocol.len() > 255 {
                return Err("invalid Firefox ALPN");
            }
            wire.push(protocol.len() as u8);
            wire.extend(protocol);
        }
        if wire.is_empty() || wire.len() > u16::MAX as usize {
            return Err("invalid Firefox ALPN list");
        }
        let ciphers13 = CString::new(hello.tls13_ciphers.join(":"))
            .map_err(|_| "invalid Firefox TLS 1.3 cipher list")?;
        let ciphers12 = CString::new(
            hello
                .tls12_ciphers
                .iter()
                .map(|cipher| cipher.name.as_str())
                .collect::<Vec<_>>()
                .join(":"),
        )
        .map_err(|_| "invalid Firefox TLS 1.2 cipher list")?;
        let groups =
            CString::new(hello.groups.join(":")).map_err(|_| "invalid Firefox group list")?;
        ssl::init();
        // SAFETY: every context pointer is checked, owned immediately and
        // freed on all failures. The setters copy their borrowed arguments.
        unsafe {
            let ctx = NonNull::new(ssl::SSL_CTX_new(ssl::TLS_method())).ok_or("SSL_CTX_new")?;
            let this = Self {
                ctx: Some(ctx),
                plan: plan.clone(),
            };
            let c = ctx.as_ptr();
            let quic = plan.plan().transport == aegis_browser_profile::Transport::Quic;
            if ssl::SSL_CTX_set_min_proto_version(c, if quic { 0x0304 } else { 0x0303 }) != 1
                || ssl::SSL_CTX_set_max_proto_version(c, 0x0304) != 1
                || ssl::SSL_CTX_set_ciphersuites(c, ciphers13.as_ptr()) != 1
                || (!quic && ssl::SSL_CTX_set_strict_cipher_list(c, ciphers12.as_ptr()) != 1)
                || ssl::SSL_CTX_set1_groups_list(c, groups.as_ptr()) != 1
                || ssl::SSL_CTX_set_verify_algorithm_prefs(
                    c,
                    hello.signature_algorithms.as_ptr(),
                    hello.signature_algorithms.len(),
                ) != 1
                || ssl::SSL_CTX_set_alpn_protos(c, wire.as_ptr(), wire.len()) != 0
            {
                return Err("linked TLS stack refused Firefox context");
            }
            ssl::SSL_CTX_set_grease_enabled(c, 0);
            ssl::SSL_CTX_set_permute_extensions(c, 0);
            ssl::SSL_CTX_set_keylog_callback(c, None);
            if hello.ocsp_stapling {
                ssl::SSL_CTX_enable_ocsp_stapling(c);
            }
            if hello.signed_cert_timestamps {
                ssl::SSL_CTX_enable_signed_cert_timestamps(c);
            }
            for method in &hello.cert_compression {
                if !super::compression::register(c, *method) {
                    return Err("certificate decoder registration refused");
                }
            }
            Ok(this)
        }
    }

    pub fn as_ptr(&self) -> *mut ssl::SSL_CTX {
        self.ctx.expect("owned context").as_ptr()
    }

    pub fn new_session(&self, sni: bool) -> Result<PreparedSession, &'static str> {
        // SAFETY: this owns a live context. SSL_new returns an independent
        // reference; the session holds its context reference until SSL_free.
        let mut session = PreparedSession(
            NonNull::new(unsafe { ssl::SSL_new(self.ctx.expect("owned context").as_ptr()) })
                .ok_or("SSL_new")?,
        );
        // SAFETY: this local session is live and exclusively owned.
        let ssl = unsafe { session.0.as_mut() };
        apply_family_options(ssl, self.plan.plan(), sni)?;
        set_record_size_limit(
            ssl,
            self.plan
                .plan()
                .hello
                .record_size_limit
                .ok_or("missing Firefox record_size_limit")?,
        )?;
        // SAFETY: the exclusively owned session is live. This enables only
        // GREASE, with parameters already checked by the copying setter.
        unsafe {
            ssl::SSL_set_enable_ech_grease(ssl, 1);
        }
        Ok(session)
    }

    /// Transfer the owned C reference to an existing stack RAII owner.
    pub fn into_raw(mut self) -> NonNull<ssl::SSL_CTX> {
        self.ctx.take().expect("owned context")
    }
}
impl Drop for PreparedContext {
    fn drop(&mut self) {
        // SAFETY: this owns the reference created by SSL_CTX_new.
        if let Some(ctx) = self.ctx {
            unsafe {
                ssl::SSL_CTX_free(ctx.as_ptr());
            }
        }
    }
}

pub struct PreparedSession(NonNull<ssl::SSL>);
impl PreparedSession {
    /// Transfer the owned C reference to an existing stack RAII owner.
    pub fn into_raw(self) -> NonNull<ssl::SSL> {
        let result = self.0;
        std::mem::forget(self);
        result
    }
}
impl Drop for PreparedSession {
    fn drop(&mut self) {
        // SAFETY: this owns the reference created by SSL_new.
        unsafe {
            ssl::SSL_free(self.0.as_ptr());
        }
    }
}
