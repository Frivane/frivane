//! ClientHello extension configuration (OCSP, SCT, signature algorithms,
//! certificate compression, and the profile's opaque extensions) for the
//! Chrome-like QUIC profile.

use std::ffi::c_void;
use std::os::raw::{c_int, c_uint};
use std::ptr::NonNull;

use crate::config::cert_compression::brotli_decompress;
use crate::Error;

const TRUST_ANCHORS: u16 = 0xca34;
const TLS1_3_VERSION: c_int = 0x0304;
const ALERT_UNSUPPORTED_EXTENSION: c_int = 110;
const ALERT_DECODE_ERROR: c_int = 50;

/// # Safety
/// `ctx` must be a valid `SSL_CTX*`.
pub unsafe fn configure(
    ctx: NonNull<aws_lc_sys::SSL_CTX>,
    profile: &'static aegis_chrome_profile::ChromeProfile,
) -> Result<(), Error> {
    let quic = &profile.quic;
    // The profile records that live Chrome omits OCSP and SCT on QUIC.
    // Enabling either adds extensions Chrome does not send.
    if quic.ocsp_stapling {
        aws_lc_sys::SSL_CTX_enable_ocsp_stapling(ctx.as_ptr());
    }
    if quic.signed_cert_timestamps {
        aws_lc_sys::SSL_CTX_enable_signed_cert_timestamps(ctx.as_ptr());
    }

    if quic.cert_compression.iter().any(|name| name == "brotli")
        && aws_lc_sys::SSL_CTX_add_cert_compression_alg(
            ctx.as_ptr(),
            aws_lc_sys::TLSEXT_cert_compression_brotli as u16,
            None,
            Some(brotli_decompress),
        ) != 1
    {
        return Err(Error::Ssl("enable brotli certificate decompression"));
    }

    if aws_lc_sys::SSL_CTX_set_verify_algorithm_prefs(
        ctx.as_ptr(),
        quic.signature_algorithms.as_ptr(),
        quic.signature_algorithms.len(),
    ) != 1
    {
        return Err(Error::Ssl("set Chrome signature algorithms"));
    }

    // Same measured bodies as enrolled TCP (`[[tls.opaque_extensions]]`).
    // The vendored AWS-LC (third_party/aws-lc-sys) inserts custom extensions
    // into the permuted built-ins. Registration order is still shuffled so a
    // stack that appended them would not freeze which one comes first.
    configure_opaque(ctx, &profile.tls.opaque_extensions)?;

    Ok(())
}

/// # Safety
/// `ctx` must be a valid `SSL_CTX*` that this task exclusively owns.
unsafe fn configure_opaque(
    ctx: NonNull<aws_lc_sys::SSL_CTX>,
    extensions: &'static [aegis_chrome_profile::OpaqueExtension],
) -> Result<(), Error> {
    let mut order: Vec<&'static aegis_chrome_profile::OpaqueExtension> =
        extensions.iter().collect();
    shuffle(&mut order);
    for extension in order {
        let arg = (extension as *const aegis_chrome_profile::OpaqueExtension)
            .cast_mut()
            .cast::<c_void>();
        if aws_lc_sys::SSL_CTX_add_client_custom_ext(
            ctx.as_ptr(),
            c_uint::from(extension.id),
            Some(add_opaque),
            None,
            arg,
            Some(parse_opaque),
            arg,
        ) != 1
        {
            return Err(Error::Ssl("register opaque QUIC extension"));
        }
    }
    Ok(())
}

fn shuffle<T>(items: &mut [T]) {
    if items.len() < 2 {
        return;
    }
    let mut seed = [0u8; 8];
    // SAFETY: `seed` is a writable 8-byte buffer. RAND_bytes fills it.
    let ok = unsafe { aws_lc_sys::RAND_bytes(seed.as_mut_ptr(), seed.len()) };
    if ok != 1 {
        return;
    }
    let mut state = u64::from_le_bytes(seed);
    for i in (1..items.len()).rev() {
        state = state.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(1);
        let j = (state >> 33) as usize % (i + 1);
        items.swap(i, j);
    }
}

unsafe extern "C" fn add_opaque(
    _ssl: *mut aws_lc_sys::SSL,
    _extension: c_uint,
    out: *mut *const u8,
    out_len: *mut usize,
    _alert: *mut c_int,
    arg: *mut c_void,
) -> c_int {
    let Some(extension) = arg.cast::<aegis_chrome_profile::OpaqueExtension>().as_ref() else {
        return -1;
    };
    *out = extension.body.as_ptr();
    *out_len = extension.body.len();
    1
}

/// TrustAnchorIDs is a certificate-selection hint. A TLS 1.3 answer is
/// accepted only as a well-formed list, and nothing from it is installed.
/// Any other echoed opaque extension has no meaning and is refused.
unsafe extern "C" fn parse_opaque(
    session: *mut aws_lc_sys::SSL,
    extension: c_uint,
    contents: *const u8,
    contents_len: usize,
    alert: *mut c_int,
    _arg: *mut c_void,
) -> c_int {
    if extension != c_uint::from(TRUST_ANCHORS)
        || aws_lc_sys::SSL_version(session) != TLS1_3_VERSION
    {
        *alert = ALERT_UNSUPPORTED_EXTENSION;
        return 0;
    }
    if contents.is_null() || !trust_anchor_list(std::slice::from_raw_parts(contents, contents_len))
    {
        *alert = ALERT_DECODE_ERROR;
        return 0;
    }
    1
}

/// A non-empty u16-length list of non-empty u8-length identifiers.
fn trust_anchor_list(bytes: &[u8]) -> bool {
    if bytes.len() < 3 || u16::from_be_bytes([bytes[0], bytes[1]]) as usize != bytes.len() - 2 {
        return false;
    }
    let mut rest = &bytes[2..];
    while let Some((&length, tail)) = rest.split_first() {
        if length == 0 || tail.len() < length as usize {
            return false;
        }
        rest = &tail[length as usize..];
    }
    true
}

#[cfg(test)]
mod tests {
    #[test]
    fn sigalgs_match_the_chrome_quic_capture() {
        // Independent Chrome QUIC capture, 2026-11-06. The expected list is
        // the capture; editing the profile does not move it.
        const CAPTURED: [u16; 9] = [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ];
        assert_eq!(
            aegis_chrome_profile::chrome_stable()
                .quic
                .signature_algorithms,
            CAPTURED
        );
    }

    #[test]
    fn trust_anchor_answers_must_be_well_formed() {
        assert!(super::trust_anchor_list(&[0, 2, 1, 17]));
        assert!(super::trust_anchor_list(&[0, 5, 1, 17, 2, 18, 19]));
        for malformed in [
            &[][..],
            &[0, 0],
            &[0, 1, 0],
            &[0, 2, 2, 1],
            &[0, 2, 1, 17, 18],
        ] {
            assert!(!super::trust_anchor_list(malformed), "{malformed:?}");
        }
    }
}
