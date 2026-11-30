//! Opaque Chrome extensions, shared by enrolled and legacy Chrome setup.
use super::{
    c_int, c_uint, c_void, ssl, ALERT_DECODE_ERROR, ALERT_UNSUPPORTED_EXTENSION, TLS1_3_VERSION,
    TRUST_ANCHORS,
};

/// Register the profile's opaque extensions. The vendored AWS-LC shuffles
/// them with the built-in ClientHello extensions. Registration order is still
/// shuffled so a stack that kept that order would not freeze which one is
/// first.
/// # Safety
/// `ctx` must be a live, exclusively configured AWS-LC context. Entries must
/// remain immutable and alive for every SSL using it (enforced by `'static`).
pub unsafe fn add_opaque_extensions(
    ctx: *mut ssl::SSL_CTX,
    extensions: &'static [aegis_chrome_profile::OpaqueExtension],
) -> anyhow::Result<()> {
    use rand::seq::SliceRandom;
    let mut order: Vec<&'static aegis_chrome_profile::OpaqueExtension> =
        extensions.iter().collect();
    order.shuffle(&mut rand::thread_rng());
    for extension in order {
        let arg = (extension as *const aegis_chrome_profile::OpaqueExtension)
            .cast_mut()
            .cast::<c_void>();
        anyhow::ensure!(
            ssl::SSL_CTX_add_client_custom_ext(
                ctx,
                c_uint::from(extension.id),
                Some(add_opaque),
                None,
                arg,
                Some(parse_opaque),
                arg,
            ) == 1,
            "register opaque TLS extension {:#06x}",
            extension.id
        );
    }
    Ok(())
}

unsafe extern "C" fn add_opaque(
    _ssl: *mut ssl::SSL,
    _extension: c_uint,
    out: *mut *const u8,
    out_len: *mut usize,
    _alert: *mut c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: `arg` is the 'static profile entry registered above.
    let Some(extension) = arg.cast::<aegis_chrome_profile::OpaqueExtension>().as_ref() else {
        return -1;
    };
    *out = extension.body.as_ptr();
    *out_len = extension.body.len();
    1
}

/// A server answer to an opaque extension. TrustAnchorIDs is accepted only in
/// TLS 1.3 and only as a well-formed list, and nothing is installed from it.
/// Any other echoed opaque extension has no known meaning and is refused.
unsafe extern "C" fn parse_opaque(
    session: *mut ssl::SSL,
    extension: c_uint,
    contents: *const u8,
    contents_len: usize,
    alert: *mut c_int,
    _arg: *mut c_void,
) -> c_int {
    if extension != c_uint::from(TRUST_ANCHORS)
        || ssl::SSL_version(session) != c_int::from(TLS1_3_VERSION)
    {
        *alert = c_int::from(ALERT_UNSUPPORTED_EXTENSION);
        return 0;
    }
    if contents.is_null() || !trust_anchor_list(std::slice::from_raw_parts(contents, contents_len))
    {
        *alert = c_int::from(ALERT_DECODE_ERROR);
        return 0;
    }
    1
}

/// A non-empty u16-length list of non-empty u8-length identifiers.
pub(super) fn trust_anchor_list(bytes: &[u8]) -> bool {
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
