//! The single Firefox FFI boundary. Callers lend live, exclusively borrowed
//! AWS-LC objects; all slices remain borrowed until the copying setters return.

use aegis_browser_profile::{EchGreasePlan, EchLen, ExtSlot, ExtensionOrder, TlsPlan};
use aws_lc_sys as ssl;
use std::ffi::c_int;

mod compression;
mod prepared;
mod quic;
pub use prepared::{PreparedContext, PreparedSession};

pub(crate) use quic::random_version;

#[allow(non_snake_case)]
extern "C" {
    fn AEGIS_SSL_set_record_size_limit(s: *mut ssl::SSL, limit: u16) -> c_int;
    fn AEGIS_SSL_set_ech_grease_params(s: *mut ssl::SSL, mode: c_int, len: usize) -> c_int;
    fn AEGIS_SSL_set_delegated_credential_schemes(
        s: *mut ssl::SSL,
        ids: *const u16,
        count: usize,
    ) -> c_int;
    fn AEGIS_SSL_set_extension_order(
        s: *mut ssl::SSL,
        mode: c_int,
        ids: *const u16,
        count: usize,
    ) -> c_int;
    fn AEGIS_SSL_set_key_share_groups(
        s: *mut ssl::SSL,
        ids: *const u16,
        count: usize,
        shared: c_int,
    ) -> c_int;
}

/// Apply the four opt-in fork settings. A failure invalidates this session:
/// the caller must discard it, and must never retry with stock settings.
pub fn apply_family_options(
    session: &mut ssl::SSL,
    plan: &TlsPlan,
    sni: bool,
) -> Result<(), &'static str> {
    crate::tls::validate(&plan.hello, plan.transport).map_err(|_| "invalid Firefox TLS plan")?;
    let (mode, order) = match &plan.hello.extension_order {
        ExtensionOrder::Fixed(slots) => (
            1,
            slots
                .iter()
                .map(|slot| match slot {
                    ExtSlot::Id(id) => Ok(*id),
                    ExtSlot::Grease => Err("Firefox extension order contains GREASE"),
                })
                .collect::<Result<Vec<_>, _>>()?,
        ),
        ExtensionOrder::PermuteWithFixedTail(tail) => (2, tail.clone()),
        _ => return Err("unsupported Firefox extension order"),
    };
    let EchGreasePlan::Explicit { payload_len, .. } = &plan.hello.ech_grease else {
        return Err("explicit ECH GREASE required");
    };
    let len = match payload_len {
        EchLen::Fixed(len) => *len,
        EchLen::BySni {
            with_sni,
            without_sni,
        } => {
            if sni {
                *with_sni
            } else {
                *without_sni
            }
        }
        EchLen::OneOf(_) => return Err("unsupported Firefox ECH length law"),
    };
    let groups = plan
        .hello
        .key_shares
        .iter()
        .map(|name| aegis_browser_profile::group_id(name).map_err(|_| "unknown Firefox key share"))
        .collect::<Result<Vec<_>, _>>()?;
    let schemes = &plan.hello.delegated_credentials;
    // SAFETY: the exclusive SSL borrow is live; setters copy initialized,
    // bounded slices and retain no pointer. Validation runs before any FFI.
    let ok = unsafe {
        AEGIS_SSL_set_extension_order(session, mode, order.as_ptr(), order.len()) == 1
            && AEGIS_SSL_set_delegated_credential_schemes(session, schemes.as_ptr(), schemes.len())
                == 1
            && AEGIS_SSL_set_ech_grease_params(session, 1, usize::from(len)) == 1
            && AEGIS_SSL_set_key_share_groups(session, groups.as_ptr(), groups.len(), 1) == 1
    };
    if ok {
        Ok(())
    } else {
        Err("linked AWS-LC refused Firefox options")
    }
}

/// Announce a bounded RFC 8449 receive limit before the first ClientHello.
/// Zero disables the extension. A refusal requires discarding the session.
pub fn set_record_size_limit(session: &mut ssl::SSL, limit: u16) -> Result<(), &'static str> {
    if limit != 0 && !(64..=16385).contains(&limit) {
        return Err("invalid record_size_limit");
    }
    // SAFETY: the SSL is exclusively borrowed and live; the setter retains
    // only a copied integer, checks the bounds and refuses changes after CH.
    if unsafe { AEGIS_SSL_set_record_size_limit(session, limit) } == 1 {
        Ok(())
    } else {
        Err("linked AWS-LC refused record_size_limit")
    }
}

#[cfg(test)]
mod tests;
