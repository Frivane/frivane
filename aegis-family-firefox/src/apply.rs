//! Validated plans for the linked client stacks. Unknown capabilities refuse.
use aegis_browser_profile::{stack_patches_satisfied, CipherSupport, H2Plan, TlsPlan};

const TLS_CAPABILITIES: &[&str] = &[
    "AEGIS-PATCH:aws-lc/ech-grease-params",
    "AEGIS-PATCH:aws-lc/delegated-credentials",
    "AEGIS-PATCH:aws-lc/extension-order",
    "AEGIS-PATCH:aws-lc/key-share-groups",
];
const H2_CAPABILITIES: &[&str] = &[
    "AEGIS-PATCH:h2/pseudo-header-order",
    "AEGIS-PATCH:h2/first-stream-id",
    "AEGIS-PATCH:h2/request-priority",
    "AEGIS-PATCH:h2/stream-window-update",
];

#[derive(Clone, Debug)]
pub struct AppliedTls(TlsPlan);
impl AppliedTls {
    pub fn new(plan: TlsPlan) -> Result<Self, &'static str> {
        if !plan.hello.advertise_only_groups.is_empty() {
            return Err("linked TLS stack cannot apply advertise-only groups");
        }
        if plan
            .hello
            .tls12_ciphers
            .iter()
            .any(|cipher| cipher.support != CipherSupport::Negotiable)
        {
            return Err("linked TLS stack cannot apply advertise-only cipher policy");
        }
        crate::tls::validate(&plan.hello, plan.transport)
            .map_err(|_| "invalid Firefox TLS plan")?;
        if !stack_patches_satisfied(&plan.required_stack_patches, TLS_CAPABILITIES) {
            return Err("linked TLS stack lacks required Firefox capability");
        }
        Ok(Self(plan))
    }
    pub fn plan(&self) -> &TlsPlan {
        &self.0
    }
}

/// The builder methods must exist in the linked fork. No unsupported setting
/// is ignored and every fallible fork method is checked before any I/O.
pub fn h2_builder(plan: &H2Plan) -> Result<h2::client::Builder, &'static str> {
    use aegis_browser_profile::PseudoHeader as P;
    if !stack_patches_satisfied(&plan.required_stack_patches, H2_CAPABILITIES) {
        return Err("linked H2 stack lacks required Firefox capability");
    }
    if plan.settings.iter().map(|(id, _)| *id).collect::<Vec<_>>() != [1, 2, 4, 5]
        || plan.pseudo_header_order != [P::Method, P::Path, P::Authority, P::Scheme]
        || plan.first_stream_id != 3
    {
        return Err("unsupported Firefox H2 plan");
    }
    let mut b = h2::client::Builder::new();
    for (id, value) in &plan.settings {
        match *id {
            1 => {
                b.header_table_size(*value);
            }
            2 if *value <= 1 => {
                b.enable_push(*value == 1);
            }
            4 if *value <= 0x7fff_ffff => {
                b.initial_window_size(*value);
            }
            5 if (16384..=16777215).contains(value) => {
                b.max_frame_size(*value);
            }
            _ => return Err("invalid Firefox H2 setting"),
        }
    }
    let window = 65535u32
        .checked_add(plan.connection_window_increment)
        .filter(|value| *value <= 0x7fff_ffff)
        .ok_or("invalid Firefox H2 connection window")?;
    b.initial_connection_window_size(window);
    use h2::client::PseudoHeaderField::{Authority, Method, Path, Scheme};
    b.aegis_pseudo_header_order(
        h2::client::PseudoHeaderOrder::new([Method, Path, Authority, Scheme])
            .ok_or("invalid Firefox pseudo-header order")?,
    );
    if !b.aegis_first_stream_id(plan.first_stream_id)
        || !b.aegis_stream_window_update(
            plan.stream_window_increment
                .ok_or("missing Firefox stream window")?,
        )
    {
        return Err("linked H2 stack refused Firefox stream settings");
    }
    if let Some(p) = plan.priority {
        b.headers_priority(p.dependency, p.weight, p.exclusive);
    }
    Ok(b)
}

/// Validate every capability and construct coherent Quinn client settings.
pub fn check_quic_support(plan: &aegis_browser_profile::QuicPlan) -> Result<(), &'static str> {
    super::apply_quic::AppliedQuic::new(plan.clone()).map(|_| ())
}

/// Rebuild the regular header map in the plan's order and attach the
/// per-request priority. Values come from the caller's admitted identity;
/// an unmeasured header name is refused rather than appended arbitrarily.
pub fn h2_request<B>(plan: &H2Plan, request: &mut http::Request<B>) -> Result<(), &'static str> {
    h2_builder(plan)?;
    if plan.header_order.is_empty() {
        return Err("Firefox request kind has no measured header order");
    }
    let names = plan
        .header_order
        .iter()
        .map(|name| {
            http::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| "invalid Firefox header name")
        })
        .collect::<Result<Vec<_>, _>>()?;
    if request.headers().keys().any(|name| !names.contains(name)) {
        return Err("Firefox request contains an unmeasured header name");
    }
    let mut headers = http::HeaderMap::with_capacity(request.headers().len());
    for name in names {
        for value in request.headers().get_all(&name) {
            headers.append(name.clone(), value.clone());
        }
    }
    *request.headers_mut() = headers;
    if let Some(priority) = plan.priority {
        request
            .extensions_mut()
            .insert(h2::client::RequestPriority {
                dependency: priority.dependency,
                weight: priority.weight,
                exclusive: priority.exclusive,
            });
    } else {
        request
            .extensions_mut()
            .remove::<h2::client::RequestPriority>();
    }
    Ok(())
}

/// Capability-aware counterpart of stock_violations for this applied path.
/// The stock API keeps reporting limits for callers using stock constructors.
pub fn remaining_violations(
    profile: &aegis_browser_profile::BrowserProfile,
) -> Result<Vec<&'static str>, &'static str> {
    use crate::FirefoxRules;
    use aegis_browser_profile::{FamilyRules, RequestKind, Transport};
    FirefoxRules::validate(profile).map_err(|_| "invalid Firefox profile")?;
    for t in [Transport::Tcp, Transport::Quic] {
        AppliedTls::new(FirefoxRules::tls_plan(profile, t))?;
    }
    super::apply_quic::AppliedQuic::new(FirefoxRules::quic_plan(profile))?;
    for kind in [RequestKind::Navigation, RequestKind::FetchPost] {
        h2_builder(&FirefoxRules::h2_plan(profile, kind))?;
    }
    let mut remaining = aegis_browser_profile::limits::stock_violations(profile);
    remaining.retain(|name| {
        !matches!(
            *name,
            "tls_extension_order"
                | "tls_more_than_two_key_shares"
                | "tls_shared_x25519_key_share"
                | "tls_delegated_credentials"
                | "tls_explicit_ech_grease"
                | "tls_record_size_limit"
                | "tls_cert_compression_other_than_brotli"
                | "http2_stream_window_increment"
                | "http2_pseudo_header_order"
                | "http2_first_stream_id"
                | "quic_extra_transport_parameters"
                | "quic_transport_value_not_written_by_stack"
        )
    });
    Ok(remaining)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FirefoxRules, FIREFOX_160_TOML};
    use aegis_browser_profile::{FamilyRules, Transport};
    #[test]
    fn firefox_tls_unknown_capability_refuses() {
        let p = aegis_browser_profile::parse_profile(FIREFOX_160_TOML).unwrap();
        for transport in [Transport::Tcp, Transport::Quic] {
            let mut plan = FirefoxRules::tls_plan(&p, transport);
            plan.required_stack_patches
                .push("AEGIS-PATCH:unknown/capability".into());
            assert!(AppliedTls::new(plan).is_err());
        }
        assert!(check_quic_support(&FirefoxRules::quic_plan(&p)).is_ok());
        assert_eq!(
            aegis_browser_profile::limits::stock_violations(&p).len(),
            19
        );
        assert!(remaining_violations(&p).unwrap().is_empty());
        let mut quic = FirefoxRules::quic_plan(&p);
        quic.required_stack_patches
            .push("AEGIS-PATCH:unknown/capability".into());
        assert!(check_quic_support(&quic).is_err());
        let mut quic = FirefoxRules::quic_plan(&p);
        quic.transport.initial_max_streams_uni = aegis_browser_profile::Param::Value(u64::MAX);
        assert!(check_quic_support(&quic).is_err());
    }
}
