//! Safari ClientHello rules for TCP and QUIC, and the TLS plan.
//!
//! The Apple stack's hello is AWS-LC's built-in shape with three
//! differences, each a fork patch (`docs/browsers/safari-fork-patches.md`):
//! 3DES suites written but never negotiated, a signature list that repeats
//! `0x0805`, and no signature GREASE although other GREASE is on.

use aegis_browser_profile::{
    BrowserProfile, CertCompression, CipherSupport, EchGreasePlan, ExtSlot, ExtensionOrder,
    ProfileError, TlsHello, TlsPlan, Transport,
};

use crate::codepoints::{is_grease, AWS_LC_EXTENSION_ORDER, TRIPLE_DES_SUITES};
use crate::{require, PENDING_PATCH_PREFIX};

/// AWS-LC patch with `AEGIS_SSL_set_wire_sigalgs` and
/// `AEGIS_SSL_set_advertise_only_ciphers`
/// (`patches/aws-lc-safari-wire-controls.diff`).
pub const PATCH_AWS_LC_WIRE_CONTROLS: &str = "AEGIS-PATCH-PENDING:aws-lc/safari-wire-controls";

/// AWS-LC 0.44 writes at most two key shares (`ssl_setup_key_shares`).
const MAX_KEY_SHARES: usize = 2;

pub(crate) fn validate(hello: &TlsHello, transport: Transport) -> Result<(), ProfileError> {
    require(
        matches!(hello.extension_order, ExtensionOrder::StackDefault),
        "Safari keeps the AWS-LC built-in extension order",
    )?;
    require(
        matches!(hello.ech_grease, EchGreasePlan::Off),
        "Safari sends no ECH GREASE",
    )?;
    require(hello.alps.is_none(), "Safari sends no ALPS")?;
    require(!hello.session_ticket, "Safari sends no session ticket")?;
    require(
        hello.record_size_limit.is_none() && hello.delegated_credentials.is_empty(),
        "Safari sends no record_size_limit or delegated_credentials",
    )?;
    require(
        hello.opaque_extensions.is_empty() && hello.advertise_only_groups.is_empty(),
        "Safari has no opaque extensions or advertise-only groups",
    )?;
    require(
        hello.x25519_shared_with_hybrid == Some(false),
        "Apple uses separate X25519 keys (26 of 26 hellos)",
    )?;
    require(
        hello.ocsp_stapling && hello.signed_cert_timestamps,
        "Safari asks for OCSP stapling and SCT",
    )?;
    require(
        matches!(hello.cert_compression.as_slice(), [CertCompression::Zlib]),
        "Safari offers zlib certificate compression only",
    )?;
    validate_grease(hello)?;
    validate_key_shares(hello)?;
    validate_ciphers(hello, transport)?;
    validate_signatures(hello)?;
    let alpn: &[&str] = match transport {
        Transport::Tcp => &["h2", "http/1.1"],
        Transport::Quic => &["h3"],
    };
    require(
        hello
            .alpn
            .iter()
            .map(String::as_str)
            .eq(alpn.iter().copied()),
        "ALPN is h2, http/1.1 on TCP and h3 on QUIC",
    )
}

fn validate_grease(hello: &TlsHello) -> Result<(), ProfileError> {
    let g = &hello.grease;
    require(
        g.cipher && g.group && g.version && g.key_share && g.extensions == 2,
        "Safari GREASE: cipher, group, version, key_share and two extensions",
    )?;
    require(!g.signature_algorithm, "Safari sends no signature GREASE")?;
    require(
        !g.quic_transport_param,
        "Safari sends no GREASE transport parameter",
    )
}

fn validate_key_shares(hello: &TlsHello) -> Result<(), ProfileError> {
    require(
        !hello.key_shares.is_empty() && hello.key_shares.len() <= MAX_KEY_SHARES,
        "one or two key shares",
    )?;
    require(
        hello
            .key_shares
            .iter()
            .all(|share| hello.groups.contains(share)),
        "key shares are supported groups",
    )
}

fn is_triple_des(name: &str) -> bool {
    TRIPLE_DES_SUITES.iter().any(|(known, _)| *known == name)
}

fn validate_ciphers(hello: &TlsHello, transport: Transport) -> Result<(), ProfileError> {
    if transport == Transport::Quic {
        return require(
            hello.tls12_ciphers.is_empty(),
            "QUIC carries TLS 1.3 suites only",
        );
    }
    let mut advertise_only_seen = false;
    for (at, entry) in hello.tls12_ciphers.iter().enumerate() {
        let advertise_only = matches!(entry.support, CipherSupport::AdvertiseOnly);
        require(
            advertise_only == is_triple_des(&entry.name),
            "3DES suites are advertise-only and nothing else is",
        )?;
        require(
            advertise_only || !advertise_only_seen,
            "advertise-only suites follow every negotiable suite",
        )?;
        advertise_only_seen |= advertise_only;
        require(
            !hello.tls12_ciphers[..at]
                .iter()
                .any(|e| e.name == entry.name),
            "TLS 1.2 suite repeated",
        )?;
    }
    Ok(())
}

fn validate_signatures(hello: &TlsHello) -> Result<(), ProfileError> {
    let verify = &hello.signature_algorithms;
    require(
        !verify.iter().any(|alg| is_grease(*alg)),
        "GREASE is a flag, not a list entry",
    )?;
    let Some(wire) = &hello.signature_algorithms_wire else {
        return Ok(());
    };
    let mut unique: Vec<u16> = Vec::with_capacity(wire.len());
    for alg in wire {
        require(!is_grease(*alg), "GREASE is a flag, not a list entry")?;
        if !unique.contains(alg) {
            unique.push(*alg);
        }
    }
    require(
        &unique == verify,
        "the wire signature list is the verify list plus repeats in place",
    )
}

/// Patches this hello needs beyond stock AWS-LC and the Chrome patches.
fn required_patches(hello: &TlsHello, transport: Transport) -> Vec<String> {
    let advertise_only = hello
        .tls12_ciphers
        .iter()
        .any(|e| matches!(e.support, CipherSupport::AdvertiseOnly));
    let repeats = hello
        .signature_algorithms_wire
        .as_ref()
        .is_some_and(|wire| wire != &hello.signature_algorithms);
    // The Chrome patch writes signature GREASE on TCP whenever GREASE is on;
    // only the wire list of the same patch turns it off.
    let no_sig_grease =
        transport == Transport::Tcp && hello.grease.cipher && !hello.grease.signature_algorithm;
    let mut out = Vec::new();
    if advertise_only || repeats || no_sig_grease {
        out.push(PATCH_AWS_LC_WIRE_CONTROLS.to_owned());
    }
    debug_assert!(out.iter().all(|p| p.starts_with(PENDING_PATCH_PREFIX)));
    out
}

pub(crate) fn plan(p: &BrowserProfile, t: Transport) -> TlsPlan {
    let hello = match t {
        Transport::Tcp => &p.tls.hello,
        Transport::Quic => &p.quic.hello,
    };
    TlsPlan {
        transport: t,
        hello: hello.clone(),
        carrier_alpn_http11: p.tls.carrier_alpn_http11.clone(),
        carrier_alpn_h2: p.tls.carrier_alpn_h2.clone(),
        required_stack_patches: required_patches(hello, t),
    }
}

/// The extension order AWS-LC writes for this hello: [`AWS_LC_EXTENSION_ORDER`]
/// minus what the hello does not carry, GREASE first and last. TLS 1.2-only
/// extensions (EMS, renegotiation_info, ec_point_formats) appear only when
/// TLS 1.2 suites are offered, as AWS-LC does with a 1.3 minimum.
pub fn stack_extension_order(hello: &TlsHello, transport: Transport, sni: bool) -> Vec<ExtSlot> {
    let tls12 = !hello.tls12_ciphers.is_empty();
    let present = |id: u16| match id {
        0x0000 => sni,
        0x0017 | 0xff01 | 0x000b => tls12,
        0x000a | 0x000d | 0x0033 | 0x002d | 0x002b => true,
        0x0010 => !hello.alpn.is_empty(),
        0x0005 => hello.ocsp_stapling,
        0x0012 => hello.signed_cert_timestamps,
        0x0039 => transport == Transport::Quic,
        0x001b => !hello.cert_compression.is_empty(),
        _ => false,
    };
    let edge = hello.grease.extensions == 2;
    let mut out = Vec::new();
    if edge {
        out.push(ExtSlot::Grease);
    }
    out.extend(
        AWS_LC_EXTENSION_ORDER
            .iter()
            .copied()
            .filter(|id| present(*id))
            .map(ExtSlot::Id),
    );
    if edge {
        out.push(ExtSlot::Grease);
    }
    out
}
