//! Chrome schema 1 <-> family-neutral `BrowserProfile`, without loss
//! (table «Chrome 157 без потерь» of the line interface). The inverse exists
//! so a test can prove the round trip on the checked-in bytes.

use aegis_browser_profile::schema::{
    Alps, Brand, BrowserProfile, CertCompression, CidLen, CipherEntry, CipherSupport, CryptoLayout,
    EchGreasePlan, ExtensionOrder, GreasePlan, HeadersPriority as NeutralPriority, Http2Profile,
    IdentityProfile, InitialPadding, OpaqueExtension as NeutralOpaque, PacketNumberStart, Param,
    PseudoHeader, QuicInitialPlan, QuicProfile as NeutralQuic, QuicTransportPlan, RequestShape,
    TlsHello, TlsProfile as NeutralTls, TpOrder, UaForm, UserAgent as NeutralUa,
    VersionInformation, VersionSlot,
};
use aegis_browser_profile::{ClientOs, Family, ProfileError, RequestKind};

use super::schema::{
    ChromeProfile, HeadersPriority, Http2Profile as ChromeH2, Http2Setting, OpaqueExtension,
    QuicProfile, QuicTransport, TlsProfile, UserAgent,
};

/// Key shares the stock AWS-LC sends for the Chrome group list (implicit in
/// schema 1; the apply module compares them).
const CHROME_KEY_SHARES: [&str; 2] = ["X25519MLKEM768", "X25519"];
/// Chrome 157 brands (`sec-ch-ua`), until now the client constant.
const CHROME_157_BRANDS: [(&str, &str); 2] = [("Chromium", "157"), ("Not-A.Brand", "99")];
/// The quinn patch constants of the Chrome Initial (`chrome_initial.rs`).
const CHROME_INITIAL: QuicInitialPlan = QuicInitialPlan {
    dcid_len: CidLen::Fixed(8),
    scid_len: 0,
    first_packet_number: PacketNumberStart::Fixed(1),
    datagram_size: 1250,
    padding: InitialPadding::PaddingFrames,
    crypto_layout: CryptoLayout::ChromiumChaos,
};

fn err(message: &str) -> ProfileError {
    ProfileError(message.to_owned())
}

/// Schema 1 Chrome profile as a `BrowserProfile`.
pub fn to_browser_profile(p: &ChromeProfile) -> Result<BrowserProfile, ProfileError> {
    if p.schema != 1 {
        return Err(err("only Chrome schema 1 converts from ChromeProfile"));
    }
    let tls_hello = hello(
        HelloSource {
            grease: p.tls.grease,
            permute: p.tls.permute_extensions,
            ech_grease: p.tls.ech_grease,
            ocsp: p.tls.ocsp_stapling,
            sct: p.tls.signed_cert_timestamps,
            alps_new_codepoint: p.tls.alps_new_codepoint,
            tls13: &p.tls.tls13_ciphers,
            tls12: &p.tls.tls12_ciphers,
            groups: &p.tls.groups,
            sigalgs: &p.tls.signature_algorithms,
            cert_compression: &p.tls.cert_compression,
            alpn: &p.tls.alpn_h2_http11,
            opaque: &p.tls.opaque_extensions,
        },
        false,
    )?;
    let quic_hello = hello(
        HelloSource {
            grease: p.quic.grease,
            permute: p.quic.permute_extensions,
            ech_grease: p.quic.ech_grease,
            ocsp: p.quic.ocsp_stapling,
            sct: p.quic.signed_cert_timestamps,
            alps_new_codepoint: p.quic.alps_new_codepoint,
            tls13: &p.quic.tls13_ciphers,
            tls12: &[],
            groups: &p.quic.groups,
            sigalgs: &p.quic.signature_algorithms,
            cert_compression: &p.quic.cert_compression,
            alpn: &p.quic.alpn,
            opaque: &[],
        },
        true,
    )?;
    let mut initial = CHROME_INITIAL;
    if let Some(len) = p.quic.transport.source_connection_id_length {
        initial.scid_len = len;
    }
    Ok(BrowserProfile {
        family: Family::Chrome,
        schema: 1,
        version: p.measured_chrome.clone(),
        engine_version: None,
        engine_version_source: None,
        measured_on: p.measured_on.clone(),
        not_captured: vec!["h3".to_owned()],
        qualified: true,
        identity: identity(&p.user_agent),
        tls: NeutralTls {
            hello: tls_hello,
            carrier_alpn_http11: p.tls.alpn_http11.clone(),
            carrier_alpn_h2: p.tls.alpn_h2.clone(),
        },
        quic: NeutralQuic {
            hello: quic_hello,
            transport: transport(&p.quic.transport)?,
            initial,
        },
        http2: http2(&p.http2)?,
    })
}

struct HelloSource<'a> {
    grease: bool,
    permute: bool,
    ech_grease: bool,
    ocsp: bool,
    sct: bool,
    alps_new_codepoint: bool,
    tls13: &'a [String],
    tls12: &'a [String],
    groups: &'a [String],
    sigalgs: &'a [u16],
    cert_compression: &'a [String],
    alpn: &'a [String],
    opaque: &'a [OpaqueExtension],
}

fn hello(s: HelloSource<'_>, quic: bool) -> Result<TlsHello, ProfileError> {
    let grease = if s.grease {
        GreasePlan {
            cipher: true,
            extensions: 2,
            group: true,
            version: true,
            key_share: true,
            // The AWS-LC patch writes signature GREASE on TCP only.
            signature_algorithm: !quic,
            quic_transport_param: false,
        }
    } else {
        GreasePlan::NONE
    };
    let cert_compression = s
        .cert_compression
        .iter()
        .map(|name| CertCompression::from_name(name).ok_or_else(|| err("unknown cert compression")))
        .collect::<Result<Vec<_>, _>>()?;
    let has_h2 = s.alpn.iter().any(|protocol| protocol == "h2");
    Ok(TlsHello {
        tls13_ciphers: s.tls13.to_vec(),
        tls12_ciphers: s
            .tls12
            .iter()
            .map(|name| CipherEntry {
                name: name.clone(),
                support: CipherSupport::Negotiable,
            })
            .collect(),
        groups: s.groups.to_vec(),
        key_shares: CHROME_KEY_SHARES
            .iter()
            .map(|name| (*name).to_owned())
            .collect(),
        x25519_shared_with_hybrid: Some(false),
        signature_algorithms: s.sigalgs.to_vec(),
        signature_algorithms_wire: None,
        advertise_only_groups: Vec::new(),
        grease,
        extension_order: if s.permute {
            ExtensionOrder::Permute
        } else {
            ExtensionOrder::StackDefault
        },
        ech_grease: if s.ech_grease {
            EchGreasePlan::StackDefault
        } else {
            EchGreasePlan::Off
        },
        alpn: s.alpn.to_vec(),
        // Schema 1 states only the codepoint choice; the ALPS protocols are
        // the stack's (h2 on TCP when offered, the QUIC ALPN on QUIC).
        alps: Some(Alps {
            new_codepoint: s.alps_new_codepoint,
            protocols: if quic {
                s.alpn.to_vec()
            } else if has_h2 {
                vec!["h2".to_owned()]
            } else {
                Vec::new()
            },
        }),
        cert_compression,
        ocsp_stapling: s.ocsp,
        signed_cert_timestamps: s.sct,
        session_ticket: true,
        record_size_limit: None,
        delegated_credentials: Vec::new(),
        opaque_extensions: s
            .opaque
            .iter()
            .map(|ext| NeutralOpaque {
                id: ext.id,
                body: ext.body.clone(),
            })
            .collect(),
    })
}

fn identity(ua: &UserAgent) -> IdentityProfile {
    let headed = |os, value: &String| NeutralUa {
        os,
        form: UaForm::Headed,
        value: value.clone(),
    };
    IdentityProfile {
        major: ua.major,
        user_agents: vec![
            headed(ClientOs::Windows, &ua.windows),
            headed(ClientOs::Macos, &ua.macos),
            headed(ClientOs::Linux, &ua.linux),
        ],
        brands: CHROME_157_BRANDS
            .iter()
            .map(|(name, version)| Brand {
                name: (*name).to_owned(),
                version: (*version).to_owned(),
            })
            .collect(),
        accept_language: None,
        accept_encoding: None,
    }
}

fn keep(retain: Option<bool>) -> Param<u64> {
    if retain == Some(true) {
        Param::Stack
    } else {
        Param::Absent
    }
}

fn value(v: Option<u64>) -> Param<u64> {
    v.map_or(Param::Absent, Param::Value)
}

fn transport(t: &QuicTransport) -> Result<QuicTransportPlan, ProfileError> {
    let stream = t.initial_max_stream_data.unwrap_or(0);
    Ok(QuicTransportPlan {
        apply: t.apply,
        max_idle_timeout_ms: value(t.max_idle_timeout_ms),
        max_udp_payload_size: Param::Stack,
        initial_max_data: t.initial_max_data.unwrap_or(0),
        initial_max_stream_data_bidi_local: stream,
        initial_max_stream_data_bidi_remote: stream,
        initial_max_stream_data_uni: stream,
        initial_max_streams_bidi: value(t.initial_max_streams_bidi),
        initial_max_streams_uni: value(t.initial_max_streams_uni),
        max_ack_delay_ms: value(t.max_ack_delay_ms),
        active_connection_id_limit: keep(t.retain_active_connection_id_limit),
        min_ack_delay: if t.retain_min_ack_delay == Some(true) {
            Param::Stack
        } else {
            Param::Absent
        },
        grease_quic_bit: t.grease_quic_bit == Some(true),
        google_initial_rtt: keep(t.retain_google_initial_rtt),
        max_datagram_frame_size: t.max_datagram_frame_size.filter(|size| *size != 0),
        version_information: (t.version_information == Some(true)).then(|| {
            let greased = t.version_information_grease == Some(true);
            let mut available = vec![VersionSlot::V1];
            if greased {
                available.push(VersionSlot::Grease);
            }
            VersionInformation {
                chosen: 1,
                available,
                shuffle_available: greased,
            }
        }),
        google_connection_options: t
            .google_connection_options
            .clone()
            .filter(|options| !options.is_empty()),
        grease_params: Param::Stack,
        extra: Vec::new(),
        extra_tail: Vec::new(),
        order: TpOrder::Shuffle,
    })
}

fn http2(h: &ChromeH2) -> Result<Http2Profile, ProfileError> {
    let mut order = [PseudoHeader::Method; 4];
    if h.pseudo_header_order.len() != 4 {
        return Err(err("pseudo-header order must name four fields"));
    }
    for (slot, name) in order.iter_mut().zip(&h.pseudo_header_order) {
        *slot = PseudoHeader::from_wire_name(name).ok_or_else(|| err("unknown pseudo-header"))?;
    }
    Ok(Http2Profile {
        settings: h.settings.iter().map(|s| (s.id, s.value)).collect(),
        connection_window_increment: h.connection_window_increment,
        stream_window_increment: None,
        pseudo_header_order: order,
        first_stream_id: 1,
        requests: vec![RequestShape {
            kind: RequestKind::FetchPost,
            header_order: h.header_order.clone(),
            priority: h.headers_priority.as_ref().map(|p| NeutralPriority {
                exclusive: p.exclusive,
                dependency: p.dependency,
                weight: p.weight,
            }),
            accept: Some("*/*".to_owned()),
        }],
    })
}

/// The inverse of `to_browser_profile`, for the round-trip test and for
/// consumers that still take `ChromeProfile`.
pub fn to_chrome_profile(b: &BrowserProfile) -> Result<ChromeProfile, ProfileError> {
    if b.family != Family::Chrome || b.schema != 1 {
        return Err(err("only Chrome schema 1 converts back to ChromeProfile"));
    }
    let ua = |os| {
        b.identity
            .headed_user_agent(os)
            .map(str::to_owned)
            .ok_or_else(|| err("Chrome schema 1 needs Windows, macOS and Linux agents"))
    };
    let t = &b.tls.hello;
    let q = &b.quic.hello;
    let names = |list: &[CertCompression]| -> Vec<String> {
        list.iter().map(|m| m.name().to_owned()).collect()
    };
    Ok(ChromeProfile {
        schema: 1,
        measured_chrome: b.version.clone(),
        measured_on: b.measured_on.clone(),
        user_agent: UserAgent {
            major: b.identity.major,
            windows: ua(ClientOs::Windows)?,
            macos: ua(ClientOs::Macos)?,
            linux: ua(ClientOs::Linux)?,
        },
        tls: TlsProfile {
            grease: !t.grease.is_none(),
            permute_extensions: t.extension_order == ExtensionOrder::Permute,
            ech_grease: t.ech_grease != EchGreasePlan::Off,
            ocsp_stapling: t.ocsp_stapling,
            signed_cert_timestamps: t.signed_cert_timestamps,
            alps_new_codepoint: t.alps.as_ref().is_some_and(|a| a.new_codepoint),
            tls13_ciphers: t.tls13_ciphers.clone(),
            tls12_ciphers: t.tls12_ciphers.iter().map(|c| c.name.clone()).collect(),
            groups: t.groups.clone(),
            signature_algorithms: t.signature_algorithms.clone(),
            cert_compression: names(&t.cert_compression),
            alpn_http11: b.tls.carrier_alpn_http11.clone(),
            alpn_h2: b.tls.carrier_alpn_h2.clone(),
            alpn_h2_http11: t.alpn.clone(),
            opaque_extensions: t
                .opaque_extensions
                .iter()
                .map(|e| OpaqueExtension {
                    id: e.id,
                    body: e.body.clone(),
                })
                .collect(),
        },
        quic: QuicProfile {
            grease: !q.grease.is_none(),
            permute_extensions: q.extension_order == ExtensionOrder::Permute,
            ech_grease: q.ech_grease != EchGreasePlan::Off,
            ocsp_stapling: q.ocsp_stapling,
            signed_cert_timestamps: q.signed_cert_timestamps,
            alps_new_codepoint: q.alps.as_ref().is_some_and(|a| a.new_codepoint),
            tls13_ciphers: q.tls13_ciphers.clone(),
            groups: q.groups.clone(),
            signature_algorithms: q.signature_algorithms.clone(),
            cert_compression: names(&q.cert_compression),
            alpn: q.alpn.clone(),
            transport: back_transport(&b.quic.transport, b.quic.initial.scid_len),
        },
        http2: back_http2(&b.http2)?,
    })
}

fn back_transport(t: &QuicTransportPlan, scid_len: u8) -> QuicTransport {
    let opt = |p: &Param<u64>| match p {
        Param::Value(v) => Some(*v),
        Param::Absent | Param::Stack => None,
    };
    let stack = |p: &Param<u64>| matches!(p, Param::Stack);
    let flow = |v: u64| (v != 0).then_some(v);
    QuicTransport {
        apply: t.apply,
        initial_max_data: flow(t.initial_max_data),
        initial_max_stream_data: flow(t.initial_max_stream_data_bidi_local),
        initial_max_streams_bidi: opt(&t.initial_max_streams_bidi),
        initial_max_streams_uni: opt(&t.initial_max_streams_uni),
        max_idle_timeout_ms: opt(&t.max_idle_timeout_ms),
        max_ack_delay_ms: opt(&t.max_ack_delay_ms),
        max_datagram_frame_size: Some(t.max_datagram_frame_size.unwrap_or(0)),
        version_information: Some(t.version_information.is_some()),
        version_information_grease: Some(
            t.version_information
                .as_ref()
                .is_some_and(|v| v.available.contains(&VersionSlot::Grease)),
        ),
        google_connection_options: Some(t.google_connection_options.clone().unwrap_or_default()),
        grease_quic_bit: Some(t.grease_quic_bit),
        source_connection_id_length: Some(scid_len),
        retain_active_connection_id_limit: Some(stack(&t.active_connection_id_limit)),
        retain_min_ack_delay: Some(matches!(t.min_ack_delay, Param::Stack)),
        retain_google_initial_rtt: Some(stack(&t.google_initial_rtt)),
        max_ack_delay_present: Some(!matches!(t.max_ack_delay_ms, Param::Absent)),
    }
}

fn back_http2(h: &Http2Profile) -> Result<ChromeH2, ProfileError> {
    let post = h
        .request(RequestKind::FetchPost)
        .ok_or_else(|| err("Chrome schema 1 carries exactly the fetch POST shape"))?;
    Ok(ChromeH2 {
        connection_window_increment: h.connection_window_increment,
        pseudo_header_order: h
            .pseudo_header_order
            .iter()
            .map(|p| p.wire_name().to_owned())
            .collect(),
        header_order: post.header_order.clone(),
        headers_priority: post.priority.map(|p| HeadersPriority {
            exclusive: p.exclusive,
            dependency: p.dependency,
            weight: p.weight,
        }),
        settings: h
            .settings
            .iter()
            .map(|(id, value)| Http2Setting {
                id: *id,
                value: *value,
            })
            .collect(),
    })
}
