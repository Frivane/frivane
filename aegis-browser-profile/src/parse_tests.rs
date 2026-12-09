//! E2: the shared schema 2 parser. The sample uses every enum form of the
//! interface (unit string, one-key table, struct variant) so a change of the
//! TOML layout shows up here before it reaches a family crate.

use crate::parse::{parse_profile, MAX_PROFILE_TEXT};
use crate::schema::{
    CertCompression, CidLen, CipherSupport, CryptoLayout, EchAead, EchGreasePlan, EchLen,
    EngineVersionSource, ExtSlot, ExtensionOrder, MinAckDelay, PacketNumberStart, Param,
    PseudoHeader, TpOrder, UaForm, VersionSlot,
};
use crate::{ClientOs, Family, RequestKind};

const SAMPLE: &str = r#"
schema = 2
family = "opera"
version = "140.0.6074.18"
engine_version = "157.0.8103.39"
engine_version_source = "bundle-not-wire"
measured_on = "2026-11-16"
qualified = false
not_captured = ["h3"]

[identity]
major = 140
brands = [{ name = "Chromium", version = "157" }]
accept_language = "en-US,en;q=0.9"

[[identity.user_agents]]
os = "macos"
form = "headless"
value = "Mozilla/5.0 test"

[tls]
carrier_alpn_http11 = ["http/1.1"]
carrier_alpn_h2 = ["h2"]

[tls.hello]
tls13_ciphers = ["TLS_AES_128_GCM_SHA256"]
tls12_ciphers = [
  { name = "ECDHE-ECDSA-AES128-GCM-SHA256", support = "negotiable" },
  { name = "DES-CBC3-SHA", support = "advertise_only" },
]
groups = ["X25519MLKEM768", "X25519", "P-256"]
key_shares = ["X25519MLKEM768", "X25519", "P-256"]
x25519_shared_with_hybrid = true
advertise_only_groups = []
signature_algorithms = [0x0403, 0x0805]
signature_algorithms_wire = [0x0403, 0x0805, 0x0805]
grease = { cipher = true, extensions = 2, group = true, version = true, key_share = true, signature_algorithm = false, quic_transport_param = false }
extension_order = { fixed = [{ id = 0x0000 }, "grease", { id = 0x0017 }] }
ech_grease = { explicit = { aead = "random_per_connection", payload_len = { fixed = 240 } } }
alpn = ["h2", "http/1.1"]
alps = { new_codepoint = true, protocols = ["h2"] }
cert_compression = ["zlib", "brotli"]
ocsp_stapling = true
signed_cert_timestamps = false
session_ticket = true
record_size_limit = 16385
delegated_credentials = [0x0403]
opaque_extensions = [{ id = 0xca34, body = "00ff" }]

[quic.hello]
tls13_ciphers = ["TLS_AES_128_GCM_SHA256"]
tls12_ciphers = []
groups = ["X25519"]
key_shares = ["X25519"]
x25519_shared_with_hybrid = false
advertise_only_groups = []
signature_algorithms = [0x0403]
grease = { cipher = false, extensions = 0, group = false, version = false, key_share = false, signature_algorithm = false, quic_transport_param = false }
extension_order = { permute_with_fixed_tail = [0x0039, 0xfe0d] }
ech_grease = { explicit = { aead = "aes128_gcm", payload_len = { by_sni = { with_sni = 240, without_sni = 208 } } } }
alpn = ["h3"]
cert_compression = []
ocsp_stapling = false
signed_cert_timestamps = false
session_ticket = false
delegated_credentials = []
opaque_extensions = []

[quic.transport]
apply = true
max_idle_timeout_ms = { value = 30000 }
max_udp_payload_size = "stack"
initial_max_data = 1
initial_max_stream_data_bidi_local = 2
initial_max_stream_data_bidi_remote = 3
initial_max_stream_data_uni = 4
initial_max_streams_bidi = { value = 100 }
initial_max_streams_uni = "absent"
max_ack_delay_ms = "absent"
active_connection_id_limit = { value = 8 }
min_ack_delay = { value = { codepoint = 0xff02de1a, micros = 1000 } }
grease_quic_bit = true
google_initial_rtt = "stack"
max_datagram_frame_size = 65535
version_information = { chosen = 1, available = ["grease", "v2", "v1"], shuffle_available = false }
google_connection_options = "ORIG"
grease_params = "absent"
extra = [{ id = 0x1d, body = "" }]
extra_tail = [{ id = 0xff080808, body = "07" }]
order = { rotate_among = { ids = [4, 5, 6], starts = [0, 2] } }

[quic.initial]
dcid_len = { neqo_biased = { min = 8, max = 20 } }
scid_len = 3
first_packet_number = { range = [4, 595] }
datagram_size = 1252
padding = "zeros_after_packet"
crypto_layout = "gecko_tail_head_middle"

[http2]
settings = [[1, 65536], [9, 1]]
connection_window_increment = 12517377
stream_window_increment = 12451840
pseudo_header_order = ["method", "path", "authority", "scheme"]
first_stream_id = 3

[[http2.requests]]
kind = "navigation"
accept = "text/html"
header_order = ["user-agent", "accept"]
priority = { exclusive = false, dependency = 0, weight = 41 }

[[http2.requests]]
kind = "image"
header_order = ["accept"]
"#;

fn refused(from: &str, to: &str) -> String {
    let text = SAMPLE.replacen(from, to, 1);
    assert_ne!(text, SAMPLE, "edit anchor {from:?} not found");
    match parse_profile(&text) {
        Ok(_) => panic!("accepted after {from:?} -> {to:?}"),
        Err(e) => e.0,
    }
}

#[test]
fn sample_parses_every_enum_form() {
    let p = parse_profile(SAMPLE).unwrap();
    assert_eq!(p.family, Family::Opera);
    assert_eq!(
        p.engine_version_source,
        Some(EngineVersionSource::BundleNotWire)
    );
    assert!(!p.qualified);
    assert_eq!(p.identity.user_agents[0].os, ClientOs::Macos);
    assert_eq!(p.identity.user_agents[0].form, UaForm::Headless);
    assert_eq!(p.identity.accept_encoding, None);
    let t = &p.tls.hello;
    assert_eq!(t.tls12_ciphers[1].support, CipherSupport::AdvertiseOnly);
    assert_eq!(
        t.signature_algorithms_wire.as_deref(),
        Some(&[0x0403, 0x0805, 0x0805][..])
    );
    assert_eq!(
        t.extension_order,
        ExtensionOrder::Fixed(vec![ExtSlot::Id(0), ExtSlot::Grease, ExtSlot::Id(0x17)])
    );
    assert_eq!(
        t.ech_grease,
        EchGreasePlan::Explicit {
            aead: EchAead::RandomPerConnection,
            payload_len: EchLen::Fixed(240)
        }
    );
    assert_eq!(
        t.cert_compression,
        [CertCompression::Zlib, CertCompression::Brotli]
    );
    assert_eq!(t.opaque_extensions[0].body, [0x00, 0xff]);
    let q = &p.quic.hello;
    assert_eq!(
        q.extension_order,
        ExtensionOrder::PermuteWithFixedTail(vec![0x39, 0xfe0d])
    );
    assert!(q.alps.is_none() && q.record_size_limit.is_none());
    let tp = &p.quic.transport;
    assert_eq!(tp.max_udp_payload_size, Param::Stack);
    assert_eq!(tp.initial_max_streams_uni, Param::Absent);
    assert_eq!(
        tp.min_ack_delay,
        Param::Value(MinAckDelay {
            codepoint: 0xff02_de1a,
            micros: 1000
        })
    );
    assert_eq!(
        tp.version_information.as_ref().unwrap().available,
        [VersionSlot::Grease, VersionSlot::V2, VersionSlot::V1]
    );
    assert_eq!(tp.extra, [(0x1d, Vec::new())]);
    assert_eq!(tp.extra_tail, [(0xff08_0808, vec![7])]);
    assert_eq!(
        tp.order,
        TpOrder::RotateAmong {
            ids: vec![4, 5, 6],
            starts: vec![0, 2]
        }
    );
    let init = &p.quic.initial;
    assert_eq!(init.dcid_len, CidLen::NeqoBiased { min: 8, max: 20 });
    assert_eq!(init.first_packet_number, PacketNumberStart::Range(4, 595));
    assert_eq!(init.crypto_layout, CryptoLayout::GeckoTailHeadMiddle);
    let h2 = &p.http2;
    assert_eq!(h2.settings, [(1, 65536), (9, 1)]);
    assert_eq!(h2.pseudo_header_order[1], PseudoHeader::Path);
    assert_eq!(h2.requests[1].kind, RequestKind::Image);
    assert!(h2.requests[1].priority.is_none() && h2.requests[1].accept.is_none());
}

#[test]
fn unknown_keys_and_variants_are_errors() {
    refused("qualified = false", "qualified = false\nqualifed = true");
    refused("form = \"headless\"", "form = \"headless\"\nshape = 1");
    refused("padding = \"zeros_after_packet\"", "padding = \"zeros\"");
    refused("starts = [0, 2]", "starts = [0, 2], offsets = [1]");
    refused("min = 8, max = 20", "min = 8, max = 20, bias = 1");
    refused("kind = \"image\"", "kind = \"picture\"");
}

#[test]
fn schema_version_and_family_form_are_checked() {
    assert!(refused("schema = 2", "schema = 1").contains("schema 2"));
    refused("version = \"140.0.6074.18\"", "version = \"140.0.6074\"");
    refused(
        "version = \"140.0.6074.18\"",
        "version = \"140.0.06074.18\"",
    );
    refused("family = \"opera\"", "family = \"firefox\"");
    refused("engine_version_source = \"bundle-not-wire\"\n", "");
    refused(
        "measured_on = \"2026-11-16\"",
        "measured_on = \"16.11.2026\"",
    );
    refused("not_captured = [\"h3\"]", "not_captured = [\"h3\", \"h3\"]");
}

#[test]
fn code_points_are_checked() {
    refused("support = \"advertise_only\"", "support = \"negotiable\"");
    refused("\"DES-CBC3-SHA\"", "\"RC4-SHA\"");
    refused(
        "tls13_ciphers = [\"TLS_AES_128_GCM_SHA256\"]",
        "tls13_ciphers = [\"AES128-SHA\"]",
    );
    refused("groups = [\"X25519\"]", "groups = [\"X448\"]");
    refused("key_shares = [\"X25519\"]", "key_shares = [\"P-256\"]");
    refused(
        "signature_algorithms = [0x0403, 0x0805]",
        "signature_algorithms = [0x0403, 0x0403]",
    );
    refused(
        "signature_algorithms = [0x0403]",
        "signature_algorithms = [0x1234]",
    );
    refused("body = \"00ff\"", "body = \"00FF\"");
    refused("body = \"07\"", "body = \"7\"");
}

#[test]
fn consistency_is_checked() {
    refused("x25519_shared_with_hybrid = false\n", "");
    refused("starts = [0, 2]", "starts = [0, 3]");
    refused("extra = [{ id = 0x1d", "extra = [{ id = 0xff080808");
    refused("first_stream_id = 3", "first_stream_id = 2");
    refused("kind = \"image\"", "kind = \"navigation\"");
    refused("[9, 1]]", "[1, 1]]");
    refused("extensions = 2", "extensions = 1");
}

#[test]
fn missing_x25519_comparison_needs_not_captured() {
    let text = SAMPLE
        .replacen("x25519_shared_with_hybrid = false\n", "", 1)
        .replacen(
            "not_captured = [\"h3\"]",
            "not_captured = [\"h3\", \"x25519_shared_with_hybrid\"]",
            1,
        );
    let p = parse_profile(&text).unwrap();
    assert_eq!(p.quic.hello.x25519_shared_with_hybrid, None);
}

#[test]
fn oversized_text_is_refused_before_toml() {
    let text = format!("{SAMPLE}#{}", " ".repeat(MAX_PROFILE_TEXT));
    assert!(parse_profile(&text).unwrap_err().0.contains("64 KiB"));
}
