//! The TCP TLS plan reproduces every captured Safari, WKWebView and
//! URLSession ClientHello, apart from per-connection random values.
mod common;

use aegis_browser_profile::{CipherSupport, FamilyRules, TlsPlan, Transport};
use aegis_family_safari::tls::{stack_extension_order, PATCH_AWS_LC_WIRE_CONTROLS};
use aegis_family_safari::{codepoints, SafariRules};
use common::{is_grease, parse_record, profile, records, slots, u16_list, Hello};

fn plan() -> TlsPlan {
    SafariRules::tls_plan(&profile(), Transport::Tcp)
}

fn tls12_wire(plan: &TlsPlan) -> Vec<u16> {
    let all = [
        ("ECDHE-ECDSA-AES256-GCM-SHA384", 0xc02c),
        ("ECDHE-ECDSA-AES128-GCM-SHA256", 0xc02b),
        ("ECDHE-ECDSA-CHACHA20-POLY1305", 0xcca9),
        ("ECDHE-RSA-AES256-GCM-SHA384", 0xc030),
        ("ECDHE-RSA-AES128-GCM-SHA256", 0xc02f),
        ("ECDHE-RSA-CHACHA20-POLY1305", 0xcca8),
        ("ECDHE-ECDSA-AES256-SHA", 0xc00a),
        ("ECDHE-ECDSA-AES128-SHA", 0xc009),
        ("ECDHE-RSA-AES256-SHA", 0xc014),
        ("ECDHE-RSA-AES128-SHA", 0xc013),
        ("AES256-GCM-SHA384", 0x009d),
        ("AES128-GCM-SHA256", 0x009c),
        ("AES256-SHA", 0x0035),
        ("AES128-SHA", 0x002f),
    ];
    plan.hello
        .tls12_ciphers
        .iter()
        .map(|e| {
            all.iter()
                .chain(codepoints::TRIPLE_DES_SUITES.iter())
                .find(|(name, _)| *name == e.name)
                .map(|(_, id)| *id)
                .expect("known suite name")
        })
        .collect()
}

fn assert_matches_plan(hello: &Hello, plan: &TlsPlan, with_sni: bool) {
    let order = stack_extension_order(&plan.hello, Transport::Tcp, with_sni);
    assert_eq!(hello.order(), slots(&order));
    assert_eq!(hello.session_id_len, 32);
    assert!(is_grease(hello.ciphers[0]), "cipher GREASE first");
    let mut wire = vec![0x1302, 0x1303, 0x1301];
    wire.extend(tls12_wire(plan));
    assert_eq!(hello.ciphers[1..], wire[..]);
    let sigalgs = u16_list(hello.ext(0x000d).unwrap());
    assert_eq!(
        Some(&sigalgs),
        plan.hello.signature_algorithms_wire.as_ref(),
        "exact wire list, repeat included"
    );
    assert!(
        !sigalgs.iter().any(|s| is_grease(*s)),
        "no signature GREASE"
    );
    // compress_certificate: one-byte length, then zlib (1).
    assert_eq!(hello.ext(0x001b).unwrap(), &[2, 0, 1]);
    assert_eq!(hello.ext(0x0010).unwrap(), b"\x00\x0c\x02h2\x08http/1.1");
    assert_eq!(hello.ext(0x0005).unwrap(), &[1, 0, 0, 0, 0]);
    for forbidden in codepoints::FORBIDDEN_EXTENSIONS {
        assert!(hello.ext(forbidden).is_none(), "0x{forbidden:04x} present");
    }
    let grease_bodies: Vec<&[u8]> = hello
        .extensions
        .iter()
        .filter(|(k, _)| is_grease(*k))
        .map(|(_, b)| b.as_slice())
        .collect();
    let expected: [&[u8]; 2] = [&[], &[0]];
    assert_eq!(grease_bodies, expected, "GREASE first empty, last one byte");
}

#[test]
fn safari_sni_hellos_match_the_plan() {
    let hellos = records(common::SAFARI_SNI);
    assert_eq!(hellos.len(), 10);
    for record in hellos {
        let hello = parse_record(&record);
        assert!(hello.ext(0x0000).is_some());
        assert_matches_plan(&hello, &plan(), true);
    }
}

#[test]
fn safari_ip_hellos_match_the_plan_without_sni() {
    let hellos = records(common::SAFARI_IP);
    assert_eq!(hellos.len(), 2);
    for record in hellos {
        let hello = parse_record(&record);
        assert!(hello.ext(0x0000).is_none());
        assert_matches_plan(&hello, &plan(), false);
    }
}

/// Safari's hello is the OS stack's: WKWebView and URLSession send the same.
#[test]
fn webkit_and_urlsession_send_the_safari_hello() {
    for text in [common::WEBKIT_TCP, common::URLSESSION_TCP] {
        for record in records(text) {
            let hello = parse_record(&record);
            let sni = hello.ext(0x0000).is_some();
            assert_matches_plan(&hello, &plan(), sni);
        }
    }
}

#[test]
fn tcp_plan_needs_the_wire_controls_patch_and_3des_is_advertise_only() {
    let plan = plan();
    assert_eq!(plan.required_stack_patches, [PATCH_AWS_LC_WIRE_CONTROLS]);
    let advertise_only: Vec<&str> = plan
        .hello
        .tls12_ciphers
        .iter()
        .filter(|e| matches!(e.support, CipherSupport::AdvertiseOnly))
        .map(|e| e.name.as_str())
        .collect();
    let triple_des: Vec<&str> = codepoints::TRIPLE_DES_SUITES
        .iter()
        .map(|(n, _)| *n)
        .collect();
    assert_eq!(advertise_only, triple_des);
    assert!(!plan.hello.session_ticket && plan.hello.alps.is_none());
    assert_eq!(plan.carrier_alpn_h2, ["h2"]);
}
