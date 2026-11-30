//! Live Chrome 157 QUIC Initial against the enrolled Chrome-class flight.
//!
//! The namespace lab server speaks HTTP/2 and sends no Alt-Svc, so it cannot
//! complete HTTP/3. Chrome for Testing is pointed at an unanswered UDP socket
//! with `--origin-to-force-quic-on`. The Initial is decrypted with the RFC
//! 9001 keys of its cleartext DCID. That is a live ClientHello, not a finished
//! HTTP/3 session. `AEGIS_CHROME_BIN` is the already unpacked browser.

use super::enrolled_h3_client_config;
use aegis_core::{RelaySettings, RelayTlsBackend};
use aegis_quic_boring::fingerprint::clienthello::{parse, ClientHello};
use aegis_quic_boring::fingerprint::initial_packet::{
    decode_coalesced_client_initials, CryptoStream,
};
use aegis_quic_boring::fingerprint::ja4::{compute, Transport};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::net::UdpSocket;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const QUIC_TRANSPORT_PARAMETERS: u16 = 57;
const KEY_SHARE: u16 = 51;

struct Flight {
    hello: ClientHello,
    message: Vec<u8>,
}

fn read_flight(socket: &UdpSocket, budget: Duration) -> Flight {
    let deadline = std::time::Instant::now() + budget;
    let mut stream = CryptoStream::new();
    let mut buf = vec![0u8; 65_535];
    let mut datagrams = 0usize;
    let mut initials = 0usize;
    while std::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        socket
            .set_read_timeout(Some(remaining.max(Duration::from_millis(50))))
            .unwrap();
        let Ok(len) = socket.recv(&mut buf) else {
            continue;
        };
        datagrams += 1;
        let Ok(packets) = decode_coalesced_client_initials(&buf[..len]) else {
            continue;
        };
        for packet in &packets {
            initials += 1;
            stream.push_packet(packet);
        }
        if let Some(message) = stream.complete_message() {
            let message = message.to_vec();
            let hello = parse(&message).expect("parse ClientHello");
            return Flight { hello, message };
        }
    }
    panic!("no complete QUIC ClientHello ({datagrams} datagrams, {initials} Initials)");
}

struct KillChild(Child);

impl Drop for KillChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn chrome_flight(binary: &str) -> Flight {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind chrome socket");
    let port = socket.local_addr().unwrap().port();
    let profile = tempfile::tempdir().expect("chrome profile");
    let stderr_path = profile.path().join("stderr.txt");
    let stderr = File::create(&stderr_path).expect("chrome stderr");
    let child = KillChild(
        Command::new(binary)
            .args([
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-extensions",
                "--disable-sync",
                "--disable-background-networking",
                "--disable-component-update",
                "--ignore-certificate-errors",
                "--disable-crash-reporter",
                "--disable-breakpad",
                "--no-proxy-server",
                "--enable-quic",
                &format!("--user-data-dir={}", profile.path().display()),
                &format!("--origin-to-force-quic-on=127.0.0.1:{port}"),
                &format!("https://127.0.0.1:{port}/"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr))
            .spawn()
            .expect("spawn Chrome for Testing"),
    );
    let flight = catch_unwind(AssertUnwindSafe(|| {
        read_flight(&socket, Duration::from_secs(25))
    }));
    drop(child);
    match flight {
        Ok(flight) => flight,
        Err(payload) => {
            let err = std::fs::read_to_string(&stderr_path).unwrap_or_default();
            let tail = err
                .char_indices()
                .rev()
                .nth(1_500)
                .map(|(index, _)| &err[index..])
                .unwrap_or(err.as_str());
            eprintln!("chrome_stderr_tail:{tail}");
            resume_unwind(payload);
        }
    }
}

async fn enrolled_flight() -> Flight {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = crate::carrier::local_auth_tests::IdentityFixture::new().unwrap();
    let settings = RelaySettings {
        server: "127.0.0.1:9".into(),
        server_name: "127.0.0.1".into(),
        ca_cert: Some(fixture.outer_ca.clone()),
        inner_tls: Some(fixture.client.clone()),
        auth_token: String::new(),
        tls_backend: RelayTlsBackend::ChromeLikeExperimental,
        ..RelaySettings::default()
    };
    let authority = aegis_client::relay_endpoint_policy::transport_authority_for_host(
        "127.0.0.1",
        "server_name",
    )
    .unwrap();
    assert!(!authority.send_sni);
    let mut config = enrolled_h3_client_config(&settings, &authority).unwrap();
    config
        .transport_config(super::super::masque::masque_transport_config(&settings, None).unwrap());
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let std_socket = socket.try_clone().unwrap();
    // The endpoint `dial_enrolled_quic` builds: the Chrome QUIC transport
    // rewrite refuses Quinn's default source CID before any Initial.
    let client_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    client_socket.set_nonblocking(true).unwrap();
    let mut endpoint = quinn::Endpoint::new(
        aegis_client::prepared_enrolled_quic::enrolled_quic_endpoint_config_for_selection(
            settings.browser_profile_id.as_deref(),
        )
        .unwrap(),
        None,
        client_socket,
        std::sync::Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    endpoint.set_default_client_config(config);
    let connecting = endpoint.connect(address, "127.0.0.1").unwrap();
    let flight =
        tokio::task::spawn_blocking(move || read_flight(&std_socket, Duration::from_secs(10)))
            .await
            .unwrap();
    drop(connecting);
    endpoint.close(quinn::VarInt::from_u32(0), b"capture done");
    flight
}

fn extension_body(message: &[u8], kind: u16) -> Option<&[u8]> {
    if message.first().copied() != Some(1) || message.len() < 4 {
        return None;
    }
    let hs_len = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
    let body = message.get(4..4 + hs_len)?;
    let mut offset = 34usize;
    let session = usize::from(*body.get(offset)?);
    offset += 1 + session;
    let suites = u16::from_be_bytes(body.get(offset..offset + 2)?.try_into().ok()?) as usize;
    offset += 2 + suites;
    let compression = usize::from(*body.get(offset)?);
    offset += 1 + compression;
    let ext_len = u16::from_be_bytes(body.get(offset..offset + 2)?.try_into().ok()?) as usize;
    offset += 2;
    let ext_end = offset + ext_len;
    if ext_end > body.len() {
        return None;
    }
    while offset + 4 <= ext_end {
        let id = u16::from_be_bytes([body[offset], body[offset + 1]]);
        let len = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
        offset += 4;
        let data = body.get(offset..offset + len)?;
        offset += len;
        if id == kind {
            return Some(data);
        }
    }
    None
}

fn key_share_groups(message: &[u8]) -> Vec<u16> {
    let Some(mut data) = extension_body(message, KEY_SHARE) else {
        return Vec::new();
    };
    if data.len() < 2 {
        return Vec::new();
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    data = data.get(2..2 + list_len).unwrap_or(&[]);
    let mut groups = Vec::new();
    let mut offset = 0usize;
    while offset + 4 <= data.len() {
        let group = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let key_len = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;
        offset += 4 + key_len;
        groups.push(group);
    }
    groups
}

fn quic_varint(data: &[u8], offset: usize) -> Option<(u64, usize)> {
    let first = *data.get(offset)?;
    let len = 1usize << (first >> 6);
    let bytes = data.get(offset..offset + len)?;
    let mut raw = 0u64;
    for byte in bytes {
        raw = (raw << 8) | u64::from(*byte);
    }
    Some((raw & ((1u64 << (8 * len - 2)) - 1), offset + len))
}

/// Chrome grease transport parameters are `27 + 31 * N`.
fn grease_transport_id(id: u64) -> bool {
    id >= 27 && (id - 27).is_multiple_of(31)
}

fn transport_parameters(message: &[u8]) -> BTreeMap<u64, Vec<u8>> {
    let data = extension_body(message, QUIC_TRANSPORT_PARAMETERS).expect("transport parameters");
    let mut offset = 0usize;
    let mut out = BTreeMap::new();
    while offset < data.len() {
        let (id, next) = quic_varint(data, offset).expect("parameter id");
        let (len, next) = quic_varint(data, next).expect("parameter length");
        let end = next + len as usize;
        let value = data.get(next..end).expect("parameter value").to_vec();
        out.insert(id, value);
        offset = end;
    }
    out
}

fn varint_value(bytes: &[u8]) -> Option<u64> {
    let (value, consumed) = quic_varint(bytes, 0)?;
    (consumed == bytes.len()).then_some(value)
}

fn notable_ids(params: &BTreeMap<u64, Vec<u8>>) -> BTreeSet<u64> {
    params
        .keys()
        .copied()
        .filter(|id| *id != 0x0f && !grease_transport_id(*id))
        .collect()
}

fn varint_param(params: &BTreeMap<u64, Vec<u8>>, id: u64) -> u64 {
    varint_value(params.get(&id).unwrap_or_else(|| panic!("missing {id:#x}")))
        .unwrap_or_else(|| panic!("{id:#x} is not one varint"))
}

/// The lab HTTP server cannot offer HTTP/3. This compares a live Chrome
/// Initial, forced onto UDP and left unanswered, with the enrolled flight.
#[tokio::test]
#[ignore = "needs Chrome for Testing in AEGIS_CHROME_BIN; not a completed HTTP/3 session"]
async fn live_chrome_initial_matches_the_enrolled_quic_flight() {
    let binary = std::env::var("AEGIS_CHROME_BIN").expect("AEGIS_CHROME_BIN");
    assert!(
        std::path::Path::new(&binary).is_file(),
        "chrome binary missing: {binary}"
    );
    let chrome = tokio::task::spawn_blocking(move || chrome_flight(&binary))
        .await
        .unwrap();
    let enrolled = enrolled_flight().await;

    let chrome_ja4 = compute(&chrome.hello, Transport::Quic);
    let enrolled_ja4 = compute(&enrolled.hello, Transport::Quic);
    println!("reference_kind=live_chrome_157_initial_force_quic_on_unanswered_udp");
    println!("live_http3=false");
    println!("lab_alt_svc=false");
    println!("chrome_ja4={chrome_ja4}");
    println!("enrolled_ja4={enrolled_ja4}");
    println!(
        "chrome_ext={:04x?} enrolled_ext={:04x?}",
        chrome.hello.real_extensions(),
        enrolled.hello.real_extensions()
    );
    println!(
        "chrome_key_share={:04x?} enrolled_key_share={:04x?}",
        key_share_groups(&chrome.message),
        key_share_groups(&enrolled.message)
    );
    let chrome_tp = transport_parameters(&chrome.message);
    let enrolled_tp = transport_parameters(&enrolled.message);
    for (label, params) in [("chrome", &chrome_tp), ("enrolled", &enrolled_tp)] {
        for (id, value) in params {
            if let Some(parsed) = varint_value(value) {
                println!("{label}_tp {id:#x} = {parsed}");
            } else {
                println!("{label}_tp {id:#x} = {value:02x?}");
            }
        }
    }

    // Both sides permute built-in extensions, so one pair of flights is
    // compared as a set, the way JA4 sorts extension ids. The two opaque
    // extensions must be present with the profile bodies. AWS-LC still
    // appends them after the built-ins; that order is not this assertion.
    let mut chrome_ext = chrome.hello.real_extensions();
    let mut enrolled_ext = enrolled.hello.real_extensions();
    chrome_ext.sort_unstable();
    enrolled_ext.sort_unstable();

    assert_eq!(chrome.hello.server_name, None);
    assert_eq!(enrolled.hello.server_name, None);
    assert_eq!(enrolled.hello.max_version(), chrome.hello.max_version());
    assert_eq!(
        enrolled.hello.real_cipher_suites(),
        chrome.hello.real_cipher_suites()
    );
    assert_eq!(
        enrolled.hello.supported_groups, chrome.hello.supported_groups,
        "supported_groups"
    );
    assert_eq!(
        enrolled.hello.signature_algorithms, chrome.hello.signature_algorithms,
        "signature_algorithms"
    );
    assert_eq!(enrolled.hello.alpn, chrome.hello.alpn);
    assert_eq!(
        key_share_groups(&enrolled.message),
        key_share_groups(&chrome.message),
        "key_share groups"
    );
    assert_eq!(
        chrome_ext, enrolled_ext,
        "extension set, including 0x12e0 and TrustAnchorIDs 0xca34"
    );
    let profile = &aegis_chrome_profile::chrome_stable().tls.opaque_extensions;
    for extension in profile {
        let chrome_body = extension_body(&chrome.message, extension.id);
        let enrolled_body = extension_body(&enrolled.message, extension.id);
        assert_eq!(
            enrolled_body,
            Some(extension.body.as_slice()),
            "{:#06x} must be the profile body",
            extension.id
        );
        assert_eq!(
            enrolled_body, chrome_body,
            "{:#06x} body differs from live Chrome",
            extension.id
        );
    }
    assert_eq!(enrolled_ja4.b, chrome_ja4.b, "JA4 cipher hash");
    assert_eq!(chrome_ja4.a, "q13i0312h3");
    assert_eq!(enrolled_ja4.a, chrome_ja4.a, "JA4 header");
    assert_eq!(
        enrolled_ja4.to_string(),
        chrome_ja4.to_string(),
        "JA4 must match once the opaque extensions are sent"
    );

    // Profile flow-control limits. max_ack_delay and ack_delay_exponent stay
    // absent on both, which is the default. Grease ids (31*N+27) and
    // initial_source_connection_id are per flight.
    const SHARED: [u64; 8] = [0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09];
    for id in SHARED {
        assert_eq!(
            varint_param(&enrolled_tp, id),
            varint_param(&chrome_tp, id),
            "{id:#x}"
        );
    }
    assert_eq!(varint_param(&chrome_tp, 0x01), 30_000);
    assert_eq!(varint_param(&chrome_tp, 0x03), 1_472);
    assert_eq!(varint_param(&chrome_tp, 0x04), 15_728_640);
    assert_eq!(varint_param(&chrome_tp, 0x05), 6_291_456);
    assert_eq!(varint_param(&chrome_tp, 0x06), 6_291_456);
    assert_eq!(varint_param(&chrome_tp, 0x07), 6_291_456);
    assert_eq!(varint_param(&chrome_tp, 0x08), 100);
    assert_eq!(varint_param(&chrome_tp, 0x09), 103);
    assert!(!chrome_tp.contains_key(&0x0a) && !enrolled_tp.contains_key(&0x0a));
    assert!(!chrome_tp.contains_key(&0x0b) && !enrolled_tp.contains_key(&0x0b));

    // Chrome 157's notable set, measured on an unanswered Initial. Quinn's
    // extras (active_connection_id_limit, grease_quic_bit, min_ack_delay) are
    // removed before the bytes reach BoringSSL. version_information is
    // version 1 plus one grease version, so its bytes are not equal across
    // flights; the shape is.
    for params in [&chrome_tp, &enrolled_tp] {
        assert!(!params.contains_key(&0x0e), "active_connection_id_limit");
        assert!(!params.contains_key(&0x2ab2), "grease_quic_bit");
        assert!(!params.contains_key(&0xff04_de1b), "min_ack_delay");
        assert_eq!(
            varint_param(params, 0x20),
            65_536,
            "max_datagram_frame_size"
        );
        assert_eq!(
            params.get(&0x3128).map(Vec::as_slice),
            Some(&b"ORIGNOIP"[..])
        );
        assert_chrome_version_information(params.get(&0x11).expect("version_information"));
        assert!(params.contains_key(&0x0f), "initial_source_connection_id");
        assert_eq!(grease_parameter_count(params), 1);
    }
    let mut notable: BTreeSet<u64> = SHARED.into();
    notable.extend([0x11, 0x20, 0x3128]);
    assert_eq!(notable_ids(&enrolled_tp), notable);
    assert_eq!(notable_ids(&chrome_tp), notable);
}

/// Chosen version 1, then version 1 and one `0x?a?a?a?a` grease version.
fn assert_chrome_version_information(value: &[u8]) {
    assert_eq!(value.len(), 12, "version_information {value:02x?}");
    assert_eq!(&value[..4], &[0, 0, 0, 1], "chosen version");
    let mut real = 0;
    let mut grease = 0;
    for chunk in value[4..].chunks(4) {
        let label = u32::from_be_bytes(chunk.try_into().expect("version label"));
        if label == 1 {
            real += 1;
        } else if label & 0x0f0f_0f0f == 0x0a0a_0a0a {
            grease += 1;
        } else {
            panic!("unexpected QUIC version {label:08x}");
        }
    }
    assert_eq!((real, grease), (1, 1), "{value:02x?}");
}

fn grease_parameter_count(params: &BTreeMap<u64, Vec<u8>>) -> usize {
    params.keys().filter(|id| grease_transport_id(**id)).count()
}
