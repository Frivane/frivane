//! DTLS certificate and ICE timing taken from the Chrome 157 capture.
//!
//! The certificate is a self-signed ECDSA P-256 leaf, subject `CN=WebRTC`,
//! with no extensions. `notBefore` is 24 hours before the call and `notAfter`
//! is 30 days after it. The serial is 8 bytes. Chrome's two certificates in
//! the capture had that shape; the peer's certificates were a day shorter and
//! used a longer serial.

use rand::RngCore;
use rcgen14::{DistinguishedName, DnType, SerialNumber};
use rtc::crypto::{RTCCrypto, SignatureScheme};
use rtc::peer_connection::certificate::{CertificateParams, RTCCertificate};
use std::time::{SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;

use crate::{Error, Result};

const DAY: i64 = 86_400;
const CERT_LIFE_DAYS: i64 = 30;

pub(crate) fn chrome_certificate(crypto: &dyn RTCCrypto) -> Result<RTCCertificate> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Configuration)?
        .as_secs() as i64;
    let mut serial = [0u8; 8];
    rand::rngs::OsRng
        .try_fill_bytes(&mut serial)
        .map_err(|_| Error::Configuration)?;
    serial[0] &= 0x7f;
    if serial[0] == 0 {
        serial[0] = 1;
    }
    let params = chrome_certificate_params(now, serial);
    RTCCertificate::generate(crypto, SignatureScheme::EcdsaP256Sha256, params)
        .map_err(|_| Error::Configuration)
}

pub(crate) fn chrome_certificate_params(now_unix: i64, serial: [u8; 8]) -> CertificateParams {
    let mut distinguished_name = DistinguishedName::new();
    distinguished_name.push(DnType::CommonName, "WebRTC");
    let mut params = CertificateParams::default();
    params.distinguished_name = distinguished_name;
    params.subject_alt_names.clear();
    params.key_usages.clear();
    params.extended_key_usages.clear();
    params.use_authority_key_identifier_extension = false;
    params.not_before = OffsetDateTime::from_unix_timestamp(now_unix - DAY).expect("not_before");
    params.not_after =
        OffsetDateTime::from_unix_timestamp(now_unix + CERT_LIFE_DAYS * DAY).expect("not_after");
    params.serial_number = Some(SerialNumber::from(serial.to_vec()));
    params
}

const REQUEST_HEAD: &[u8] = b"GET /rtc?access_token=";
const REQUEST_MID: &[u8] = b"&sdk=js&version=";
const REQUEST_PROTOCOL: &[u8] = b"&protocol=";
/// The shared device/relay protocol, switched to 15 on the LiveKit 1.13.9 stand.
/// D6 measured about 30 kB/s with PLI 0; this is not C-06 privacy acceptance.
const LIVEKIT_SIGNAL_PROTOCOL: &[u8] = b"15";
const REQUEST_TAIL: &[u8] = b" HTTP/1.1";

fn query_unreserved(byte: u8) -> bool {
    matches!(
        byte,
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~'
    )
}

/// Byte length of [`append_chrome_signal_request_line`], or `None` when
/// `version` is empty or contains a reserved query byte.
pub fn chrome_signal_request_line_len(token: &str, version: &str) -> Option<usize> {
    if token.is_empty() || version.is_empty() || !version.bytes().all(query_unreserved) {
        return None;
    }
    let encoded = token
        .bytes()
        .map(|byte| if query_unreserved(byte) { 1 } else { 3 })
        .sum::<usize>();
    REQUEST_HEAD
        .len()
        .checked_add(encoded)?
        .checked_add(REQUEST_MID.len())?
        .checked_add(version.len())?
        .checked_add(REQUEST_PROTOCOL.len())?
        .checked_add(LIVEKIT_SIGNAL_PROTOCOL.len())?
        .checked_add(REQUEST_TAIL.len())
}

/// LiveKit `/rtc` request line in Chrome's query order, with protocol 15.
///
/// LiveKit 1.13.9 (`pkg/rtc/types.ProtocolVersion`, `v > N`) treats 9 and 15
/// differently for sync stream id (`> 9`), connection quality lost (`> 10`),
/// async room id (`> 11`), identity reconnection (`> 11`), leave regions
/// (`> 12`) and non-error signal responses (`> 14`). The request line sends 15.
/// The token is percent-encoded into `out` and nowhere else. `out` must
/// already have room for [`chrome_signal_request_line_len`]; this does not
/// reallocate.
pub fn append_chrome_signal_request_line(out: &mut Vec<u8>, token: &str, version: &str) -> bool {
    let Some(need) = chrome_signal_request_line_len(token, version) else {
        return false;
    };
    if out.capacity() - out.len() < need {
        return false;
    }
    out.extend_from_slice(REQUEST_HEAD);
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in token.bytes() {
        if query_unreserved(byte) {
            out.push(byte);
        } else {
            out.push(b'%');
            out.push(HEX[(byte >> 4) as usize]);
            out.push(HEX[(byte & 0x0f) as usize]);
        }
    }
    out.extend_from_slice(REQUEST_MID);
    out.extend_from_slice(version.as_bytes());
    out.extend_from_slice(REQUEST_PROTOCOL);
    out.extend_from_slice(LIVEKIT_SIGNAL_PROTOCOL);
    out.extend_from_slice(REQUEST_TAIL);
    true
}

/// `true` when `value` is LiveKit 1.13.9's permessage-deflate answer: the
/// extension name plus `server_no_context_takeover` and
/// `client_no_context_takeover`, and no other parameter.
pub fn chrome_permessage_deflate_negotiated(value: &str) -> bool {
    if value.contains(',') {
        return false;
    }
    let mut parts = value
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty());
    let Some(name) = parts.next() else {
        return false;
    };
    if !name.eq_ignore_ascii_case("permessage-deflate") {
        return false;
    }
    let mut server = false;
    let mut client = false;
    for part in parts {
        if part.eq_ignore_ascii_case("server_no_context_takeover") && !server {
            server = true;
        } else if part.eq_ignore_ascii_case("client_no_context_takeover") && !client {
            client = true;
        } else {
            return false;
        }
    }
    server && client
}

/// Headers for the SFU WebSocket upgrade, in the order Chrome 157 used.
///
/// `Sec-WebSocket-Extensions` offers `permessage-deflate; client_max_window_bits`,
/// which is the line the browser added. The bearer stays out of this helper:
/// the caller writes it into the request target. `Origin` is `https://` plus
/// the name in `host`; the captured page origin does not exist for this client.
pub fn append_chrome_websocket_headers(out: &mut Vec<u8>, host: &str, key: &str) {
    append_chrome_websocket_headers_for_profile(
        out,
        host,
        key,
        aegis_chrome_profile::chrome_stable(),
    );
}

/// Bind the WebSocket header to the already authenticated browser profile.
/// Resolve unknown IDs before appending any bytes to the request.
pub fn append_chrome_websocket_headers_for_selection(
    out: &mut Vec<u8>,
    host: &str,
    key: &str,
    selected_id: Option<&str>,
) -> std::result::Result<(), &'static str> {
    let profile = aegis_chrome_profile::profile_for_selection(selected_id)?;
    append_chrome_websocket_headers_for_profile(out, host, key, profile);
    Ok(())
}

pub fn append_chrome_websocket_headers_for_profile(
    out: &mut Vec<u8>,
    host: &str,
    key: &str,
    profile: &aegis_chrome_profile::ChromeProfile,
) {
    let origin = host.split(':').next().unwrap_or(host);
    out.extend_from_slice(b"\r\nHost: ");
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(
        b"\r\nConnection: Upgrade\r\nPragma: no-cache\r\nCache-Control: no-cache\r\nUser-Agent: ",
    );
    let user_agent = if cfg!(target_os = "windows") {
        &profile.user_agent.windows
    } else if cfg!(target_os = "macos") {
        &profile.user_agent.macos
    } else {
        &profile.user_agent.linux
    };
    out.extend_from_slice(user_agent.as_bytes());
    out.extend_from_slice(b"\r\nUpgrade: websocket\r\nOrigin: https://");
    out.extend_from_slice(origin.as_bytes());
    out.extend_from_slice(b"\r\nSec-WebSocket-Version: 13\r\nAccept-Encoding: gzip, deflate, br, zstd\r\nAccept-Language: en-US,en;q=0.9\r\nSec-WebSocket-Key: ");
    out.extend_from_slice(key.as_bytes());
    out.extend_from_slice(
        b"\r\nSec-WebSocket-Extensions: permessage-deflate; client_max_window_bits",
    );
}

#[cfg(test)]
mod test {
    use super::*;
    use rtc::crypto::RTCCryptoProvider;
    use webrtc::peer_connection::crypto::providers::RingProvider;

    #[test]
    fn chrome_certificate_window_is_thirty_one_days_and_the_name_is_webrtc() {
        let now = 1_762_600_000_i64;
        let params =
            chrome_certificate_params(now, [0x47, 0xef, 0x89, 0xbd, 0xbf, 0x73, 0x57, 0xbb]);
        assert_eq!(params.not_before.unix_timestamp(), now - DAY);
        assert_eq!(params.not_after.unix_timestamp(), now + 30 * DAY);
        assert!(params.subject_alt_names.is_empty());
        assert!(params.key_usages.is_empty());
        assert!(!params.use_authority_key_identifier_extension);
        let rendered = format!("{:?}", params.distinguished_name);
        assert!(rendered.contains("WebRTC"), "{rendered}");
        let provider = RingProvider::new();
        let certificate = chrome_certificate(provider.crypto()).expect("certificate");
        let fingerprints = certificate
            .get_fingerprints(provider.crypto())
            .expect("fingerprint");
        assert_eq!(fingerprints.len(), 1);
        assert_eq!(fingerprints[0].algorithm, "sha-256");
    }

    #[test]
    fn chrome_upgrade_headers_follow_the_capture() {
        let mut out = Vec::new();
        append_chrome_websocket_headers(&mut out, "sfu.local.test:7881", "abc=");
        let text = String::from_utf8(out).expect("headers");
        let marks = [
            "\r\nHost: sfu.local.test:7881\r\n",
            "\r\nConnection: Upgrade\r\n",
            "\r\nPragma: no-cache\r\n",
            "\r\nCache-Control: no-cache\r\n",
            "\r\nUser-Agent: ",
            "\r\nUpgrade: websocket\r\n",
            "\r\nOrigin: https://sfu.local.test\r\n",
            "\r\nSec-WebSocket-Version: 13\r\n",
            "\r\nAccept-Encoding: gzip, deflate, br, zstd\r\n",
            "\r\nAccept-Language: en-US,en;q=0.9\r\n",
            "\r\nSec-WebSocket-Key: abc=",
            "\r\nSec-WebSocket-Extensions: permessage-deflate; client_max_window_bits",
        ];
        let mut at = 0usize;
        for mark in marks {
            let found = text[at..].find(mark).expect(mark);
            at += found;
        }
        assert!(text.contains(aegis_chrome_profile::user_agent()));
        assert!(!text.contains("access_token"));
        assert!(!text.contains("Authorization"));
    }

    #[test]
    fn selected_profile_websocket_ua_does_not_inherit_chrome_157() {
        let mut next = aegis_chrome_profile::chrome_stable().clone();
        next.user_agent.linux = "Mozilla/5.0 Chrome/158.0.8127.18 Safari/537.36".into();
        next.user_agent.macos = next.user_agent.linux.clone();
        next.user_agent.windows = next.user_agent.linux.clone();
        let mut out = Vec::new();
        append_chrome_websocket_headers_for_profile(&mut out, "sfu.local.test:7881", "abc=", &next);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Chrome/158.0.8127.18"));
        assert!(!text.contains(aegis_chrome_profile::user_agent()));

        let mut refused = Vec::new();
        assert!(append_chrome_websocket_headers_for_selection(
            &mut refused,
            "sfu.local.test:7881",
            "abc=",
            Some("chrome-158-unqualified"),
        )
        .is_err());
        assert!(refused.is_empty());
    }

    #[test]
    fn signal_request_line_length_matches_the_shared_protocol_switch() {
        for token in ["abc.def", "a/b?c", "токен"] {
            let len = chrome_signal_request_line_len(token, "0.1.0").unwrap();
            let mut out = Vec::with_capacity(len);
            assert!(append_chrome_signal_request_line(&mut out, token, "0.1.0"));
            assert_eq!(out.len(), len);
        }
    }

    #[test]
    fn signal_request_line_uses_the_chrome_query_and_protocol_fifteen() {
        let mut out = Vec::with_capacity(128);
        assert!(append_chrome_signal_request_line(
            &mut out,
            "abc.def-ghi_jkl",
            "0.1.0"
        ));
        assert_eq!(
            out,
            b"GET /rtc?access_token=abc.def-ghi_jkl&sdk=js&version=0.1.0&protocol=15 HTTP/1.1"
        );
        let mut encoded = Vec::with_capacity(128);
        assert!(append_chrome_signal_request_line(
            &mut encoded,
            "a/b",
            "0.1.0"
        ));
        assert_eq!(
            encoded,
            b"GET /rtc?access_token=a%2Fb&sdk=js&version=0.1.0&protocol=15 HTTP/1.1"
        );
        assert!(!append_chrome_signal_request_line(
            &mut Vec::new(),
            "token",
            "0.1.0"
        ));
        assert!(!append_chrome_signal_request_line(
            &mut Vec::with_capacity(128),
            "token",
            "15&protocol"
        ));
        assert!(chrome_permessage_deflate_negotiated(
            "permessage-deflate; server_no_context_takeover; client_no_context_takeover"
        ));
        assert!(chrome_permessage_deflate_negotiated(
            "permessage-deflate; client_no_context_takeover; server_no_context_takeover"
        ));
        assert!(!chrome_permessage_deflate_negotiated("permessage-deflate"));
        assert!(!chrome_permessage_deflate_negotiated(
            "permessage-deflate; server_no_context_takeover"
        ));
        assert!(!chrome_permessage_deflate_negotiated(
            "permessage-deflate; server_no_context_takeover; client_max_window_bits=8"
        ));
    }
}
