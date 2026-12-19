//! What the Android shell is allowed to draw. The session picks the code;
//! this module only names the screen and strips addresses out of a log line.

use serde_json::{json, Value};

pub struct Classified {
    pub screen: &'static str,
    pub phase: &'static str,
    pub step: u8,
    pub steps: u8,
}

pub struct Snapshot<'a> {
    pub code: &'a str,
    pub enrolled: bool,
    pub lan: bool,
    pub running: bool,
    /// The server refused this device. The phone's own clock can produce the
    /// same `code`, so the shell must not decide from the code.
    pub refused: bool,
    pub renew: &'a str,
    pub relay: &'a str,
    pub transport: &'a str,
    pub actual: &'a str,
    pub language: &'a str,
    pub autostart: bool,
    pub up_ms: u64,
    pub down_bps: u64,
    pub up_bps: u64,
    pub rtt_ms: Option<u64>,
}

pub fn classify(code: &str) -> Classified {
    let steps = 3;
    let home = "home";
    let enrolling = "enrolling";
    match code {
        "need_invite" => Classified {
            screen: "welcome",
            phase: "idle",
            step: 0,
            steps,
        },
        "qr_unreadable" => Classified {
            screen: "welcome",
            phase: "error",
            step: 0,
            steps,
        },
        "enroll_read" => Classified {
            screen: enrolling,
            phase: "connecting",
            step: 1,
            steps,
        },
        "enroll_prepare" => Classified {
            screen: enrolling,
            phase: "connecting",
            step: 2,
            steps,
        },
        "enroll_redeem" | "enrolled" => Classified {
            screen: enrolling,
            phase: "connecting",
            step: 3,
            steps,
        },
        "connecting" | "reconnecting" | "already_running" => Classified {
            screen: home,
            phase: "connecting",
            step: 0,
            steps,
        },
        "connected" | "session_live" => Classified {
            screen: home,
            phase: "protected",
            step: 0,
            steps,
        },
        "disconnected" | "already_enrolled" => Classified {
            screen: home,
            phase: "disconnected",
            step: 0,
            steps,
        },
        "enroll_unreachable"
        | "enroll_invitation_rejected"
        | "enroll_local_storage"
        | "enroll_failed"
        | "invite_token_invalid"
        | "invite_not_canonical"
        | "invite_schema_mismatch"
        | "invite_bundle_invalid"
        | "invite_bundle_member_invalid"
        | "invite_device_id_invalid"
        | "invite_oversized"
        | "invite_link_refused"
        | "invite_link_fetch_refused" => Classified {
            // Back to the welcome screen: it shows the reason and keeps every
            // way in, the own server among them. Only the enrollment steps in
            // progress stay on the enrolling screen.
            screen: "welcome",
            phase: "error",
            step: enroll_failure_step(code),
            steps,
        },
        _ => Classified {
            screen: home,
            phase: "error",
            step: 0,
            steps,
        },
    }
}

fn panel(status: &crate::connection::wire::Status, lang: &str) -> serde_json::Value {
    use crate::connection::{view::details, wire::local};
    json!({
        "summary": details(status, lang, 3),
        "details": details(status, lang, 50),
        "expand": local(lang, "View details", "Подробнее", "Ver detalles"),
        "collapse": local(lang, "Show less", "Свернуть", "Ver menos"),
        "run": local(lang, "Run diagnostics", "Запустить диагностику", "Ejecutar diagnóstico"),
    })
}

/// Keep the on-device feed and the user-facing relay label out of exports.
pub fn share_status(raw: &str) -> String {
    let mut status: serde_json::Value = serde_json::from_str(raw).unwrap_or_default();
    if let Some(fields) = status.as_object_mut() {
        fields.retain(|key, _| {
            matches!(
                key.as_str(),
                "code"
                    | "screen"
                    | "phase"
                    | "step"
                    | "steps"
                    | "enrolled"
                    | "lan"
                    | "running"
                    | "retry_allowed"
                    | "renew"
                    | "transport"
                    | "actual"
                    | "language"
                    | "autostart"
                    | "up_ms"
                    | "down_bps"
                    | "up_bps"
                    | "rtt_ms"
            )
        });
    }
    redact(&status.to_string())
}

pub fn render(view: &Snapshot<'_>) -> String {
    let class = classify(view.code);
    let status = crate::connection::mobile_status(
        view.running,
        view.up_ms,
        actual_transport(view.actual),
        view.rtt_ms,
    );
    let panels = ["en", "ru", "es"]
        .into_iter()
        .map(|lang| (lang, panel(&status, lang)))
        .collect::<std::collections::BTreeMap<_, _>>();
    json!({
        "code": view.code,
        "screen": class.screen,
        "phase": class.phase,
        "step": class.step,
        "steps": class.steps,
        "enrolled": view.enrolled,
        "lan": view.lan,
        "running": view.running,
        "retry_allowed": !view.refused,
        "renew": view.renew,
        "relay": public_name(view.relay),
        "transport": transport_pref(view.transport),
        "actual": actual_transport(view.actual),
        "language": language_pref(view.language),
        "autostart": view.autostart,
        "up_ms": view.up_ms,
        "down_bps": view.down_bps,
        "up_bps": view.up_bps,
        "rtt_ms": view.rtt_ms,
        "connection_status_v1": status,
        "connection_panel": panels,
    })
    .to_string()
}

/// Which enrollment step failed. Reading the invitation is step 1, preparing
/// the device is step 2, and the exchange with the enrollment server is step 3.
fn enroll_failure_step(code: &str) -> u8 {
    match code {
        "invite_token_invalid"
        | "invite_not_canonical"
        | "invite_schema_mismatch"
        | "invite_bundle_invalid"
        | "invite_bundle_member_invalid"
        | "invite_device_id_invalid"
        | "invite_oversized"
        | "invite_link_refused"
        | "invite_link_fetch_refused" => 1,
        "enroll_local_storage" => 2,
        _ => 3,
    }
}

/// `0 Б/с` below 1000 bytes, then one decimal place. 1000-byte steps, matching
/// the strings the shell shows (`Б/с` / `B/s`).
pub fn format_rate(bytes_per_second: u64, russian: bool) -> String {
    let (number, scale) = rate_number(bytes_per_second);
    let unit = match (scale, russian) {
        (0, true) => "Б/с",
        (0, false) => "B/s",
        (1, true) => "КБ/с",
        (1, false) => "KB/s",
        (_, true) => "МБ/с",
        (_, false) => "MB/s",
    };
    let number = if russian {
        number.replace('.', ",")
    } else {
        number
    };
    format!("{number} {unit}")
}

fn rate_number(bytes_per_second: u64) -> (String, u8) {
    if bytes_per_second < 1_000 {
        return (bytes_per_second.to_string(), 0);
    }
    let unit = if bytes_per_second < 1_000_000 {
        1_000
    } else {
        1_000_000
    };
    let scale = if unit == 1_000 { 1 } else { 2 };
    let tenths = bytes_per_second.saturating_mul(10).saturating_add(unit / 2) / unit;
    (format!("{}.{}", tenths / 10, tenths % 10), scale)
}

pub fn transport_pref(text: &str) -> &'static str {
    match text.trim() {
        "tls" => "tls",
        "quic" => "quic",
        _ => "auto",
    }
}

/// Which outer transport a session starts with.
///
/// An explicit `quic` preference stays on QUIC for a keystore identity.
/// The session does not start when that identity has no signer. `auto` and
/// `tls` stay on Chrome TLS, including for a keystore identity.
pub fn session_transport(
    pref: &str,
    keystore: bool,
    signer_installed: bool,
) -> Result<&'static str, &'static str> {
    if keystore && !signer_installed {
        return Err(crate::device_key_ops::SIGNER_UNAVAILABLE);
    }
    if pref == "quic" {
        Ok("quic")
    } else {
        Ok("chrome_tls")
    }
}

pub fn actual_transport(text: &str) -> &'static str {
    match text.trim() {
        "quic" => "quic",
        "chrome_tls" => "chrome_tls",
        _ => "",
    }
}

pub fn language_pref(text: &str) -> &'static str {
    match text.trim() {
        "ru" => "ru",
        "en" => "en",
        "es" => "es",
        _ => "system",
    }
}

pub fn autostart_pref(text: &str) -> bool {
    text.trim() == "on"
}

/// A display name. An address, or a name that contains one, becomes empty.
pub fn public_name(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() || contains_address(trimmed) {
        return String::new();
    }
    if trimmed.len() > 48 {
        return String::new();
    }
    trimmed.to_string()
}

pub fn redact(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if let Some(end) = take_pem(bytes, index)
            .or_else(|| take_ipv4(bytes, index))
            .or_else(|| take_ipv6(bytes, index))
            .or_else(|| take_path(bytes, index))
            .or_else(|| take_hostname(bytes, index))
            .or_else(|| take_secret(bytes, index))
        {
            out.push_str("[redacted]");
            index = end;
            continue;
        }
        let ch = input[index..].chars().next().unwrap_or('\u{fffd}');
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

/// Clipboard and QR text. `aegis-invite:` is a percent-encoded package.
/// `+` is not a space. An http address is not fetched.
pub fn decode_invite_link(text: &str) -> Result<Vec<u8>, &'static str> {
    let trimmed = text.trim();
    if let Some(rest) = trimmed.strip_prefix("aegis-invite:") {
        if rest.is_empty() || rest.starts_with("http:") || rest.starts_with("https:") {
            return Err("invite_link_fetch_refused");
        }
        return percent_decode(rest);
    }
    if let Some(payload) = aegis_query(trimmed) {
        if payload.starts_with('{') {
            if payload.len() > crate::device_invite::MAX_PACKAGE_BYTES {
                return Err("invite_oversized");
            }
            return Ok(payload.as_bytes().to_vec());
        }
        return percent_decode(payload);
    }
    Err("invite_link_refused")
}

/// A file is the package itself. A link is decoded. Anything else is refused
/// when `link_only` is set (paste and QR); a file may be raw JSON.
pub fn admit_import(bytes: &[u8], link_only: bool) -> Result<Vec<u8>, &'static str> {
    if bytes.len() > crate::device_invite::MAX_PACKAGE_BYTES {
        return Err("invite_oversized");
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return if link_only {
            Err("invite_link_refused")
        } else {
            Ok(bytes.to_vec())
        };
    };
    let trimmed = text.trim();
    if trimmed.starts_with("aegis-invite:") || trimmed.starts_with("aegis://") {
        return decode_invite_link(trimmed);
    }
    if link_only {
        return Err("invite_link_refused");
    }
    Ok(bytes.to_vec())
}

fn aegis_query(text: &str) -> Option<&str> {
    let rest = text.strip_prefix("aegis://invite?")?;
    for part in rest.split('&') {
        if let Some(value) = part.strip_prefix("p=") {
            return Some(value);
        }
    }
    None
}

fn percent_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    let cap = crate::device_invite::MAX_PACKAGE_BYTES;
    if input.len() > cap.saturating_mul(3) {
        return Err("invite_oversized");
    }
    let bytes = input.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if out.len() >= cap {
            return Err("invite_oversized");
        }
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err("invite_link_refused");
                }
                let hi = hex_digit(bytes[index + 1])?;
                let lo = hex_digit(bytes[index + 2])?;
                out.push((hi << 4) | lo);
                index += 3;
            }
            byte if is_unreserved(byte) => {
                out.push(byte);
                index += 1;
            }
            _ => return Err("invite_link_refused"),
        }
    }
    Ok(out)
}

fn hex_digit(byte: u8) -> Result<u8, &'static str> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err("invite_link_refused"),
    }
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

fn contains_address(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if take_ipv4(bytes, index).is_some() || take_ipv6(bytes, index).is_some() {
            return true;
        }
        index += 1;
    }
    false
}

fn take_ipv4(bytes: &[u8], start: usize) -> Option<usize> {
    let mut index = start;
    for part in 0..4 {
        if part > 0 {
            if bytes.get(index) != Some(&b'.') {
                return None;
            }
            index += 1;
        }
        let begin = index;
        let mut value = 0u32;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            value = value
                .saturating_mul(10)
                .saturating_add((bytes[index] - b'0') as u32);
            index += 1;
            if index - begin > 3 {
                return None;
            }
        }
        if index == begin || value > 255 {
            return None;
        }
    }
    if index - start < 7 {
        return None;
    }
    Some(index)
}

fn take_ipv6(bytes: &[u8], start: usize) -> Option<usize> {
    let mut index = start;
    let mut colons = 0u8;
    let mut hex = 0u8;
    let mut saw_hex = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_hexdigit() {
            hex = hex.saturating_add(1);
            if hex > 4 {
                return None;
            }
            saw_hex = true;
            index += 1;
            continue;
        }
        if byte == b':' {
            colons = colons.saturating_add(1);
            hex = 0;
            index += 1;
            continue;
        }
        break;
    }
    if colons >= 2 && saw_hex && index - start >= 3 {
        Some(index)
    } else {
        None
    }
}

fn take_pem(bytes: &[u8], start: usize) -> Option<usize> {
    let rest = bytes.get(start..)?;
    if !rest.starts_with(b"-----BEGIN ") {
        return None;
    }
    let end_at = rest.windows(9).position(|window| window == b"-----END ")?;
    let after = end_at + 9;
    let close = rest[after..]
        .windows(5)
        .position(|window| window == b"-----")?;
    Some(start + after + close + 5)
}

fn take_path(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'/') {
        return None;
    }
    if start > 0 && is_path_byte(bytes[start - 1]) {
        return None;
    }
    let mut index = start + 1;
    let mut slash = false;
    while index < bytes.len() && is_path_byte(bytes[index]) {
        if bytes[index] == b'/' {
            slash = true;
        }
        index += 1;
    }
    if slash && index - start >= 4 {
        Some(index)
    } else {
        None
    }
}

fn is_path_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-' | b'+')
}

fn take_hostname(bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && is_host_byte(bytes[start - 1]) {
        return None;
    }
    let mut index = start;
    while index < bytes.len() && is_host_byte(bytes[index]) {
        index += 1;
    }
    let text = bytes.get(start..index)?;
    if text.len() < 4 || text.len() > 253 || !text.contains(&b'.') {
        return None;
    }
    if text.starts_with(b".")
        || text.ends_with(b".")
        || text.windows(2).any(|window| window == b"..")
    {
        return None;
    }
    let last = text.rsplit(|byte| *byte == b'.').next()?;
    if last.len() < 2 || !last.iter().all(|byte| byte.is_ascii_alphabetic()) {
        return None;
    }
    Some(index)
}

fn is_host_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.')
}

fn take_secret(bytes: &[u8], start: usize) -> Option<usize> {
    let mut index = start;
    let mut count = 0usize;
    while index < bytes.len() && is_secret_byte(bytes[index]) {
        count += 1;
        index += 1;
    }
    if count >= 32 {
        Some(index)
    } else {
        None
    }
}

fn is_secret_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'-' | b'_')
}

pub fn code_of(value: &Value) -> Option<&str> {
    value.get("code").and_then(Value::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keystore_quic_stays_on_quic_only_with_a_signer() {
        assert_eq!(session_transport("quic", true, true).unwrap(), "quic");
        assert_eq!(
            session_transport("quic", true, false).unwrap_err(),
            crate::device_key_ops::SIGNER_UNAVAILABLE
        );
        assert_eq!(session_transport("quic", false, false).unwrap(), "quic");
        assert_eq!(session_transport("tls", true, true).unwrap(), "chrome_tls");
        assert_eq!(session_transport("auto", true, true).unwrap(), "chrome_tls");
    }

    #[test]
    fn each_session_code_maps_to_one_screen() {
        let cases = [
            ("need_invite", "welcome", "idle", 0),
            ("qr_unreadable", "welcome", "error", 0),
            ("enroll_read", "enrolling", "connecting", 1),
            ("enroll_prepare", "enrolling", "connecting", 2),
            ("enroll_redeem", "enrolling", "connecting", 3),
            ("enrolled", "enrolling", "connecting", 3),
            ("connecting", "home", "connecting", 0),
            ("reconnecting", "home", "connecting", 0),
            ("connected", "home", "protected", 0),
            ("disconnected", "home", "disconnected", 0),
            ("already_enrolled", "home", "disconnected", 0),
            // A refused invitation or a failed enrollment goes back to the
            // welcome screen: the reason stays, and so does "own server".
            ("invite_link_refused", "welcome", "error", 1),
            ("invite_link_fetch_refused", "welcome", "error", 1),
            ("invite_not_canonical", "welcome", "error", 1),
            ("invite_token_invalid", "welcome", "error", 1),
            ("invite_schema_mismatch", "welcome", "error", 1),
            ("invite_bundle_invalid", "welcome", "error", 1),
            ("invite_bundle_member_invalid", "welcome", "error", 1),
            ("invite_device_id_invalid", "welcome", "error", 1),
            ("invite_oversized", "welcome", "error", 1),
            ("enroll_local_storage", "welcome", "error", 2),
            ("enroll_unreachable", "welcome", "error", 3),
            ("enroll_invitation_rejected", "welcome", "error", 3),
            ("enroll_failed", "welcome", "error", 3),
            ("identity_unreadable", "home", "error", 0),
            ("tunnel_failed", "home", "error", 0),
        ];
        for (code, screen, phase, step) in cases {
            let class = classify(code);
            assert_eq!(class.screen, screen, "{code}");
            assert_eq!(class.phase, phase, "{code}");
            assert_eq!(class.step, step, "{code}");
        }
    }

    #[test]
    fn status_json_hides_an_address_and_names_the_screen() {
        let text = render(&Snapshot {
            code: "connected",
            enrolled: true,
            lan: true,
            running: true,
            refused: false,
            renew: "not_due",
            relay: "198.18.0.1",
            transport: "auto",
            actual: "chrome_tls",
            language: "system",
            autostart: false,
            up_ms: 1500,
            down_bps: 10,
            up_bps: 4,
            rtt_ms: Some(42),
        });
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["screen"], "home");
        assert_eq!(value["phase"], "protected");
        assert_eq!(value["relay"], "");
        assert_eq!(value["actual"], "chrome_tls");
        assert_eq!(value["renew"], "not_due");
        assert_eq!(value["rtt_ms"], 42);
        assert!(!text.contains("198.18"));
        let named = render(&Snapshot {
            relay: "relay.example",
            ..Snapshot {
                code: "disconnected",
                enrolled: true,
                lan: true,
                running: false,
                refused: false,
                renew: "idle",
                relay: "",
                transport: "quic",
                actual: "",
                language: "en",
                autostart: true,
                up_ms: 0,
                down_bps: 0,
                up_bps: 0,
                rtt_ms: None,
            }
        });
        let named: Value = serde_json::from_str(&named).unwrap();
        assert_eq!(named["relay"], "relay.example");
        let share = share_status(&named.to_string());
        for hidden in [
            "relay.example",
            "connection_status_v1",
            "connection_panel",
            "events",
        ] {
            assert!(!share.contains(hidden));
        }
        for (locale, title) in [
            ("en", "Run diagnostics"),
            ("es", "Ejecutar diagnóstico"),
            ("ru", "Запустить диагностику"),
        ] {
            assert_eq!(named["connection_panel"][locale]["run"], title);
        }
        assert_eq!(named["transport"], "quic");
        assert_eq!(named["language"], "en");
        assert_eq!(named["autostart"], true);
        assert!(named["rtt_ms"].is_null());
    }

    #[test]
    fn rates_use_one_decimal_from_a_kilobyte() {
        let cases = [
            (0, "0 Б/с", "0 B/s"),
            (999, "999 Б/с", "999 B/s"),
            (1536, "1,5 КБ/с", "1.5 KB/s"),
            (5_242_880, "5,2 МБ/с", "5.2 MB/s"),
        ];
        for (bytes, russian, english) in cases {
            assert_eq!(format_rate(bytes, true), russian, "{bytes}");
            assert_eq!(format_rate(bytes, false), english, "{bytes}");
        }
    }

    #[test]
    fn links_follow_the_invite_scheme_and_do_not_fetch() {
        assert_eq!(
            decode_invite_link("aegis-invite:https://example.invalid/x"),
            Err("invite_link_fetch_refused")
        );
        assert_eq!(
            decode_invite_link("aegis-invite:+"),
            Err("invite_link_refused")
        );
        assert_eq!(
            decode_invite_link("aegis-invite:%zz"),
            Err("invite_link_refused")
        );
        assert_eq!(
            decode_invite_link("https://example.invalid"),
            Err("invite_link_refused")
        );
        assert_eq!(decode_invite_link("aegis-invite:Ab1"), Ok(b"Ab1".to_vec()));
        assert_eq!(decode_invite_link("aegis-invite:%41"), Ok(b"A".to_vec()));
        assert_eq!(
            decode_invite_link("aegis://invite?p=%42"),
            Ok(b"B".to_vec())
        );
        assert_eq!(
            admit_import(b"not a link", true),
            Err("invite_link_refused")
        );
        assert_eq!(admit_import(b"{\"a\":1}", false).unwrap(), b"{\"a\":1}");
    }

    #[test]
    fn a_log_line_loses_addresses_names_paths_pem_and_tokens() {
        let token = "a".repeat(64);
        let line = format!(
            "dial 198.18.142.18 token {token} host relay.example path /Users/example/a.pem pem -----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY----- v6 2001:db8::1"
        );
        let clean = redact(&line);
        assert!(!clean.contains("198.18"));
        assert!(!clean.contains(&token));
        assert!(!clean.contains("relay.example"));
        assert!(!clean.contains("/Users"));
        assert!(!clean.contains("BEGIN"));
        assert!(!clean.contains("2001"));
        assert!(clean.contains("[redacted]"));
        assert_eq!(
            redact("enroll_invitation_rejected"),
            "enroll_invitation_rejected"
        );
        assert_eq!(redact("renew not_due"), "renew not_due");
    }
}
