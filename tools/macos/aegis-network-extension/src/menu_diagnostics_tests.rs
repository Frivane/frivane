use super::*;
use crate::host_lifecycle::ProfileLine;
use crate::menu_model::{derive, ExtensionState, FilterView, Observation, Probe};
use crate::provider_xpc::{CertStatusReport, StatusReport};

const NOW: u64 = 1_793_000_000;

#[test]
fn ipv4_addresses_keep_only_their_first_octet() {
    assert_eq!(mask("relay 192.0.2.10 up"), "relay 192.x.x.x up");
    assert_eq!(mask("relay=203.0.113.20:443"), "relay=203.x.x.x:443");
    assert_eq!(mask("dialed 10.0.0.1."), "dialed 10.x.x.x.");
    assert_eq!(mask("https://198.51.100.7/x"), "https://198.x.x.x/x");
    // Versions, dates and times are not addresses.
    assert_eq!(
        mask("app 0.1.0 (39) macOS 15.5.1"),
        "app 0.1.0 (39) macOS 15.5.1"
    );
    assert_eq!(
        mask("generated: 2026-11-02 12:03 UTC at 12:03:04Z"),
        "generated: 2026-11-02 12:03 UTC at 12:03:04Z"
    );
}

#[test]
fn ipv6_addresses_keep_only_their_first_group() {
    assert_eq!(mask("dns fd00:ae61::2"), "dns fd00:<masked>");
    assert_eq!(mask("relay [2001:db8::1]:443"), "relay [2001:<masked>]:443");
    assert_eq!(
        mask("peer 2001:0db8:0000:0000:0000:ff00:0042:8329."),
        "peer 2001:<masked>."
    );
    assert_eq!(mask("ten past: 10:10"), "ten past: 10:10");
}

#[test]
fn user_names_in_paths_are_masked() {
    assert_eq!(
        mask(concat!("/", "Users/fixture-owner/Downloads/enroll")),
        concat!("/", "Users/<user>/Downloads/enroll")
    );
    assert_eq!(
        mask(concat!("dir=/", "Users/alice")),
        concat!("dir=/", "Users/<user>")
    );
    assert_eq!(
        mask(concat!("/", "Users/Shared/aegis")),
        concat!("/", "Users/Shared/aegis")
    );
    assert_eq!(
        mask("/private/var/folders/ab/cd12ef/T/AppTranslocation"),
        "/private/var/folders/<tmp>/T/AppTranslocation"
    );
}

#[test]
fn identifiers_digests_and_tokens_are_masked() {
    assert_eq!(
        mask("owner_generation=0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0 saved=true"),
        "owner_generation=<uuid 0F1E…> saved=true"
    );
    assert_eq!(
        mask(&format!("profile_sha256={}", "ab".repeat(32))),
        "profile_sha256=<hex 64>"
    );
    assert_eq!(
        mask("bearer dGhpcyBpcyBhIHNlY3JldCB0b2tlbjEyMw== end"),
        "bearer <redacted> end"
    );
    // Stable codes and words stay readable.
    for kept in [
        "identity_authorization_proof_rule_unexpected",
        "filter_result=ok exit_code=0 mode=guarding",
        "dev.aegis.macos.PacketTunnel ABCDE12345",
        "session_refusal=session_identity_expired",
        "key_material_removed=true",
    ] {
        assert_eq!(mask(kept), kept);
    }
}

#[test]
fn secret_keys_lose_their_values() {
    assert_eq!(mask("invitation=abc123"), "invitation=<redacted>");
    assert_eq!(
        mask("token=x password=y"),
        "token=<redacted> password=<redacted>"
    );
    assert_eq!(mask("armed_token=5"), "armed_token=<redacted>");
    assert_eq!(mask("device_key=zzz"), "device_key=<redacted>");
    assert_eq!(
        mask(r#"{"invitation": "s3cr3t", "state": "valid"}"#),
        r#"{"invitation": "<redacted>", "state": "valid"}"#
    );
    assert_eq!(mask(r#"{"token":"abc"}"#), r#"{"token":"<redacted>"}"#);
}

#[test]
fn pem_blocks_and_emails_are_removed() {
    let text = "before\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\nafter";
    assert_eq!(mask(text), "before\n<pem redacted>\nafter");
    assert_eq!(mask("-----BEGIN CERTIFICATE-----\nAAAA"), "<pem redacted>");
    assert_eq!(mask("mail friend@example.com now"), "mail <email> now");
}

#[test]
fn masking_is_idempotent() {
    let sample = concat!(
        "relay=203.0.113.20:443 dns fd00:ae61::2 /",
        "Users/fixture-owner/x \
owner_generation=0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0 token=abc \
digest=0123456789abcdef0123456789abcdef friend@example.com \
dGhpcyBpcyBhIHNlY3JldCB0b2tlbjEyMw== /var/folders/ab/cd/T"
    );
    let once = mask(sample);
    assert_eq!(mask(&once), once);
    for leaked in [
        "203.0.113.20",
        "ae61",
        "fixture-owner",
        "4B5A",
        "abc",
        "0123456789abcdef",
        "friend@",
        "dGhp",
    ] {
        assert!(!once.contains(leaked), "{leaked} in {once}");
    }
}

#[test]
fn the_event_log_masks_bounds_and_folds_repeats() {
    let mut log = EventLog::new(3);
    log.push(NOW, "connect exit=0 relay=192.0.2.10");
    log.push(NOW + 1, "connect exit=0 relay=192.0.2.10");
    assert_eq!(
        log.entries(),
        vec!["07:33:20 connect exit=0 relay=192.x.x.x"]
    );
    for n in 0..5 {
        log.push(NOW + 10 + n, &format!("event {n}"));
    }
    let entries = log.entries();
    assert_eq!(entries.len(), 3);
    assert!(entries[2].ends_with("event 4"));
}

fn observation() -> Observation {
    Observation {
        refreshed: true,
        in_applications: true,
        app_build: Some("39".into()),
        extension: ExtensionState::Enabled {
            build: Some("39".into()),
        },
        profiles: Probe::Ok(vec![ProfileLine {
            lan_access: crate::configuration::LanAccess::Block,
            index: 0,
            owner_generation: Some("0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0".into()),
            scutil_service_id: Some("11111111-2222-3333-4444-555555555555".into()),
            intent_valid: true,
            enabled: true,
            on_demand_enabled: false,
            native_vpn_status: 3,
        }]),
        provider: Probe::Ok(StatusReport {
            session_phase: "ready".into(),
            session_refusal: None,
        }),
        identity_present: Some(true),
        cert: Some(CertStatusReport {
            state: "valid".into(),
            not_before: Some(NOW - 86_400),
            not_after: Some(NOW + 2 * 86_400),
            renew_at: Some(NOW + 86_400),
            attempts: 0,
            last_attempt_at: None,
            next_attempt_at: None,
            last_failure: None,
            failing_since: None,
            check: None,
        }),
        filter: Probe::Ok(FilterView {
            outcome: "ok".into(),
            mode: Some("guarding".into()),
        }),
        status_since: Some((3, NOW - 60)),
        notice: Some(
            concat!(
                "Connect failed near 192.0.2.10 for /",
                "Users/fixture-owner"
            )
            .into(),
        ),
        ..Observation::default()
    }
}

#[test]
fn the_report_names_states_and_codes_but_nothing_identifying() {
    let obs = observation();
    let view = derive(&obs, NOW);
    let events = vec!["12:00:00 connect exit=0 code=none".to_owned()];
    let text = report(&ReportInput {
        now: NOW,
        app_version: "0.1.0 (39)",
        macos_version: "15.5",
        observation: &obs,
        view: &view,
        events: &events,
    });
    for expected in [
        "state: Connected",
        "app: 0.1.0 (39)",
        "provider: session_phase=ready session_refusal=none",
        "certificate: state=valid",
        "leak guard: filter_result=ok mode=guarding",
        "native_vpn_status=3",
        "identity_present: true",
        "12:00:00 connect exit=0 code=none",
    ] {
        assert!(text.contains(expected), "{expected} missing in\n{text}");
    }
    for leaked in ["192.0.2.10", "fixture-owner", "0F1E2D3C", "11111111-2222"] {
        assert!(!text.contains(leaked), "{leaked} leaked in\n{text}");
    }
}

const DEVICE_ID: &str = "macos-friend-fixture-owner";

fn dirty_observation() -> Observation {
    let mut obs = observation();
    obs.app_build = Some("OBS-BUILD-NOT-PRINTED".into());
    obs.provider = Probe::Ok(StatusReport {
        session_phase: "ready".into(),
        session_refusal: Some(
            concat!(
                "denied 203.0.113.20 ssid=CafeFixtureNet mac=aa:bb:cc:dd:ee:ff /",
                "Users/fixture-owner/Library \
private_key=SuperSecretKeyMaterial99"
            )
            .into(),
        ),
    });
    obs.cert.as_mut().unwrap().not_before = Some(NOW - 10_000_000);
    obs.cert.as_mut().unwrap().last_failure = Some("FAILURE-ONLY-NOT-PRINTED".into());
    obs.notice = Some(concat!("NOTICE-ONLY-TOKEN /", "Users/hiddenuser").into());
    obs
}

fn dirty_events() -> Vec<TunnelEvent> {
    let mut events = vec![TunnelEvent {
        at: NOW,
        kind: TunnelKind::Connect,
        code: "none".into(),
        reason: "OLDEST-MARKER-EVENT".into(),
    }];
    for index in 1..50 {
        events.push(TunnelEvent {
            at: NOW + index,
            kind: TunnelKind::Connect,
            code: "session_identity_expired".into(),
            reason: format!("event {index}"),
        });
    }
    events.push(TunnelEvent {
        at: NOW + 50,
        kind: TunnelKind::Carrier,
        code: "carrier_unavailable".into(),
        reason: format!(
            "switch {DEVICE_ID} device_id={DEVICE_ID} serial=9F3A-SAMPLE-SERIAL \
fingerprint={} 2001:db8:85a3::8a2e:370:7334 aa-bb-cc-dd-ee-ff aabb.ccdd.eeff \
-----BEGIN PRIVATE KEY----- MIIEvQIBADANBgkqhkiG9w0BAQEFAASC -----END PRIVATE KEY----- \
NEWEST-MARKER dGhpcyBpcyBhIHNlY3JldCB0b2tlbjEyMw==",
            "ab".repeat(32)
        ),
    });
    events.push(TunnelEvent {
        at: NOW + 3,
        kind: TunnelKind::Refuse,
        code: "dial_failed".into(),
        reason: "refused before the newest".into(),
    });
    events
}

#[test]
fn the_desktop_file_keeps_states_and_drops_dirty_fixture_data() {
    let events = dirty_events();
    assert_eq!(events.len(), 52);
    let text = friend_report(&FriendReport {
        now: NOW,
        app_version: "0.4.12",
        app_build: "120",
        macos_version: "15.6.1",
        arch: "aarch64",
        observation: &dirty_observation(),
        device_id: Some(DEVICE_ID),
        events: &events,
    });
    let prefix = device_hash_prefix(DEVICE_ID);
    assert_eq!(prefix.len(), 4);
    for expected in [
        "app_version: 0.4.12",
        "app_build: 120",
        "macos: 15.6.1",
        "arch: aarch64",
        "extension: enabled build=39",
        "status: session_phase=ready session_refusal=",
        "filter_status: filter_result=ok mode=guarding",
        "certificate: state=valid",
        &format!(
            "not_after={}",
            crate::menu_model::friendly_utc(NOW + 2 * 86_400)
        ),
        &format!("renew_at={}", crate::menu_model::friendly_utc(NOW + 86_400)),
        &format!("device: {prefix}"),
        "code=session_identity_expired",
        "code=carrier_unavailable",
        "code=dial_failed",
        "reason=<скрыто>",
        "session_refusal=<скрыто>",
        " connect ",
        " refuse ",
        " carrier ",
    ] {
        assert!(text.contains(expected), "{expected} missing in\n{text}");
    }
    let event_lines = text.lines().filter(|line| line.contains(" code=")).count();
    assert_eq!(event_lines, FRIEND_EVENT_CAP);
    for leaked in [
        "203.0.113.20",
        "203.0.x.x",
        "2001:db8",
        "85a3",
        "8a2e",
        "370:7334",
        "NEWEST-MARKER",
        "CafeFixtureNet",
        "aa:bb:cc:dd:ee:ff",
        "aa-bb-cc-dd-ee-ff",
        "aabb.ccdd.eeff",
        concat!("/", "Users/fixture-owner"),
        "fixture-owner",
        "hiddenuser",
        "SuperSecretKeyMaterial99",
        "BEGIN PRIVATE KEY",
        "9F3A-SAMPLE-SERIAL",
        &"ab".repeat(16),
        "dGhpcyBpcyBhIHNlY3JldCB0b2tlbjEyMw",
        "NOTICE-ONLY-TOKEN",
        "FAILURE-ONLY-NOT-PRINTED",
        "OBS-BUILD-NOT-PRINTED",
        "0F1E2D3C",
        "11111111",
        "<uuid",
        "owner_generation",
        "OLDEST-MARKER-EVENT",
        DEVICE_ID,
    ] {
        assert!(!text.contains(leaked), "{leaked} leaked in\n{text}");
    }
    assert_eq!(friend_mask(&text, Some(DEVICE_ID)), text);
    assert!(!text.contains(&crate::menu_model::friendly_utc(NOW - 10_000_000)));
}

#[test]
fn tunnel_summaries_keep_connect_refusal_and_carrier_refusal() {
    let connect = tunnel_event_from_summary(NOW, "connect exit=0 code=none").unwrap();
    assert_eq!(connect.kind, TunnelKind::Connect);
    assert_eq!(connect.code, "none");
    let refusal =
        tunnel_event_from_summary(NOW, "connect exit=65 code=session_identity_expired").unwrap();
    assert_eq!(refusal.kind, TunnelKind::Refuse);
    assert_eq!(refusal.code, "session_identity_expired");
    let carrier =
        tunnel_event_from_summary(NOW, "connect exit=75 code=carrier_unavailable").unwrap();
    assert_eq!(carrier.kind, TunnelKind::Carrier);
    assert!(tunnel_event_from_summary(NOW, "list exit=2 code=list_total_missing").is_none());
    let mut log = TunnelLog::new();
    for index in 0..60 {
        log.push(TunnelEvent {
            at: NOW + index,
            kind: TunnelKind::Connect,
            code: "none".into(),
            reason: format!("n{index}"),
        });
    }
    let kept = log.entries();
    assert_eq!(kept.len(), FRIEND_EVENT_CAP);
    assert_eq!(kept[0].reason, "n10");
    assert_eq!(kept[49].reason, "n59");
}

/// The kind is what the menu ran and how it ended. A disconnect or an
/// emergency stop is not a connect, and the menu never sees a carrier switch:
/// a carrier code on a failed connect is a carrier refusal.
#[test]
fn tunnel_kinds_name_the_verb_and_claim_no_switch() {
    let kind = |summary: &str| {
        tunnel_event_from_summary(NOW, summary)
            .unwrap()
            .kind
            .as_str()
    };
    assert_eq!(kind("connect exit=0 code=none"), "connect");
    assert_eq!(
        kind("connect exit=65 code=session_identity_expired"),
        "refuse"
    );
    assert_eq!(kind("connect exit=75 code=carrier_unavailable"), "carrier");
    assert_eq!(kind("disconnect exit=0 code=none"), "disconnect");
    assert_eq!(kind("emergency-stop exit=0 code=none"), "emergency_stop");
    assert_eq!(kind("status exit=69 code=provider_unreachable"), "status");
    let mut log = TunnelLog::new();
    for (index, summary) in [
        "disconnect exit=0 code=none",
        "emergency-stop exit=0 code=none",
        "connect exit=75 code=carrier_unavailable",
    ]
    .iter()
    .enumerate()
    {
        log.push(tunnel_event_from_summary(NOW + index as u64, summary).unwrap());
    }
    let text = friend_report(&FriendReport {
        now: NOW,
        app_version: "0.4.12",
        app_build: "120",
        macos_version: "15.6.1",
        arch: "aarch64",
        observation: &observation(),
        device_id: None,
        events: &log.entries(),
    });
    for expected in [
        " disconnect code=none",
        " emergency_stop code=none",
        " carrier code=carrier_unavailable",
    ] {
        assert!(text.contains(expected), "{expected} missing in\n{text}");
    }
    assert!(!text.contains(" connect code="), "{text}");
    assert!(!text.contains(" switch "), "{text}");
}

#[test]
fn obfuscated_addresses_ssids_and_filenames_stay_out_of_the_desktop_file() {
    let fullwidth_ip = "203\u{ff0e}0\u{ff0e}113\u{ff0e}20";
    let fullwidth_digits =
        "\u{ff12}\u{ff10}\u{ff13}\u{ff0e}\u{ff10}\u{ff0e}\u{ff11}\u{ff11}\u{ff13}\u{ff0e}\u{ff15}\u{ff15}";
    let reason = format!(
        "dial 203%2e0%2e113%2e20 also 203%252e0%252e113%252e55 \
ssid=\"QuietHarbor NorthDock\" Wi-Fi network \"BlueHarbor Office\" \
path %2Fsrv%2Ffixture-owner%2FLibrary%2Fidentity.json \
tilde ~fixture-owner/Library/fixture-owner-notes.txt \
bare fixture-owner-crash.log \
win C:\\ProgramData\\fixture-owner\\Desktop\\secret.pem \
mac aa%3Abb%3Acc%3Add%3Aee%3Aff \
v6 2001%3adb8%3a85a3%3a%3a8a2e%3a370%3a7334 \
wide {fullwidth_ip} digits {fullwidth_digits}"
    );
    let text = friend_mask(&reason, None);
    for leaked in [
        "203.0.113.20",
        "203%2e0%2e113%2e20",
        "%252e",
        "%2e",
        "113.55",
        "QuietHarbor",
        "NorthDock",
        "BlueHarbor",
        "fixture-owner",
        "identity.json",
        "fixture-owner-notes.txt",
        "fixture-owner-crash.log",
        "secret.pem",
        "aa:bb:cc:dd:ee:ff",
        "aa%3A",
        "85a3",
        "8a2e",
        "370:7334",
        "\u{ff0e}",
        "\u{ff12}",
        concat!("/", "Users/fixture-owner"),
        "~fixture-owner",
    ] {
        assert!(!text.contains(leaked), "{leaked} leaked in\n{text}");
    }
    assert_eq!(text, "<скрыто>");
    assert_eq!(
        friend_mask(
            concat!("/", "Users/Shared/aegis app 0.1.0 at 12:03:04Z"),
            None
        ),
        "<скрыто>"
    );
    assert_eq!(friend_mask(&text, None), text, "{text}");
}

/// Review of the desktop file: these strings are not states or error codes.
/// The whole value is replaced. A prefix of an address, a host name or a
/// JSON field must not remain.
#[test]
fn unknown_desktop_values_are_replaced_entirely() {
    const HIDDEN: &str = "<скрыто>";
    let samples = [
        "3405803796",
        "0xcb007114",
        "ip:2001:db8::1234",
        "mac:aa:bb:cc:dd:ee:ff",
        r#""ssid":"Quiet Harbor""#,
        r#"token="short secret""#,
        "relay.example.org",
        "username=alice",
        r#""device_id":"macos-friend-alice""#,
        "203.0.113.20",
        "2001:db8:85a3::8a2e:370:7334",
        concat!("/", "Users/fixture-owner/Library/identity.json"),
        "ssid=CafeFixtureNet",
    ];
    for sample in samples {
        let text = friend_mask(sample, Some("macos-friend-alice"));
        assert_eq!(text, HIDDEN, "{sample} -> {text}");
    }
    assert_eq!(friend_mask(HIDDEN, None), HIDDEN);
    assert_eq!(
        friend_mask("session_identity_expired", None),
        "session_identity_expired"
    );
    assert_eq!(friend_mask("none", None), "none");
}

fn scratch_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "aegis-diag-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    dir
}

struct Scratch(std::path::PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_desktop_file_is_created_once_and_never_through_a_link() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let scratch = Scratch(scratch_dir());
    let desktop = scratch.0.join("Desktop");
    std::fs::create_dir(&desktop).unwrap();
    let name = diagnostic_file_name(NOW);
    let body = "states only\n";
    assert!(save_diagnostic_file(&desktop, &name, body).is_ok());
    let path = desktop.join(&name);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), body);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert_eq!(
        save_diagnostic_file(&desktop, &name, "overwrite").unwrap_err(),
        SaveError::AlreadyExists
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), body);

    let outside = scratch.0.join("outside.txt");
    std::fs::write(&outside, b"keep-outside").unwrap();
    let link_name = diagnostic_file_name(NOW + 86_400);
    symlink(&outside, desktop.join(&link_name)).unwrap();
    assert_eq!(
        save_diagnostic_file(&desktop, &link_name, "followed").unwrap_err(),
        SaveError::Symlink
    );
    assert_eq!(std::fs::read(&outside).unwrap(), b"keep-outside");
    assert!(std::fs::symlink_metadata(desktop.join(&link_name))
        .unwrap()
        .file_type()
        .is_symlink());

    let elsewhere = scratch.0.join("real-desktop");
    std::fs::create_dir(&elsewhere).unwrap();
    let linked_desktop = scratch.0.join("linked-desktop");
    symlink(&elsewhere, &linked_desktop).unwrap();
    assert_eq!(
        save_diagnostic_file(&linked_desktop, &name, body).unwrap_err(),
        SaveError::DesktopUnavailable
    );
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);

    let nested = scratch.0.join("nested");
    std::fs::create_dir(&nested).unwrap();
    assert_eq!(
        save_diagnostic_file(&desktop, "../nested/AEGIS-диагностика-2026-11-07.txt", body)
            .unwrap_err(),
        SaveError::BadName
    );
    assert_eq!(std::fs::read_dir(&nested).unwrap().count(), 0);
    assert_eq!(
        save_diagnostic_file(std::path::Path::new("Desktop"), &name, body).unwrap_err(),
        SaveError::DesktopUnavailable
    );

    let dir_name = diagnostic_file_name(NOW + 2 * 86_400);
    let as_dir = desktop.join(&dir_name);
    std::fs::create_dir(&as_dir).unwrap();
    assert_eq!(
        save_diagnostic_file(&desktop, &dir_name, body).unwrap_err(),
        SaveError::AlreadyExists
    );
    assert!(as_dir.is_dir());
    assert_eq!(std::fs::read_dir(&as_dir).unwrap().count(), 0);
}

/// An inherited Desktop ACL grants read even after `fchmod(0600)`. The saved
/// file must not keep that entry. Owner and mode are the open file's, not a
/// path looked up again.
#[test]
fn an_inherited_desktop_acl_does_not_remain_on_the_saved_file() {
    use std::os::unix::fs::MetadataExt;

    let scratch = Scratch(scratch_dir());
    let desktop = scratch.0.join("Desktop");
    std::fs::create_dir(&desktop).unwrap();
    let chmod = std::process::Command::new("/bin/chmod")
        .args([
            "+a",
            "everyone allow read,file_inherit,directory_inherit",
            desktop.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(chmod.success(), "chmod +a failed");

    let probe = desktop.join("probe");
    std::fs::write(&probe, b"probe").unwrap();
    let probe_acl = acl_text(&probe);
    assert!(
        probe_acl.contains("allow"),
        "the temp directory did not inherit an ACL: {probe_acl}"
    );

    let name = diagnostic_file_name(NOW + 3 * 86_400);
    let body = "states only\n";
    assert!(save_diagnostic_file(&desktop, &name, body).is_ok());
    let path = desktop.join(&name);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), body);
    let meta = std::fs::symlink_metadata(&path).unwrap();
    assert!(meta.file_type().is_file());
    assert_eq!(meta.mode() & 0o777, 0o600);
    assert_eq!(meta.uid(), unsafe { libc::geteuid() });
    let acl = acl_text(&path);
    assert!(
        !acl.contains("allow") && !acl.contains("deny"),
        "saved file kept an ACL:\n{acl}"
    );
}

#[test]
fn the_desktop_file_calls_tunnel_lines_the_last_buffer_events() {
    let events = dirty_events();
    let text = friend_report(&FriendReport {
        now: NOW,
        app_version: "0.4.12",
        app_build: "120",
        macos_version: "15.6.1",
        arch: "aarch64",
        observation: &dirty_observation(),
        device_id: Some(DEVICE_ID),
        events: &events,
    });
    assert!(
        text.contains("последние 50 событий из буфера:"),
        "heading presented the capped list as a complete history:\n{text}"
    );
    assert!(!text.contains("tunnel and carriers:"), "{text}");
}

fn acl_text(path: &std::path::Path) -> String {
    let listed = std::process::Command::new("/bin/ls")
        .args(["-le", path.to_str().unwrap()])
        .output()
        .unwrap();
    String::from_utf8(listed.stdout).unwrap()
}
