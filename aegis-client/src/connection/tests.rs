use super::*;
use serde_json::json;

#[test]
fn schema_privacy_and_ring() {
    let mut state = Observations::default();
    let fields = json!({"target":"192.0.2.1","server":"secret.example","network":"Home WiFi","transition":"active_switched"});
    for _ in 0..53 {
        state.observe(Runtime::RelayCarrierStateChanged, &fields, true);
    }
    state.observe(Runtime::IngressUdpDatagramObserved, &fields, true);
    let status = serde_json::to_value(state.snapshot(true)).unwrap();
    assert_eq!(status["schema"], "connection_status_v1");
    assert_eq!(status["events"].as_array().unwrap().len(), 50);
    let seconds = status["events"][0]["local_seconds"].as_u64().unwrap();
    assert!(seconds < 86400);
    assert_eq!(
        status["events"][0],
        json!({"schema":"connection_event_v1","sequence":4,"code":"alternative_route_selected","local_seconds":seconds})
    );
    for key in [
        "latency_ms",
        "jitter_ms",
        "loss_percent",
        "network_type",
        "transport",
        "uptime_ms",
    ] {
        assert_eq!(status.get(key), Some(&serde_json::Value::Null));
    }
    for bad in ["192.0.2.1", "secret.example", "Home WiFi"] {
        assert!(!status.to_string().contains(bad));
    }
    assert!(state.snapshot(false).events.is_empty());
    state.observe(Runtime::DeviceCertificateRenewed, &fields, false);
    assert!(state.snapshot(true).events.is_empty());
}

#[test]
fn mapping_and_measurements() {
    let mut state = Observations::default();
    state.observe(Runtime::DeviceCertificateRenewed, &json!({}), true);
    assert_eq!(state.events[0].code, Code::CertificateRenewed);
    let code = Code::ConnectionRestored;
    assert_ne!(code.text("ru_RU"), code.text("es"));
    assert_ne!(code.text("en"), code.text("es"));
    state.observe(
        Runtime::DirectActiveStallProbeFinished,
        &json!({"probe_outcome_class":"success","latency_ms":34}),
        true,
    );
    assert_eq!(state.latency, Some(34.));
    assert_eq!(loss(0, 0), None);
    assert_eq!(loss(20, 1), Some(5.));
    state.select(Transport::Quic, None, true);
    state.measure(Some(12.));
    state.loss = loss(20, 1);
    state.jitter = Some(3.);
    state.observe(
        Runtime::RelaySessionSucceeded,
        &json!({"chosen_transport":"LegacyTls"}),
        true,
    );
    assert_eq!((state.loss, state.jitter), (None, None));
}

#[tokio::test]
async fn export_only_reports_codes() {
    let cfg = aegis_core::RelaySettings {
        server: "secret.example:443".into(),
        auth_token: "private-token".into(),
        transport_priority: vec![aegis_core::TunnelTransportFamily::LegacyTls],
        ..Default::default()
    };
    let report = diagnostics::diagnose(Some(&cfg), |_, _| async {
        Err(wire::Refusal::TlsHandshake)
    })
    .await;
    let json = serde_json::to_string(&report).unwrap();
    assert!(json.contains("tls_handshake"));
    for bad in ["secret.example", "private-token", "192.0.2.1", "2001:db8"] {
        assert!(!json.contains(bad));
    }
}

#[test]
fn rejects_free_text_and_wrong_schema() {
    let mut value = serde_json::to_value(Observations::default().snapshot(true)).unwrap();
    value["network_type"] = json!("Cafe SSID");
    assert!(serde_json::from_value::<Status>(value.clone()).is_err());
    value["network_type"] = json!("wifi");
    value["schema"] = json!("connection_status_v2");
    assert!(serde_json::from_value::<Status>(value).is_err());
    assert!(serde_json::from_value::<Event>(json!({"schema":"connection_event_v1","sequence":1,"code":"network_changed","server":"secret.example"})).is_err());
    assert!(serde_json::from_value::<wire::Report>(json!({"diagnostics_v1":[{"check":"relay","transport":"tls","refusal_site":"secret.example"}]})).is_err());
}

#[test]
fn closed_transition_mapping() {
    for (transition, expected) in [
        ("active_switched", Code::AlternativeRouteSelected),
        ("cooldown_started", Code::RouteUnavailable),
        ("recovered", Code::ConnectionRestored),
    ] {
        let mut s = Observations::default();
        s.observe(
            Runtime::RelayCarrierStateChanged,
            &json!({"transition":transition}),
            true,
        );
        s.observe(
            Runtime::RelayCarrierStateChanged,
            &json!({"transition":"arbitrary"}),
            true,
        );
        assert_eq!(s.events.len(), 1);
        assert_eq!(s.events[0].code, expected);
    }
}

#[tokio::test]
async fn one_result_per_configured_transport() {
    use aegis_core::TunnelTransportFamily::{GrpcStream, MasqueDerived};
    let cfg = aegis_core::RelaySettings {
        transport_priority: vec![GrpcStream],
        udp_transport_priority: Some(vec![GrpcStream, MasqueDerived]),
        ..Default::default()
    };
    let report = diagnostics::diagnose(Some(&cfg), |_, _| async { Ok(()) }).await;
    let transports: Vec<_> = report
        .diagnostics_v1
        .iter()
        .filter_map(|row| row.transport)
        .collect();
    assert_eq!(transports, [Transport::GrpcStream, Transport::Quic]);
}

#[test]
fn runtime_policy_erases_feed_without_a_sink() {
    // Isolate process-wide switches from parallel runtime privacy tests.
    const CHILD: &str = "CONNECTION_POLICY_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "connection::tests::runtime_policy_erases_feed_without_a_sink",
            ])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(result.success());
        return;
    }
    let emit = || {
        policy::emit(
            "info",
            Runtime::DeviceCertificateRenewed,
            "unused",
            json!({"target":"secret.example"}),
        )
    };
    policy::set_private_logs(false);
    emit();
    assert_eq!(
        connection_status_v1().events.len(),
        usize::from(!cfg!(forensic_safe))
    );
    policy::set_private_logs(true);
    assert!(connection_status_v1().events.is_empty());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("private.jsonl");
    policy::init(Some(path.clone())).unwrap();
    policy::emit(
        "info",
        Runtime::RelaySessionSucceeded,
        "unused",
        json!({"chosen_transport":"MasqueDerived","target":"secret.example"}),
    );
    let snapshot = connection_status_v1();
    assert_eq!(snapshot.feed_enabled, !cfg!(forensic_safe));
    if cfg!(forensic_safe) {
        assert!(snapshot.events.is_empty());
        assert!(!path.exists());
    } else {
        assert_eq!(snapshot.events.len(), 1);
        assert_eq!(snapshot.events[0].to, Some(Transport::Quic));
        selected(Transport::Tls);
        check_android_panel();
        let disk = std::fs::read_to_string(path).unwrap();
        let event: serde_json::Value = serde_json::from_str(&disk).unwrap();
        assert_eq!(event["fields"], json!({"diagnostics":"private"}));
        assert_eq!(event["event_code"], "relay_session_succeeded");
        for bad in [
            "protocol_switched",
            "local_seconds",
            "secret.example",
            "MasqueDerived",
        ] {
            assert!(!disk.contains(bad));
        }
    }
    stopped();
    assert!(connection_status_v1().events.is_empty());
    assert_eq!(connection_status_v1().transport, None);
    policy::set_private_logs(false);
    assert!(connection_status_v1().events.is_empty());
    emit();
    policy::set_forensic_redact(true);
    emit();
    assert!(!connection_status_v1().feed_enabled);
    policy::set_forensic_redact(false);
    assert!(connection_status_v1().events.is_empty());
}

#[test]
fn app_details_obey_limit_locale_and_privacy() {
    let mut observations = Observations::default();
    for _ in 0..51 {
        observations.push(Code::NetworkChanged, true);
    }
    let mut status = observations.snapshot(true);
    for lang in ["en", "ru", "es"] {
        let event = Code::NetworkChanged.text(lang);
        assert_eq!(view::details(&status, lang, 3).matches(event).count(), 3);
        assert_eq!(view::details(&status, lang, 50).matches(event).count(), 50);
        assert_eq!(view::details(&status, lang, 3).matches('—').count(), 6);
    }
    status.feed_enabled = false;
    assert!(!view::details(&status, "en", 50).contains(Code::NetworkChanged.text("en")));
}

fn row(check: wire::Check, refusal_site: Option<wire::Refusal>) -> wire::ResultRow {
    wire::ResultRow {
        check,
        transport: None,
        refusal_site,
    }
}

#[test]
fn every_refusal_has_plain_words() {
    use wire::Refusal::*;
    const ALL: [wire::Refusal; 27] = [
        ConfigLoad,
        ConfigAccess,
        ConfigEncoding,
        ConfigParse,
        ConfigValidation,
        NoTransport,
        EndpointParse,
        ProfileAdmission,
        TcpConnect,
        TlsAuthority,
        TlsConfig,
        TlsHandshake,
        EchRejected,
        AlpnMismatch,
        QuicAuthority,
        QuicConfig,
        QuicBind,
        QuicConnect,
        QuicHandshake,
        Timeout,
        ResolverRead,
        ResolverParse,
        ResolverStub,
        RouteLookup,
        OutsideTunnel,
        UnsupportedPlatform,
        ServiceUnavailable,
    ];
    // Does not compile when a variant is added without being listed in ALL.
    let index = |r: wire::Refusal| match r {
        ConfigLoad => 0,
        ConfigAccess => 1,
        ConfigEncoding => 2,
        ConfigParse => 3,
        ConfigValidation => 4,
        NoTransport => 5,
        EndpointParse => 6,
        ProfileAdmission => 7,
        TcpConnect => 8,
        TlsAuthority => 9,
        TlsConfig => 10,
        TlsHandshake => 11,
        EchRejected => 12,
        AlpnMismatch => 13,
        QuicAuthority => 14,
        QuicConfig => 15,
        QuicBind => 16,
        QuicConnect => 17,
        QuicHandshake => 18,
        Timeout => 19,
        ResolverRead => 20,
        ResolverParse => 21,
        ResolverStub => 22,
        RouteLookup => 23,
        OutsideTunnel => 24,
        UnsupportedPlatform => 25,
        ServiceUnavailable => 26,
    };
    for (i, refusal) in ALL.into_iter().enumerate() {
        assert_eq!(index(refusal), i);
        let code = json!(refusal).as_str().unwrap().to_owned();
        let words = ["en", "ru", "es"].map(|l| refusal.text(l));
        assert_ne!(words[0], words[1], "{code}");
        assert_ne!(words[1], words[2], "{code}");
        for text in words {
            assert!(!text.is_empty() && !text.contains('_'), "{code}: {text}");
            assert_ne!(text, code);
            let lower = text.to_lowercase();
            for bad in ["unknown", "неизвестно", "не знаю", "desconocido"] {
                assert!(!lower.contains(bad), "{code}: {text}");
            }
        }
        // The text view shows the words, never the code.
        let report = wire::Report {
            diagnostics_v1: vec![row(wire::Check::Relay, Some(refusal))],
            server_ipv6: None,
        };
        for lang in ["en", "ru", "es"] {
            let text = view::results(&report, lang);
            assert!(!text.contains(&code) && !text.contains('_'), "{text}");
        }
        assert!(json!(report).to_string().contains(&code));
    }
    assert_eq!(Timeout.text("ru_RU.UTF-8"), "Сервер не ответил");
    assert_eq!(OutsideTunnel.text("es"), "El tráfico sale fuera del túnel");
}

#[test]
fn system_checked_rows_are_left_out_of_the_text() {
    let mut rows = diagnostics::unavailable_routes();
    rows.push(wire::ResultRow {
        check: wire::Check::Relay,
        transport: Some(Transport::Tls),
        refusal_site: None,
    });
    let report = wire::Report {
        diagnostics_v1: rows,
        server_ipv6: None,
    };
    for lang in ["en", "ru", "es"] {
        assert_eq!(view::results(&report, lang), "TLS   OK");
    }
    // The machine report still says the platform checked these itself.
    let json = json!(report).to_string();
    assert_eq!(json.matches("unsupported_platform").count(), 3);
    assert!(!json.contains("server_ipv6"));
}

#[test]
fn ipv6_without_server_ipv6_is_calm_and_true() {
    use wire::{Check, Refusal};
    let mut report = wire::Report {
        diagnostics_v1: vec![
            row(Check::Ipv4Route, None),
            row(Check::Ipv6Route, Some(Refusal::RouteLookup)),
        ],
        server_ipv6: Some(wire::ServerIpv6::Absent),
    };
    for (lang, line) in [
        (
            "ru",
            "IPv4   OK\nIPv6 закрыт: у сервера нет IPv6, утечки нет",
        ),
        (
            "en",
            "IPv4   OK\nIPv6 closed: the server has no IPv6, no leak",
        ),
        (
            "es",
            "IPv4   OK\nIPv6 cerrado: el servidor no tiene IPv6, no hay fugas",
        ),
    ] {
        assert_eq!(view::results(&report, lang), line);
    }
    // The measured code stays in the machine report next to the record.
    let json = json!(report).to_string();
    assert!(json.contains("route_lookup") && json.contains(r#""server_ipv6":"absent""#));
    let back: wire::Report = serde_json::from_str(&json).unwrap();
    assert_eq!(back.server_ipv6, Some(wire::ServerIpv6::Absent));
    // A route that really leaves the tunnel is never called safe.
    report.diagnostics_v1[1].refusal_site = Some(Refusal::OutsideTunnel);
    assert_eq!(
        view::results(&report, "ru"),
        "IPv4   OK\nIPv6   Трафик идёт мимо туннеля"
    );
}

#[test]
fn ipv6_without_a_record_is_unchanged() {
    use wire::{Check, Refusal};
    // Reports from before the field still parse; the field stays absent.
    let mut report: wire::Report = serde_json::from_value(json!({"diagnostics_v1":[
        {"check":"ipv6_route","transport":null,"refusal_site":"route_lookup"}]}))
    .unwrap();
    assert_eq!(report.server_ipv6, None);
    assert_eq!(view::results(&report, "ru"), "IPv6   Маршрут не найден");
    assert_eq!(view::results(&report, "en"), "IPv6   Route not found");
    assert_eq!(view::results(&report, "es"), "IPv6   Ruta no encontrada");
    report.diagnostics_v1[0].refusal_site = None;
    assert_eq!(view::results(&report, "ru"), "IPv6   OK");
    report
        .diagnostics_v1
        .push(row(Check::DnsRoute, Some(Refusal::ResolverStub)));
    assert_eq!(
        view::results(&report, "ru"),
        "IPv6   OK\nDNS   Проблема с настройками DNS"
    );
    assert!(!json!(report).to_string().contains("server_ipv6"));
    assert!(
        serde_json::from_value::<wire::Report>(json!({"diagnostics_v1":[],
        "server_ipv6":"native"}))
        .is_err()
    );
}

#[test]
fn android_routes_require_tunnel_and_never_export_inputs() {
    let mut report = wire::Report {
        diagnostics_v1: diagnostics::unavailable_routes(),
        server_ipv6: None,
    };
    let mut facts = json!({"vpn":true, "addresses":["198.19.255.1","fd00:ae61::1"],
        "dns":["198.19.255.2"],"routes":["192.0.0.0/8","198.19.0.0/16","::/0"]});
    android_routes::apply(&mut report, facts.to_string().as_bytes());
    assert!(report
        .diagnostics_v1
        .iter()
        .all(|r| r.refusal_site.is_none()));
    facts["dns"] = json!(["192.0.2.83"]);
    facts["routes"] = json!(["::/0"]);
    android_routes::apply(&mut report, facts.to_string().as_bytes());
    assert_eq!(
        report.diagnostics_v1[0].refusal_site,
        Some(wire::Refusal::RouteLookup)
    );
    assert_eq!(
        report.diagnostics_v1[2].refusal_site,
        Some(wire::Refusal::OutsideTunnel)
    );
    assert!(!json!(report).to_string().contains("192.0.2.83"));
    facts["vpn"] = json!(false);
    android_routes::apply(&mut report, facts.to_string().as_bytes());
    assert!(report
        .diagnostics_v1
        .iter()
        .all(|r| r.refusal_site.is_some()));
}

#[test]
fn first_pick_switch_return_and_repeated_samples() {
    let mut s = Observations::default();
    for (name, reason) in [
        ("MasqueDerived", ""),
        ("MasqueDerived", ""),
        ("LegacyTls", "quic_timeout"),
        ("LegacyTls", ""),
        ("MasqueDerived", "private.example"),
    ] {
        s.observe(
            Runtime::RelaySessionSucceeded,
            &json!({"chosen_transport":name,"switch_reason":reason,"opening_latency_ms":7}),
            true,
        );
    }
    assert_eq!(s.events.len(), 3);
    for (i, event) in s.events.iter_mut().enumerate() {
        assert_eq!(event.sequence, i as u64 + 1);
        assert_eq!(event.code, Code::ProtocolSwitched);
        event.local_seconds = Some(3723);
    }
    assert_eq!(s.events[0].line("ru"), "01:02:03 · Протокол: QUIC");
    assert_eq!(s.events[2].line("en"), "01:02:03 · Protocol: TLS → QUIC");
    for (lang, text) in [
        ("ru", "Протокол: QUIC → TLS — QUIC не отвечает"),
        ("en", "Protocol: QUIC → TLS — QUIC not responding"),
        ("es", "Protocolo: QUIC → TLS — QUIC no responde"),
    ] {
        assert_eq!(s.events[1].line(lang), format!("01:02:03 · {text}"));
    }
    let old: Event = serde_json::from_value(json!({
        "schema":"connection_event_v1","sequence":99,"code":"network_changed"
    }))
    .unwrap();
    assert_eq!(old.line("en"), "— · Network changed");
}

#[test]
fn route_protocols_and_closed_causes() {
    let mut s = Observations::default();
    for transition in ["active_switched", "recovered"] {
        s.observe(
            Runtime::RelayCarrierStateChanged,
            &json!({"transition":transition,"from_transport":"quic","to_transport":"tls","reason":"blocked"}),
            true,
        );
    }
    assert!(s.events[0]
        .line("en")
        .ends_with("Alternative route selected: QUIC → TLS — QUIC blocked"));
    assert!(s.events[1]
        .line("ru")
        .ends_with("Соединение восстановлено: QUIC → TLS — QUIC заблокирован"));
    s.observe(
        Runtime::RelayCarrierStateChanged,
        &json!({"transition":"cooldown_started","signal":"dial_timeout","carrier_index":1}),
        true,
    );
    assert!(s.events[2]
        .line("ru")
        .ends_with("Маршрут недоступен — не отвечает"));
    assert_eq!(
        feed::reason(&json!("carrier_cooldown")),
        Some(wire::Reason::Cooldown)
    );
    assert_eq!(feed::reason(&json!("arbitrary")), None);
}

#[test]
fn windows_pipe_payload_fits_and_renders_in_the_shared_tray_view() {
    let mut s = Observations::default();
    for _ in 0..50 {
        s.append(
            Code::ProtocolSwitched,
            Some(Transport::GrpcDatagram),
            Some(Transport::Websocket),
            Some(wire::Reason::Blocked),
            true,
        );
    }
    let bytes = serde_json::to_vec(&s.snapshot(true)).unwrap();
    assert!(bytes.len() <= 16384);
    let status: Status = serde_json::from_slice(&bytes).unwrap();
    let text = view::details(&status, "en", 50);
    assert_eq!(
        text.matches("Protocol: gRPC datagram → WebSocket").count(),
        50
    );
}

fn check_android_panel() {
    use crate::android_screen::{render, share_status, Snapshot};
    let raw = render(&Snapshot {
        code: "connected",
        enrolled: true,
        lan: false,
        running: true,
        refused: false,
        renew: "idle",
        relay: "",
        transport: "auto",
        actual: "chrome_tls",
        language: "es",
        autostart: false,
        up_ms: 1000,
        down_bps: 0,
        up_bps: 0,
        rtt_ms: None,
    });
    let screen: serde_json::Value = serde_json::from_str(&raw).unwrap();
    for key in ["summary", "details"] {
        assert!(screen["connection_panel"]["es"][key]
            .as_str()
            .unwrap()
            .contains("Protocolo: QUIC → TLS"));
    }
    assert!(!share_status(&raw).contains("QUIC"));
}
