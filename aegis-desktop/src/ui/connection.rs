use super::{dialog, helper};
use aegis_desktop::{
    action::Action,
    connection::{Check, Network, Report, Shown, Status, Transport},
    Result,
};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use super::language::{language, tr3 as label};

fn transport(value: Option<Transport>) -> &'static str {
    match value {
        None => "—",
        Some(Transport::Direct) => label("Direct", "Напрямую", "Directo"),
        Some(Transport::Tls) => "TLS",
        Some(Transport::Websocket) => "WebSocket",
        Some(Transport::GrpcStream) => "gRPC",
        Some(Transport::GrpcDatagram) => "gRPC Datagram",
        Some(Transport::Quic) => "QUIC",
    }
}

fn metric(value: Option<f64>, unit: &str) -> String {
    value.map_or_else(|| "—".into(), |n| format!("{n:.1} {unit}"))
}

pub fn summary(snapshot: Option<&Status>, limit: usize) -> String {
    let uptime = snapshot.and_then(|s| s.uptime_ms).map_or_else(
        || "—".into(),
        |ms| {
            let secs = ms / 1000;
            format!("{:02}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60)
        },
    );
    let network = match snapshot.and_then(|s| s.network_type) {
        Some(Network::Ethernet) => "Ethernet",
        Some(Network::Wifi) => "Wi-Fi",
        Some(Network::Mobile) => label("Mobile", "Мобильная сеть", "Móvil"),
        None => "—",
    };
    let ms = label("ms", "мс", "ms");
    let mut text = format!(
        "\n{}  {}     {}  {}     {}  {}\n{}  {}     {}  {}     {}  {}\n\n{}",
        label("Uptime", "Время работы", "Tiempo activo"),
        uptime,
        label("Network", "Сеть", "Red"),
        network,
        label("Transport", "Транспорт", "Transporte"),
        transport(snapshot.and_then(|s| s.transport)),
        label("Latency", "Задержка", "Latencia"),
        metric(snapshot.and_then(|s| s.latency_ms), ms),
        label("Jitter", "Джиттер", "Variación"),
        metric(snapshot.and_then(|s| s.jitter_ms), ms),
        label("Packet loss", "Потери", "Pérdida"),
        metric(snapshot.and_then(|s| s.loss_percent), "%"),
        label("Brain activity", "Активность Brain", "Actividad de Brain")
    );
    match snapshot {
        None => text.push_str("  —"),
        Some(s) if !s.feed_enabled => text.push_str(label(
            "  ·  Off for privacy",
            "  ·  Отключено для приватности",
            "  ·  Desactivada por privacidad",
        )),
        Some(s) if s.events.is_empty() => text.push_str(label(
            "  ·  No events yet",
            "  ·  Пока нет событий",
            "  ·  Sin eventos",
        )),
        Some(s) => {
            for event in s.events.iter().rev().take(limit) {
                text.push_str("\n  ");
                text.push_str(&event.line(&language()));
            }
        }
    }
    text
}

pub fn details() -> Result<()> {
    let state: aegis_desktop::model::Status =
        serde_json::from_str(&helper::call(Action::Status, None, false)?)?;
    let mut child = Command::new("/usr/bin/zenity")
        .args([
            "--text-info",
            "--title=Frivane",
            "--width=660",
            "--height=550",
        ])
        .stdin(Stdio::piped())
        .spawn()?;
    if let Some(mut input) = child.stdin.take() {
        input.write_all(summary(state.connection_status_v1.as_ref(), 50).as_bytes())?;
    }
    child.wait()?;
    Ok(())
}

pub fn watch() -> Result<()> {
    let mut source = Command::new("/usr/bin/pkexec")
        .args([aegis_desktop::HELPER, Action::Watch.name()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut rows = BufReader::new(source.stdout.take().ok_or("missing status")?).lines();
    let Some(first) = rows.next() else {
        source.wait()?;
        dialog::show(
            "--info",
            label(
                "Service unavailable",
                "Служба недоступна",
                "Servicio no disponible",
            ),
        )?;
        return Ok(());
    };
    let mut status: Status = serde_json::from_str(&first?)?;
    if !status.feed_enabled {
        drop(rows);
        source.wait()?;
        dialog::show("--info", &summary(Some(&status), 0))?;
        return Ok(());
    }
    let mut view = Command::new("/usr/bin/zenity")
        .args([
            "--progress",
            "--pulsate",
            "--auto-close",
            "--no-markup",
            "--width=630",
            "--title=Frivane",
            "--text",
            label("Brain activity", "Активность Brain", "Actividad de Brain"),
        ])
        .stdin(Stdio::piped())
        .spawn()?;
    if let Some(mut input) = view.stdin.take() {
        loop {
            if writeln!(
                input,
                "# {}",
                summary(Some(&status), 8).trim().replace('\n', "\\n")
            )
            .is_err()
                || view.try_wait()?.is_some()
            {
                break;
            }
            let Some(row) = rows.next() else { break };
            status = serde_json::from_str(&row?)?;
        }
    }
    drop(rows);
    source.wait()?;
    view.wait()?;
    Ok(())
}

pub fn results(report: &Report) -> String {
    let mut out = label(
        "Route checks and relay handshakes",
        "Проверка маршрутов и соединений",
        "Rutas y conexiones",
    )
    .to_owned();
    let lang = language();
    for row in &report.diagnostics_v1 {
        let name = match row.check {
            Check::DnsRoute => "DNS",
            Check::Ipv4Route => "IPv4",
            Check::Ipv6Route => "IPv6",
            Check::Relay => transport(row.transport),
            Check::Service => "Frivane",
        };
        // Plain words only; the codes stay in the saved JSON report.
        match row.shown(report.server_ipv6, &lang) {
            Shown::Hidden => {}
            Shown::After(text) => out.push_str(&format!("\n{name}    {text}")),
            Shown::Whole(line) => out.push_str(&format!("\n{line}")),
        }
    }
    out.push_str(label(
        "\n\nSave the diagnostics log?",
        "\n\nСохранить журнал диагностики?",
        "\n\n¿Guardar el registro?",
    ));
    out
}

#[test]
fn results_show_words_not_codes() {
    use aegis_desktop::connection::{Refusal, ResultRow, ServerIpv6};
    let row = |check, refusal_site| ResultRow {
        check,
        transport: None,
        refusal_site,
    };
    let mut report = Report {
        diagnostics_v1: vec![
            row(Check::Ipv4Route, Some(Refusal::OutsideTunnel)),
            row(Check::Ipv6Route, Some(Refusal::RouteLookup)),
            row(Check::DnsRoute, Some(Refusal::UnsupportedPlatform)),
        ],
        server_ipv6: None,
    };
    let lang = language();
    let text = results(&report);
    for code in ["outside_tunnel", "route_lookup", "unsupported_platform"] {
        assert!(!text.contains(code), "{text}");
    }
    assert!(text.contains(&format!("IPv4    {}", Refusal::OutsideTunnel.text(&lang))));
    assert!(text.contains(&format!("IPv6    {}", Refusal::RouteLookup.text(&lang))));
    assert!(!text.contains("\nDNS"));
    report.server_ipv6 = Some(ServerIpv6::Absent);
    let calm = report.diagnostics_v1[1].shown(report.server_ipv6, &lang);
    let Shown::Whole(line) = calm else {
        panic!("{calm:?}");
    };
    assert!(results(&report).contains(&format!("\n{line}")));
}

#[test]
fn unavailable_metrics_stay_blank() {
    let text = summary(None, 50);
    assert_eq!(text.matches('—').count(), 7);
    assert!(!text.contains("0.0"));
}

#[test]
fn helper_snapshot_shows_time_and_switch() {
    let status: Status = serde_json::from_value(serde_json::json!({
        "schema":"connection_status_v1", "running":true, "feed_enabled":true,
        "events":[{"schema":"connection_event_v1", "sequence":999,
        "code":"protocol_switched","local_seconds":86399,"from":"quic","to":"tls"}]
    }))
    .unwrap();
    let text = summary(Some(&status), 8);
    assert!(text.contains("23:59:59 · "));
    assert!(text.contains("QUIC → TLS"));
    assert!(!text.contains("999"));
}
