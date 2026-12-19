//! A diagnostic requests one normal, policy-bound ACK from the live monitor.
//! XPC never waits for a network operation or takes ownership of a session.
use aegis_client::connection::{
    self,
    wire::{Check, Refusal, Report, ResultRow, Status, Transport},
};
use aegis_core::carrier_program::CarrierChannel;
use serde_json::{json, Value};
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

struct Active {
    start: Instant,
    transport: Option<Transport>,
    sample: (Instant, Duration),
    request: Option<Instant>,
    dispatched: bool,
    result: Option<Report>,
}
static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);

fn active() -> std::sync::MutexGuard<'static, Option<Active>> {
    ACTIVE.lock().unwrap_or_else(|e| e.into_inner())
}

pub(crate) struct Session(Instant);
impl Drop for Session {
    fn drop(&mut self) {
        let mut slot = active();
        if slot.as_ref().is_some_and(|a| a.start == self.0) {
            *slot = None;
        }
    }
}

pub(crate) fn ready(observed: &crate::local_identity::ObservedLocalSession) -> Session {
    let channel = observed.selected_channel().ok();
    let latency = observed.ack_exchange_elapsed();
    use CarrierChannel::*;
    let transport = match channel {
        Some(DirectH2 | FrontedH2 | OwnHttpsBridge | WebResponse) => Some(Transport::Tls),
        Some(HttpsWs) => Some(Transport::Websocket),
        Some(MasqueQuic) => Some(Transport::Quic),
        Some(GrpcDatagramDirect | GrpcDatagramFronted) => Some(Transport::GrpcDatagram),
        _ => None,
    };
    if let Some(t) = transport {
        connection::selected(t);
    }
    let start = Instant::now();
    *active() = Some(Active {
        start,
        transport,
        sample: (start, latency),
        request: None,
        dispatched: false,
        result: None,
    });
    Session(start)
}

pub(crate) fn requested() -> bool {
    active()
        .as_ref()
        .is_some_and(|a| a.request.is_some() && !a.dispatched)
}
pub(crate) fn dispatch() {
    if let Some(a) = active().as_mut() {
        a.dispatched = a.request.is_some();
    }
}

fn report(transport: Option<Transport>, refusal_site: Option<Refusal>) -> Report {
    let mut rows = connection::diagnostics::unavailable_routes();
    rows.push(ResultRow {
        check: Check::Relay,
        transport,
        refusal_site,
    });
    Report {
        diagnostics_v1: rows,
        server_ipv6: None,
    }
}

pub(crate) fn ack(exchange: Duration, elapsed: Duration) {
    if let Some(a) = active().as_mut() {
        a.sample = (Instant::now(), exchange);
        if a.dispatched && a.request.is_some_and(|at| at.elapsed() >= elapsed) {
            a.result = Some(report(a.transport, None));
            a.request = None;
        }
    }
}

pub(crate) fn snapshot(request: bool) -> Value {
    let mut status = connection::connection_status_v1();
    let mut guard = active();
    let mut result = None;
    status.running = guard.is_some();
    if let Some(a) = guard.as_mut() {
        status.uptime_ms = Some(a.start.elapsed().as_millis() as u64);
        status.transport = a.transport;
        status.latency_ms = (a.sample.0.elapsed() < Duration::from_secs(60))
            .then_some(a.sample.1.as_secs_f64() * 1000.);
        if a.transport != Some(Transport::Quic) {
            status.jitter_ms = None;
            status.loss_percent = None;
        }
        if a.request
            .is_some_and(|at| at.elapsed() >= Duration::from_secs(10))
        {
            a.result = Some(report(a.transport, Some(Refusal::Timeout)));
            a.request = None;
        }
        if request && a.request.is_none() {
            a.request = Some(Instant::now());
            a.dispatched = false;
            a.result = None;
        }
        result = a.result.clone();
    } else {
        status.uptime_ms = None;
        status.transport = None;
        status.latency_ms = None;
        status.jitter_ms = None;
        status.loss_percent = None;
        if request {
            result = Some(report(None, Some(Refusal::ServiceUnavailable)));
        }
    }
    json!({"connection_status_v1": status, "result": result})
}

pub(crate) fn validate(value: Value) -> Option<Value> {
    if value.as_object()?.len() != 2 {
        return None;
    }
    let status: Status = serde_json::from_value(value.get("connection_status_v1")?.clone()).ok()?;
    let result: Option<Report> = serde_json::from_value(value.get("result")?.clone()).ok()?;
    if !status.valid_feed() {
        return None;
    }
    Some(json!({"connection_status_v1":status, "result":result}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn switch_crosses_the_bridge_only_when_visible() {
        let mut payload = snapshot(false);
        let status = &mut payload["connection_status_v1"];
        status["feed_enabled"] = json!(true);
        status["events"] = json!([{"schema":"connection_event_v1","sequence":1,
            "code":"protocol_switched","local_seconds":0,"from":"quic","to":"tls"}]);
        let reply = validate(payload.clone()).unwrap();
        let status: Status = serde_json::from_value(reply["connection_status_v1"].clone()).unwrap();
        assert!(connection::view::details(&status, "en", 50)
            .contains("00:00:00 · Protocol: QUIC → TLS"));
        payload["connection_status_v1"]["feed_enabled"] = json!(false);
        assert!(validate(payload).is_none());
    }

    #[test]
    fn closed_bridge_rejects_names_and_unknown_keys() {
        let payload = snapshot(false);
        assert_eq!(validate(payload.clone()), Some(payload.clone()));
        let mut malformed = payload.clone();
        malformed["connection_status_v1"]["network_type"] = json!("Home Wi-Fi");
        assert!(validate(malformed).is_none());
        let mut extra = payload;
        extra["address"] = json!("192.0.2.1");
        assert!(validate(extra).is_none());
    }
}
