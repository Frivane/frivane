//! Process-local connection observations, independent of all persistent sinks.
pub mod android_routes;
mod clock;
pub mod diagnostics;
mod feed;
pub mod view;
pub mod wire;

use crate::{runtime_event_stream as policy, runtime_events::RuntimeEventCode as Runtime};
use std::{
    collections::VecDeque,
    sync::{LazyLock, Mutex, MutexGuard},
    time::{Duration, Instant},
};
use wire::{Code, Event, EventSchema, Network, Status, StatusSchema, Transport};

#[derive(Default)]
struct Observations {
    started: Option<Instant>,
    network: Option<Network>,
    sequence: u64,
    events: VecDeque<Event>,
    transport: Option<Transport>,
    latency: Option<f64>,
    jitter: Option<f64>,
    loss: Option<f64>,
    measured: Option<Instant>,
}

fn state() -> MutexGuard<'static, Observations> {
    static STATE: LazyLock<Mutex<Observations>> = LazyLock::new(Default::default);
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

fn enabled() -> bool {
    !cfg!(forensic_safe) && !policy::forensic_redact_enabled()
}
pub(crate) fn clear_feed() {
    let mut s = state();
    s.events.clear();
    s.sequence = 0;
}

/// A tunnel stop ends the history. A carrier rebuild does not.
pub fn stopped() {
    *state() = Observations::default();
}

pub fn selected(transport: Transport) {
    state().select(transport, None, enabled());
}

pub fn route_event(code: Code, to: Option<Transport>, cause: Option<&str>) {
    let reason = cause.and_then(|s| feed::reason(&serde_json::Value::from(s)));
    state().append(code, None, to, reason, enabled());
}

impl Observations {
    fn measure(&mut self, latency: Option<f64>) {
        self.measured = Some(Instant::now());
        self.latency = latency;
        self.loss = None;
        self.jitter = None;
    }

    fn observe(&mut self, event: Runtime, fields: &serde_json::Value, allowed: bool) {
        use Runtime::*;
        let code = match event {
            IngressBackendStarted => {
                self.started.get_or_insert_with(Instant::now);
                return;
            }
            RelayCarrierStateChanged => match fields["transition"].as_str() {
                Some("cooldown_started") => Code::RouteUnavailable,
                Some("active_switched") => Code::AlternativeRouteSelected,
                Some("recovered") => Code::ConnectionRestored,
                _ => return,
            },
            RelayFailoverRecoveryObserved => Code::ConnectionRestored,
            DirectRelayHandoffSucceeded => Code::AlternativeRouteSelected,
            DirectTerminalFailClosed | RelayEndpointShortCircuitFastFail => Code::RouteUnavailable,
            HybridFlowBlockedFailClosed => Code::PathBlocked,
            DeviceCertificateRenewed => Code::CertificateRenewed,
            DeviceRenewalFailed => Code::RenewalFailed,
            DirectSessionSucceeded | DirectActiveStallProbeFinished
                if matches!(
                    fields["probe_outcome_class"].as_str(),
                    Some("success" | "success_degraded")
                ) =>
            {
                self.select(Transport::Direct, None, allowed);
                self.measure(fields["latency_ms"].as_u64().map(|n| n as f64));
                return;
            }
            RelaySessionSucceeded => {
                let Some(t) = feed::transport(&fields["chosen_transport"]) else {
                    return;
                };
                let latency = fields["opening_latency_ms"].as_u64().map(|n| n as f64);
                if self.transport != Some(t) || (latency.is_some() && t != Transport::Quic) {
                    let reason = feed::reason(&fields["switch_reason"])
                        .or_else(|| feed::reason(&fields["reason"]));
                    self.select(t, reason, allowed);
                    self.measure(latency);
                }
                return;
            }
            _ => return,
        };
        match code {
            Code::AlternativeRouteSelected | Code::ConnectionRestored | Code::RouteUnavailable => {
                self.route(code, fields, allowed);
            }
            _ => self.push(code, allowed),
        }
    }

    fn snapshot(&self, allowed: bool) -> Status {
        let fresh = self
            .measured
            .is_some_and(|t| t.elapsed() < Duration::from_secs(60));
        Status {
            schema: StatusSchema::V1,
            running: self.started.is_some(),
            uptime_ms: self.started.map(|s| s.elapsed().as_millis() as u64),
            network_type: self.network,
            transport: self.transport,
            latency_ms: self.latency.filter(|_| fresh),
            jitter_ms: self.jitter.filter(|_| fresh),
            loss_percent: self.loss.filter(|_| fresh),
            feed_enabled: allowed,
            events: if allowed {
                self.events.iter().copied().collect()
            } else {
                vec![]
            },
        }
    }
}

pub(crate) fn observe(event: Runtime, fields: &serde_json::Value) {
    // The ingress UDP event path runs per packet.
    if event.surface() == crate::runtime_events::RuntimeEventSurface::Ingress
        && event != Runtime::IngressBackendStarted
    {
        return;
    }
    state().observe(event, fields, enabled());
}

pub fn record_event(code: Code) {
    state().push(code, enabled());
}

pub fn network_changed(network: Option<Network>) {
    let mut s = state();
    if s.network.is_some() && s.network != network {
        if network.is_some() {
            s.push(Code::NetworkChanged, enabled());
        }
        s.measured = None;
        s.transport = None;
    }
    s.network = network;
}

pub fn connection_status_v1() -> Status {
    state().snapshot(enabled())
}

pub fn mobile_status(running: bool, up_ms: u64, actual: &str, rtt: Option<u64>) -> Status {
    let mut status = connection_status_v1();
    let previous = status.transport;
    status.running = running;
    status.uptime_ms = running.then_some(up_ms);
    status.transport = match actual {
        "quic" if running => Some(Transport::Quic),
        "chrome_tls" if running => Some(Transport::Tls),
        _ => None,
    };
    if previous != status.transport || status.transport.is_none() {
        status.latency_ms = None;
    }
    if status.transport != Some(Transport::Quic) {
        status.jitter_ms = None;
        status.loss_percent = None;
    }
    status.latency_ms = if running {
        rtt.map(|n| n as f64).or(status.latency_ms)
    } else {
        None
    };
    status
}

/// Keep the sampler scoped to its connection owner. Only ACK progress on the
/// same path supplies a second RTT observation for jitter.
pub struct Sampler(tokio::task::JoinHandle<()>);
impl Drop for Sampler {
    fn drop(&mut self) {
        self.0.abort();
    }
}
pub fn sample_quic(conn: &quinn::Connection) -> Sampler {
    let conn = conn.clone();
    Sampler(tokio::spawn(async move {
        let mut last = None;
        loop {
            let stats = conn.stats();
            let path = stats.path;
            let acks = stats.frame_rx.acks;
            let peer = conn.remote_address();
            if acks > 0 && !path.rtt.is_zero() && last.is_none_or(|(a, _, _)| a != acks) {
                let rtt = path.rtt.as_secs_f64() * 1000.;
                let mut s = state();
                // Late ACKs on a superseded connection cannot select it again.
                if last.is_none() {
                    s.select(Transport::Quic, None, enabled());
                }
                if s.transport != Some(Transport::Quic) {
                    return;
                }
                s.measure(Some(rtt));
                s.loss = loss(path.sent_packets, path.lost_packets);
                s.jitter = last.and_then(|(_, prev, addr): (u64, f64, _)| {
                    (peer == addr).then_some((prev - rtt).abs())
                });
                last = Some((acks, rtt, peer));
            }
            tokio::select! {_=conn.closed()=>break,_=tokio::time::sleep(Duration::from_secs(1))=>{}}
        }
    }))
}
fn loss(sent: u64, lost: u64) -> Option<f64> {
    (sent > 0 && lost <= sent).then(|| 100. * lost as f64 / sent as f64)
}
#[cfg(test)]
mod tests;
