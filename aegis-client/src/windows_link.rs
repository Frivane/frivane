//! The Windows service's knowledge of its relay link (`aegis_core::link_state`):
//! flow outcomes raise a doubt, one policy ACK settles it, and the window reads
//! the result. The packet engine and the kill switch do not depend on it: in
//! every state other than `Confirmed` the network stays closed as before.
use crate::ingress::wide::packet_engine_services::ClientRelayServices;
use aegis_client::{
    device_certificate_status::DeviceRefusal,
    packet_engine::services::{EngineEvent, EventSink, RelayServices, RelayWork},
    relay_runtime_types::{ConnectTarget, UdpPacket},
};
use aegis_core::{
    link_state::{Link, Outcome, Tracker},
    RelaySettings,
};
use std::{
    future::Future,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{net::TcpStream, sync::mpsc};

/// One question to the relay. A path that answers later is as good as silent.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);
const TICK: Duration = Duration::from_secs(1);
/// A tick this late means that the PC slept.
const SLEPT: Duration = Duration::from_secs(15);

pub(crate) fn outcome<T>(result: &anyhow::Result<T>) -> Outcome {
    match result {
        Ok(_) => Outcome::Served,
        Err(error) if crate::relay::device_authorization::refusal(error).is_some() => {
            Outcome::Rejected
        }
        Err(error) if crate::relay::target_refusal::observed(error) => Outcome::Served,
        Err(_) => Outcome::Failed,
    }
}

pub(crate) struct Watch {
    tracker: Mutex<Tracker>,
    started: Instant,
    changed: tokio::sync::Notify,
}

impl Watch {
    /// Starts after the relay confirmed this device.
    pub(crate) fn confirmed() -> Arc<Self> {
        Arc::new(Self {
            tracker: Mutex::new(Tracker::new(Link::Confirmed, Duration::ZERO)),
            started: Instant::now(),
            changed: tokio::sync::Notify::new(),
        })
    }

    fn with<T>(&self, body: impl FnOnce(&mut Tracker, Duration) -> T) -> T {
        let mut tracker = self
            .tracker
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        body(&mut tracker, self.started.elapsed())
    }

    fn observe<T>(&self, result: anyhow::Result<T>) -> anyhow::Result<T> {
        let outcome = outcome(&result);
        self.with(|tracker, now| tracker.flow(outcome, now));
        if outcome != Outcome::Served {
            self.changed.notify_one();
        }
        result
    }

    fn admit(&self) -> anyhow::Result<()> {
        if self.with(|tracker, _| tracker.flows_allowed()) {
            Ok(())
        } else {
            Err(DeviceRefusal::Rejected.into())
        }
    }

    /// Runs until dropped. `publish` gets every change of state.
    pub(crate) async fn run<F>(&self, mut ask: impl FnMut() -> F, mut publish: impl FnMut(Link))
    where
        F: Future<Output = anyhow::Result<()>>,
    {
        let mut shown = None;
        let mut question = None;
        let mut ticked = Instant::now();
        loop {
            if question.is_none()
                && self.with(|tracker, now| {
                    let due = tracker.should_ask(now);
                    if due {
                        tracker.asking(now);
                    }
                    due
                })
            {
                question = Some(Box::pin(tokio::time::timeout(ANSWER_TIMEOUT, ask())));
            }
            let link = self.with(|tracker, _| tracker.link());
            if shown != Some(link) {
                use aegis_client::connection::{record_event, wire::Code};
                match (shown, link) {
                    (Some(_), Link::ServerSilent | Link::NoNetwork) => {
                        record_event(Code::RouteUnavailable)
                    }
                    (Some(_), Link::Confirmed) => record_event(Code::ConnectionRestored),
                    _ => {}
                }
                shown = Some(link);
                publish(link);
            }
            let answer = async {
                match question.as_mut() {
                    Some(question) => question.await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                answer = answer => {
                    question = None;
                    let answer = match answer {
                        Ok(answer) => outcome(&answer),
                        Err(_) => Outcome::Failed,
                    };
                    self.with(|tracker, now| tracker.answer(answer, now));
                }
                () = self.changed.notified() => {}
                () = tokio::time::sleep(TICK) => {}
            }
            if ticked.elapsed() >= SLEPT {
                question = None;
                self.with(Tracker::woke);
            }
            ticked = Instant::now();
        }
    }
}

/// The relay services of the packet engine, reporting to `Watch`.
pub(crate) struct WatchedRelay(pub(crate) Arc<Watch>);

impl EventSink for WatchedRelay {
    fn emit(
        &self,
        level: &'static str,
        event: EngineEvent,
        message: &'static str,
        fields: serde_json::Value,
    ) {
        ClientRelayServices.emit(level, event, message, fields);
    }
}

impl RelayServices for WatchedRelay {
    fn dns_ipv4_only(&self, source: std::net::IpAddr) -> bool {
        ClientRelayServices.dns_ipv4_only(source)
    }

    fn tcp<'a>(
        &'a self,
        local: TcpStream,
        settings: &'a RelaySettings,
        host: String,
        port: u16,
    ) -> RelayWork<'a, ()> {
        Box::pin(async move {
            self.0.admit()?;
            self.0
                .observe(ClientRelayServices.tcp(local, settings, host, port).await)
        })
    }

    fn udp_once<'a>(
        &'a self,
        settings: &'a RelaySettings,
        target: ConnectTarget,
        payload: &'a [u8],
    ) -> RelayWork<'a, Vec<u8>> {
        Box::pin(async move {
            self.0.admit()?;
            self.0.observe(
                ClientRelayServices
                    .udp_once(settings, target, payload)
                    .await,
            )
        })
    }

    fn udp_flow<'a>(
        &'a self,
        settings: &'a RelaySettings,
        host: &'a str,
        port: u16,
        outbound: mpsc::Receiver<Vec<u8>>,
        incoming: mpsc::Sender<UdpPacket>,
    ) -> RelayWork<'a, ()> {
        Box::pin(async move {
            self.0.admit()?;
            self.0.observe(
                ClientRelayServices
                    .udp_flow(settings, host, port, outbound, incoming)
                    .await,
            )
        })
    }
}

/// Why a start-up that ended in `error` did not reach the relay.
/// `routed` says whether Windows has a route to any relay address.
pub(crate) fn startup_reason(error: &anyhow::Error, routed: bool) -> Option<Link> {
    match crate::relay::device_authorization::refusal(error) {
        Some(DeviceRefusal::Expired) => return Some(Link::CertificateExpired),
        Some(DeviceRefusal::Rejected | DeviceRefusal::Revoked) => {
            return Some(Link::DeviceRejected)
        }
        // This PC's own files or clock, not an answer.
        Some(DeviceRefusal::Invalid | DeviceRefusal::NotYetValid) => return None,
        None => {}
    }
    if error
        .chain()
        .filter_map(|cause| {
            cause.downcast_ref::<aegis_client::runtime_errors::ProfileCommandFailure>()
        })
        .any(|failure| failure.kind == "device_certificate_expired")
    {
        return Some(Link::CertificateExpired);
    }
    if !routed {
        return Some(Link::NoNetwork);
    }
    error
        .downcast_ref::<crate::device_renewal::RelayUnconfirmed>()
        .map(|_| Link::ServerSilent)
}

#[cfg(windows)]
pub(crate) mod panel;
#[cfg(windows)]
pub(crate) mod record;
#[cfg(test)]
#[path = "windows_link_tests.rs"]
mod tests;
