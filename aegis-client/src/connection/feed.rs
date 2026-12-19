use super::{clock, wire::Reason, Code, Event, EventSchema, Observations, Transport};
use serde_json::Value;

pub(super) fn transport(value: &Value) -> Option<Transport> {
    Some(match value.as_str()? {
        "LegacyTls" | "tls" => Transport::Tls,
        "HttpsWs" | "websocket" => Transport::Websocket,
        "GrpcStream" | "grpc_stream" => Transport::GrpcStream,
        "GrpcDatagram" | "grpc_datagram" => Transport::GrpcDatagram,
        "MasqueDerived" | "quic" => Transport::Quic,
        "direct" => Transport::Direct,
        _ => return None,
    })
}

pub(super) fn reason(value: &Value) -> Option<Reason> {
    Some(match value.as_str()? {
        "timeout"
        | "timed_out"
        | "quic_timeout"
        | "quic_timed_out"
        | "dial_timeout"
        | "establishment_timeout"
        | "session_freeze" => Reason::Timeout,
        "blocked" | "quic_blocked" => Reason::Blocked,
        "cooldown" | "carrier_cooldown" => Reason::Cooldown,
        "dial_refused" | "edge_refused" | "connection_refused" => Reason::Refused,
        "handshake_reset" | "session_reset" | "connection_reset" => Reason::Reset,
        "throughput_collapse" => Reason::Slow,
        _ => return None,
    })
}

impl Observations {
    pub(super) fn push(&mut self, code: Code, allowed: bool) {
        self.append(code, None, None, None, allowed);
    }

    pub(super) fn append(
        &mut self,
        code: Code,
        from: Option<Transport>,
        to: Option<Transport>,
        reason: Option<Reason>,
        allowed: bool,
    ) {
        if !allowed {
            self.events.clear();
            return;
        }
        if self.events.len() == 50 {
            self.events.pop_front();
        }
        self.sequence = self.sequence.saturating_add(1);
        self.events.push_back(Event {
            schema: EventSchema::V1,
            sequence: self.sequence,
            local_seconds: clock::local_seconds(),
            code,
            from,
            to,
            reason,
        });
    }

    pub(super) fn select(&mut self, next: Transport, reason: Option<Reason>, allowed: bool) {
        if self.transport == Some(next) {
            return;
        }
        let old = self.transport.replace(next);
        self.measured = None;
        self.latency = None;
        self.loss = None;
        self.jitter = None;
        self.append(
            Code::ProtocolSwitched,
            old,
            Some(next),
            old.and(reason),
            allowed,
        );
    }

    pub(super) fn route(&mut self, code: Code, fields: &Value, allowed: bool) {
        let from = transport(&fields["from_transport"]);
        let to = transport(&fields["to_transport"])
            .or_else(|| transport(&fields["chosen_transport"]))
            .or_else(|| transport(&fields["transport"]));
        let cause = reason(&fields["reason"]).or_else(|| reason(&fields["signal"]));
        self.append(code, from, to, cause, allowed);
    }
}
