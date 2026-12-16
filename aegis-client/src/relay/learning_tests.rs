use super::*;
use aegis_core::signals::FailSignal;
use std::time::Duration;

fn outcome(result: &anyhow::Result<()>, sent: u64, received: u64) -> RelayOutcome {
    RelayOutcome::from_attempt(
        TunnelTransportFamily::GrpcStream,
        result,
        sent,
        received,
        Duration::from_millis(20),
        Duration::from_secs(1),
    )
}

#[test]
fn relay_empty_success_is_typed_neutral_without_response() {
    let empty = outcome(&Ok(()), 0, 0);
    assert_eq!(
        empty.learning,
        RelayLearningDisposition::NoApplicationTraffic
    );
    assert!(empty.learning_signal().is_none());
    assert_eq!(empty.signal, FailSignal::Unknown);
    assert!(!empty.signal.is_success());
    assert_eq!(
        RelayTcpCompletion::from_result(&Ok(()), Some(&empty)).reason(),
        "no_response_observed"
    );
}

#[test]
fn relay_genuine_errors_remain_recordable() {
    for (kind, expected) in [
        (
            std::io::ErrorKind::ConnectionRefused,
            FailSignal::RemoteRefused,
        ),
        (
            std::io::ErrorKind::ConnectionReset,
            FailSignal::HandshakeMismatch,
        ),
        (std::io::ErrorKind::TimedOut, FailSignal::HandshakeMismatch),
        (std::io::ErrorKind::BrokenPipe, FailSignal::LocalIoError),
    ] {
        let result = Err(anyhow::Error::new(std::io::Error::from(kind)));
        let failed = outcome(&result, 0, 0);
        assert_eq!(failed.learning, RelayLearningDisposition::Recordable);
        assert_eq!(failed.learning_signal(), Some(&expected));
        assert_eq!(
            RelayTcpCompletion::from_result(&result, Some(&failed)),
            RelayTcpCompletion::Failed
        );
    }
    let l7 = outcome(
        &Err(anyhow::anyhow!("synthetic tunnel upgrade rejection")),
        0,
        0,
    );
    assert_eq!(l7.learning_signal(), Some(&FailSignal::HandshakeMismatch));
}

#[test]
fn relay_response_and_sent_request_stall_remain_recordable() {
    for sent in [0, 7] {
        let response = outcome(&Ok(()), sent, 9);
        assert_eq!(response.learning_signal(), Some(&FailSignal::Success));
        assert_eq!(
            RelayTcpCompletion::from_result(&Ok(()), Some(&response)),
            RelayTcpCompletion::ResponseObserved
        );
    }
    let stall = outcome(&Ok(()), 7, 0);
    assert_eq!(
        stall.learning_signal(),
        Some(&FailSignal::SessionFreeze {
            bytes_before_stall: 7
        })
    );
    assert_eq!(
        RelayTcpCompletion::from_result(&Ok(()), Some(&stall)).reason(),
        "no_response_observed"
    );
}

#[test]
fn relay_partial_send_error_remains_recordable() {
    let result = Err(anyhow::Error::new(std::io::Error::from(
        std::io::ErrorKind::ConnectionReset,
    )));
    let partial = outcome(&result, 3, 0);
    assert_eq!(partial.bytes_sent, 3);
    assert_eq!(
        partial.learning_signal(),
        Some(&FailSignal::HandshakeMismatch)
    );
    let response_then_reset = outcome(&result, 3, 9);
    assert_eq!(
        response_then_reset.learning_signal(),
        Some(&FailSignal::RemoteReset)
    );
    assert_eq!(response_then_reset.bytes_received_observed, 9);
}

/// The authenticated relay refused the target: no block, no success, no
/// sample, on the enrolled status byte and on the sealed legacy response.
#[test]
fn relay_target_refusal_is_typed_neutral() {
    let refusals = [
        anyhow::Error::from(target_refusal::admit_open("secure", 1).unwrap_err()),
        anyhow::Error::from(target_refusal::admit_open("device", u8::MAX).unwrap_err())
            .context("inner device session"),
        tunnel_response_error("relay error", TunnelStatus::BadTarget, "refused".into()),
        tunnel_response_error(
            "grpc tunnel error",
            TunnelStatus::TransportUnavailable,
            "timed out".into(),
        ),
    ];
    for error in refusals {
        assert_eq!(relay_failure_scope(&error), "tunnel_level_target_error");
        let result = Err(error);
        // A slow refusal must not fall into the timeout class either.
        for elapsed in [20, 5_000] {
            let refused = RelayOutcome::from_attempt(
                TunnelTransportFamily::GrpcStream,
                &result,
                0,
                0,
                Duration::from_millis(elapsed),
                Duration::from_secs(1),
            );
            assert_eq!(refused.learning, RelayLearningDisposition::TargetRefused);
            assert_eq!(refused.signal, FailSignal::Unknown);
            assert_eq!(refused.learning_signal(), None);
            assert_eq!(refused.learning_opening_latency_ms(), None);
            assert_eq!(
                RelayTcpCompletion::from_result(&result, Some(&refused)),
                RelayTcpCompletion::Failed
            );
        }
    }
    assert!(target_refusal::admit_open("secure", 0).is_ok());
}

/// Only the typed refusal is neutral. The same words without the type, a
/// refused tunnel credential and an answer that never reached the relay stay
/// block signals; a lost refusal byte stays an ordinary error sample.
#[test]
fn relay_refusal_lookalikes_remain_block_signals() {
    for error in [
        anyhow::anyhow!("secure relay rejected target"),
        anyhow::anyhow!("device relay rejected target"),
        anyhow::anyhow!("relay handshake: unexpected HTTP status 404 (expected 101)"),
        tunnel_response_error("relay error", TunnelStatus::AuthFailed, "auth".into()),
    ] {
        assert_eq!(relay_failure_scope(&error), "real_transport_outage");
        let result = Err(error);
        let blocked = outcome(&result, 0, 0);
        assert_eq!(
            blocked.learning_signal(),
            Some(&FailSignal::HandshakeMismatch)
        );
    }
    let lost = outcome(
        &Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into()),
        0,
        0,
    );
    assert_eq!(lost.learning_signal(), Some(&FailSignal::LocalIoError));
}

/// Review r3, N2: a send that stalled (no window, no answer to PING) is not a
/// sample against the carrier family, so it cannot add to an R1 series.
#[test]
fn a_stalled_send_teaches_the_brain_nothing() {
    let stalled: anyhow::Result<()> = Err(anyhow::Error::new(
        crate::relay::secure::send_stall::stalled("carrier connection could not send"),
    )
    .context("relay session"));
    let outcome = RelayOutcome::from_attempt(
        aegis_core::TunnelTransportFamily::HttpsWs,
        &stalled,
        4096,
        512,
        std::time::Duration::from_secs(16),
        std::time::Duration::from_secs(5),
    );
    assert_eq!(outcome.learning, RelayLearningDisposition::SendStalled);
    assert!(outcome.learning_signal().is_none());
}
