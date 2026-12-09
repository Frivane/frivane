use super::*;
use crate::research_export::{ExportConfig, Exporter, ResearchWork};
use rand::{rngs::StdRng, SeedableRng};
use std::{
    pin::Pin,
    task::{Context, Poll},
};

// These are actual AsyncWrite calls/flushes, not inferred physical packets.
struct TimedWire {
    origin: Instant,
    bytes: Vec<u8>,
    calls: Vec<(Duration, usize)>,
}
impl tokio::io::AsyncWrite for TimedWire {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let elapsed = self.origin.elapsed();
        self.calls.push((elapsed, bytes.len()));
        self.bytes.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let elapsed = self.origin.elapsed();
        self.calls.push((elapsed, 0));
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg_attr(not(unix), ignore = "export needs Unix 0600 files")]
#[tokio::test(start_paused = true)]
async fn insertion_export_preserves_ciphertext_source_and_control_decode() {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let path = dir.path().join("poisson.jsonl");
    let export = Exporter::open(&ExportConfig {
        path: path.clone(),
        works: vec![ResearchWork::PoissonPacketChannels],
        max_bytes: 1_048_576,
    })
    .unwrap();
    let p = InsertionProfile {
        capacity: 64,
        horizon_ms: 100,
        insertion_rate_milli: 100_000,
        overt_rate_milli: 100_000,
        max_records: 128,
        max_wire_bytes: 128 * 83,
        io_timeout_ms: 200,
        max_lateness_ms: 100,
    };
    let m = || Material::new(Zeroizing::new([7; 32]), Zeroizing::new([3; 4]));
    let mut wires = Vec::new();
    let mut schedules = Vec::new();
    let mut next_random = Vec::new();
    for enabled in [false, true] {
        let mut trace = Trace::optional(
            enabled.then_some(&export),
            ResearchWork::PoissonPacketChannels,
        )
        .unwrap();
        let mut rng = StdRng::seed_from_u64(74);
        let (wire, sent) = send_records_observed(
            &p,
            m(),
            &b"unchanged original bytes"[..],
            TimedWire {
                origin: Instant::now(),
                bytes: Vec::new(),
                calls: Vec::new(),
            },
            Zeroizing::new(b"private control".to_vec()),
            &mut rng,
            Instant::now() + Duration::from_secs(2),
            &mut trace,
        )
        .await
        .unwrap();
        assert!(sent.source_eof);
        next_random.push(rng.next_u64());
        schedules.push(wire.calls);
        wires.push(wire.bytes);
    }
    assert_eq!(wires[0], wires[1]);
    assert_eq!(
        schedules[0], schedules[1],
        "export must preserve every write/flush time"
    );
    assert_eq!(
        next_random[0], next_random[1],
        "export must not consume entropy"
    );
    assert!(schedules[0].iter().any(|(time, _)| !time.is_zero()));
    let mut trace = export.trace(ResearchWork::PoissonPacketChannels).unwrap();
    let (_, bytes, received) = receive_records_observed(
        &p,
        m(),
        wires[1].as_slice(),
        Vec::new(),
        Instant::now() + Duration::from_secs(2),
        Instant::now(),
        &mut trace,
    )
    .await
    .unwrap();
    assert_eq!(bytes, b"unchanged original bytes");
    assert_eq!(received.control(), b"private control");
    let rows: Vec<crate::research_export::ExportRow> = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    for phase in [
        PoissonPhase::SourceArrival,
        PoissonPhase::SourceEof,
        PoissonPhase::OriginalDeparture,
        PoissonPhase::Inserted,
        PoissonPhase::ControlDecoded,
        PoissonPhase::Terminal,
    ] {
        assert!(rows
            .iter()
            .any(|r| matches!(r.event, Event::Poisson { phase: actual, .. } if actual == phase)));
    }
    // This packet-layer test does not invent a TLS count ACK or an installed PASS.
    assert!(!rows.iter().any(|r| matches!(
        r.event,
        Event::Poisson {
            phase: PoissonPhase::CountAck,
            ..
        }
    )));
}
