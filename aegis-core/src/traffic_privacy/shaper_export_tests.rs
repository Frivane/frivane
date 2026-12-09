use super::*;
use crate::research_export::{ExportConfig, Exporter, ResearchWork};
use rand::{rngs::StdRng, SeedableRng};
use std::sync::Mutex;

struct Recording {
    stream: tokio::io::DuplexStream,
    bytes: Arc<Mutex<Vec<u8>>>,
}
impl AsyncRead for Recording {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, out)
    }
}
impl AsyncWrite for Recording {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, bytes);
        if let Poll::Ready(Ok(n)) = result {
            self.bytes.lock().unwrap().extend_from_slice(&bytes[..n]);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg_attr(not(unix), ignore = "export needs Unix 0600 files")]
#[tokio::test(start_paused = true)]
async fn nc_export_preserves_real_accepted_encoder_flush_wire_with_fixed_rng_and_clock() {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let mut wires = Vec::new();
    for enabled in [false, true] {
        let owner = if enabled {
            super::super::worker_owner::ShapingCleanupOwner::with_shaping_export(
                Exporter::open(&ExportConfig {
                    path: dir.path().join("nc.jsonl"),
                    works: vec![ResearchWork::NetworkCalculus],
                    max_bytes: 1_048_576,
                })
                .unwrap(),
            )
        } else {
            super::super::worker_owner::ShapingCleanupOwner::new()
        };
        let config = ShaperConfig {
            payload_bytes: 8,
            cadence: Duration::from_millis(10),
            buffer_bytes: 64,
            max_wire_bytes: 1048576,
            io_timeout: Duration::from_millis(5),
            session_timeout: Duration::from_secs(5),
            max_queue_delay: Duration::from_millis(500),
        };
        let envelope = super::super::network_calculus_guard::Settings {
            burst_bytes: 8,
            arrival_rate_bytes_per_second: 64,
            service_rate_bytes_per_second: 128,
            service_latency_ns: 20_000_000,
        };
        let (a, b) = tokio::io::duplex(4096);
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let mut client = attach_with_pacing_rng(
            Recording {
                stream: a,
                bytes: bytes.clone(),
            },
            config.clone(),
            None,
            Some(envelope.clone()),
            None,
            Some(&owner),
            StdRng::seed_from_u64(5),
        )
        .unwrap();
        let mut peer = attach_with_pacing_rng(
            b,
            config,
            None,
            Some(envelope),
            None,
            None,
            StdRng::seed_from_u64(6),
        )
        .unwrap();
        let receive = tokio::spawn(async move {
            peer.shutdown().await.unwrap();
            let mut out = Vec::new();
            peer.read_to_end(&mut out).await.unwrap();
            out
        });
        for byte in [1, 2, 3, 4] {
            client.write_all(&[byte]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        client.shutdown().await.unwrap();
        client.read_to_end(&mut Vec::new()).await.unwrap();
        assert_eq!(receive.await.unwrap(), vec![1, 2, 3, 4]);
        wires.push(bytes.lock().unwrap().clone());
    }
    assert_eq!(wires[0], wires[1]);
    let rows = std::fs::read_to_string(dir.path().join("nc.jsonl")).unwrap();
    assert_eq!(rows.lines().count(), 13); // four accepted/admitted/flushed + END
}
