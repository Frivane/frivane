use super::*;
use tokio::io::AsyncWriteExt;

struct Short;
impl AsyncWrite for Short {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len().min(3)))
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(bufs.iter().map(|b| b.len()).sum::<usize>().min(5)))
    }
    fn is_write_vectored(&self) -> bool {
        true
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn tls_record_metadata_counts_only_committed_partial_and_vectored_bytes() {
    let trace = Arc::new(Mutex::new(Trace::default()));
    scope(trace.clone(), async {
        let mut io = Tap::new(Short);
        io.mark_handshake().unwrap();
        let record = [23, 3, 3, 0, 3, 0, 0, 0];
        let n = io
            .write_vectored(&[
                io::IoSlice::new(&record[..4]),
                io::IoSlice::new(&record[4..]),
            ])
            .await
            .unwrap();
        assert_eq!(n, 5);
        io.write_all(&record[n..]).await.unwrap();
        io.flush().await.unwrap();
    })
    .await;
    assert_eq!(trace.lock().unwrap().sizes().unwrap(), vec![8]);
}

#[test]
fn tls_record_metadata_refuses_partial_boundary_and_oversized_records() {
    let mut trace = Trace::default();
    trace.feed(&[23, 3]);
    assert!(trace.mark().is_err());
    let mut trace = Trace::default();
    trace.feed(&[23, 3, 3, 255, 255]);
    assert!(trace.sizes().is_err());
    let mut trace = Trace::default();
    trace.mark().unwrap();
    trace.feed(&[23, 3, 3, 0, 2, 0]);
    assert!(
        trace.sizes().is_err(),
        "partial ciphertext must not be counted as complete"
    );
}
