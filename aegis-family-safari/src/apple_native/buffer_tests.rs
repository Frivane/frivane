use super::buffer::{CreditMismatch, Overflow, RxBuffer, TxCredit, RX_CHUNK, RX_LIMIT, TX_LIMIT};

#[test]
fn receive_is_armed_only_while_a_chunk_fits() {
    let mut rx = RxBuffer::default();
    let chunk = vec![7u8; RX_CHUNK];
    let mut delivered = 0;
    while rx.wants_more() {
        rx.armed();
        assert!(!rx.wants_more(), "one outstanding receive");
        rx.deliver(&chunk, false).unwrap();
        delivered += 1;
    }
    assert_eq!(delivered, RX_LIMIT / RX_CHUNK);
    assert_eq!(rx.held(), RX_LIMIT);
    let mut out = vec![0u8; RX_CHUNK];
    assert_eq!(rx.read(&mut out), RX_CHUNK);
    assert!(rx.wants_more(), "reading frees room for the next receive");
}

#[test]
fn unasked_or_oversized_deliveries_are_refused() {
    let mut rx = RxBuffer::default();
    assert_eq!(rx.deliver(b"x", false), Err(Overflow));
    rx.armed();
    assert_eq!(rx.deliver(&vec![0; RX_CHUNK + 1], false), Err(Overflow));
}

#[test]
fn bytes_keep_order_across_partial_reads_and_end_of_stream() {
    let mut rx = RxBuffer::default();
    rx.armed();
    rx.deliver(b"hello ", false).unwrap();
    rx.armed();
    rx.deliver(b"world", true).unwrap();
    assert!(!rx.wants_more(), "no receive after the final message");
    let mut out = [0u8; 4];
    let mut got = Vec::new();
    loop {
        let n = rx.read(&mut out);
        if n == 0 {
            break;
        }
        got.extend_from_slice(&out[..n]);
    }
    assert_eq!(got, b"hello world");
    assert!(rx.is_finished());
}

#[test]
fn send_credit_bounds_bytes_in_flight() {
    let mut tx = TxCredit::default();
    assert_eq!(tx.take(TX_LIMIT + 10), TX_LIMIT);
    assert_eq!(tx.take(1), 0, "wait for a completion");
    tx.complete(1000).unwrap();
    assert_eq!(tx.take(5000), 1000);
    assert_eq!(tx.in_flight(), TX_LIMIT);
    assert_eq!(tx.complete(TX_LIMIT + 1), Err(CreditMismatch));
}
