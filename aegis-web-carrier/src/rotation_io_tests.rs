use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn counters_cover_partial_writes_reads_and_both_independent_directions() {
    let (left, mut right) = tokio::io::duplex(64);
    let mut budget =
        RotationIo::with_accounting(left, 5, crate::TcpRotationAccounting::PerDirection);
    assert_eq!(budget.write(b"12345678").await.unwrap(), 5);
    assert_eq!(
        budget.write(b"6").await.unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    let mut bytes = [0; 8];
    assert_eq!(right.read(&mut bytes).await.unwrap(), 5);
    assert_eq!(&bytes[..5], b"12345");
    right.write_all(b"abcdefgh").await.unwrap();
    assert_eq!(budget.read(&mut bytes).await.unwrap(), 5);
    assert_eq!(&bytes[..5], b"abcde");
    assert_eq!(
        budget.read(&mut bytes).await.unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    // The guard did not consume the extra bytes from its underlying socket.
    assert_eq!(budget.inner.read(&mut bytes).await.unwrap(), 3);
    assert_eq!(&bytes[..3], b"fgh");
    assert_eq!(budget.read(&mut []).await.unwrap(), 0);
    assert_eq!(budget.write(&[]).await.unwrap(), 0);
    budget.flush().await.unwrap();
    budget.shutdown().await.unwrap();
}

#[test]
fn defaults_are_off_and_reserve_wire_overhead_with_strict_threshold_bounds() {
    let defaults = crate::TcpRotationSettings::default();
    assert!(!defaults.enabled);
    assert!(!defaults.on_session_freeze);
    assert_eq!(defaults.byte_limit, 12 * 1024);
    assert_eq!(defaults.accounting, crate::TcpRotationAccounting::Total);
    assert_eq!(defaults.frame_bytes(), 2 * 1024);
    let mut directional = defaults.clone();
    directional.accounting = crate::TcpRotationAccounting::PerDirection;
    assert_eq!(directional.frame_bytes(), 4 * 1024);
    for value in [0, 8192, 10239, 16384, usize::MAX] {
        let settings = crate::TcpRotationSettings {
            byte_limit: value,
            ..defaults.clone()
        };
        assert!(settings.validate().is_err());
    }
    for value in [10240, 12288, 16383] {
        let settings = crate::TcpRotationSettings {
            byte_limit: value,
            ..defaults.clone()
        };
        assert!(settings.validate().is_ok());
    }
}

#[tokio::test]
async fn vectored_tcp_writes_preserve_the_original_capability_and_stop_at_the_budget() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client, accepted) = tokio::join!(
        tokio::net::TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    let client = client.unwrap();
    let (mut peer, _) = accepted.unwrap();
    let vectored = client.is_write_vectored();
    let mut budget = RotationIo::new(client, 5);
    assert_eq!(budget.is_write_vectored(), vectored);
    let data = [
        io::IoSlice::new(b"ab"),
        io::IoSlice::new(b"cdef"),
        io::IoSlice::new(b"gh"),
    ];
    let written = budget.write_vectored(&data).await.unwrap();
    assert!((1..=5).contains(&written));
    // Any short kernel write still leaves exactly the unused directional credit.
    let remaining = 5 - written;
    if remaining != 0 {
        budget.write_all(&b"abcde"[written..]).await.unwrap();
    }
    let mut bytes = [0; 5];
    peer.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"abcde");
    assert_eq!(
        budget.write_vectored(&data).await.unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
}

#[tokio::test]
async fn default_budget_is_shared_by_reads_and_scalar_and_vectored_writes() {
    let (left, mut peer) = tokio::io::duplex(64);
    let mut budget = RotationIo::new(left, 7);
    peer.write_all(b"abc").await.unwrap();
    let mut read = [0; 3];
    budget.read_exact(&mut read).await.unwrap();
    budget.write_all(b"12").await.unwrap();
    let buffers = [io::IoSlice::new(b"3456"), io::IoSlice::new(b"78")];
    assert_eq!(budget.write_vectored(&buffers).await.unwrap(), 2);
    assert!(budget.write(b"x").await.is_err());
    assert!(budget.read(&mut read).await.is_err());
}

#[tokio::test]
async fn response_reservation_checks_actual_flight_credit_and_protects_it_from_reads() {
    let (left, mut peer) = tokio::io::duplex(16384);
    let mut wire = RotationIo::new(left, 12288);
    let credit = wire.budget();
    wire.write_all(&vec![0; 8192]).await.unwrap();
    // Payload alone fits, but the complete protocol/H2/TLS reply does not.
    assert!(!credit.admit_response(crate::rotation_reply::reply_bound(4096)));
    assert!(credit.admit_response(crate::rotation_reply::reply_bound(2048)));
    peer.write_all(&vec![1; 2048]).await.unwrap();
    let mut bytes = [0; 2048];
    let count = wire.read(&mut bytes).await.unwrap();
    assert_eq!(count, 4096 - crate::rotation_reply::reply_bound(2048));
    // Only the surplus was read; the complete reserved answer still fits.
    wire.write_all(&vec![0; crate::rotation_reply::reply_bound(2048)])
        .await
        .unwrap();
}

#[test]
fn configuration_defaults_to_total_and_directional_accounting_is_explicit() {
    let total: crate::TcpRotationSettings = toml::from_str("enabled = true").unwrap();
    assert_eq!(total.accounting, crate::TcpRotationAccounting::Total);
    let directional: crate::TcpRotationSettings =
        toml::from_str("enabled = true\naccounting = 'per_direction'").unwrap();
    assert_eq!(
        directional.accounting,
        crate::TcpRotationAccounting::PerDirection
    );
    assert_ne!(total.negotiation_limit(), directional.negotiation_limit());
}
