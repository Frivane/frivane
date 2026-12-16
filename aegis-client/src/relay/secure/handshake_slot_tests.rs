use super::*;
use tokio::io::AsyncWriteExt;

fn free(server: &str) -> usize {
    Relay::of(server).slots.available_permits()
}

/// The error a client stream gets when the server resets it at once, as the
/// relay does to a handshake past its budget.
async fn remote_reset() -> std::io::Error {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        let (_request, mut respond) = connection.accept().await.unwrap().unwrap();
        respond.send_reset(h2::Reason::CANCEL);
        let _ = connection.accept().await;
    });
    let (mut send, connection) = h2::client::handshake(client_io).await.unwrap();
    tokio::spawn(connection);
    let request = http::Request::post("https://relay.invalid/")
        .body(())
        .unwrap();
    let (response, _body) = send.send_request(request, false).unwrap();
    let error = response.await.unwrap_err();
    server.abort();
    std::io::Error::new(std::io::ErrorKind::ConnectionReset, error)
}

#[tokio::test]
async fn a_reset_before_any_answer_is_a_refusal_for_the_budget() {
    let error = remote_reset().await;
    assert!(refused_for_budget(&error, false), "{error:?}");
    // The relay had already answered: a later failure, not the budget.
    assert!(!refused_for_budget(&error, true));
    let wrapped = std::io::Error::other(error);
    assert!(refused_for_budget(&wrapped, false));
}

#[test]
fn a_lost_connection_is_not_a_refusal_for_the_budget() {
    let plain = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
    assert!(!refused_for_budget(&plain, false));
    let local = std::io::Error::new(
        std::io::ErrorKind::ConnectionReset,
        h2::Error::from(h2::Reason::CANCEL),
    );
    assert!(!refused_for_budget(&local, false));
    let lost: std::io::Error =
        quinn::ReadError::ConnectionLost(quinn::ConnectionError::TimedOut).into();
    assert!(!refused_for_budget(&lost, false));
    let reset: std::io::Error = quinn::ReadError::Reset(quinn::VarInt::from_u32(0)).into();
    assert!(refused_for_budget(&reset, false));
    let stopped: std::io::Error = quinn::WriteError::Stopped(quinn::VarInt::from_u32(0)).into();
    assert!(refused_for_budget(&stopped, false));
}

#[tokio::test(start_paused = true)]
async fn the_place_comes_back_by_the_estimate_before_the_open_answer() {
    let server = "estimate.invalid:443";
    let all = free(server);
    let slot = HandshakeSlot::take(server).await.unwrap();
    assert_eq!(free(server), all - 1);
    let (mut inner, mut relay) = tokio::io::duplex(64);
    let finished = Instant::now();
    let took = std::time::Duration::from_millis(300);
    let answer = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        relay.write_u8(0).await.unwrap();
        relay
    });
    let open = async { slot.open_status(&mut inner, finished, took).await };
    tokio::pin!(open);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(299), &mut open)
            .await
            .is_err()
    );
    assert_eq!(free(server), all - 1, "given back before the estimate");
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(2), &mut open)
            .await
            .is_err()
    );
    assert_eq!(free(server), all, "the silent target still holds the place");
    assert_eq!(open.await.unwrap(), 0);
    drop(answer.await.unwrap());
    assert_eq!(free(server), all);
}

#[tokio::test(start_paused = true)]
async fn a_fast_handshake_still_waits_the_floor() {
    let server = "floor.invalid:443";
    let all = free(server);
    let slot = HandshakeSlot::take(server).await.unwrap();
    let (mut inner, _relay) = tokio::io::duplex(64);
    let open = slot.open_status(
        &mut inner,
        Instant::now(),
        std::time::Duration::from_millis(5),
    );
    tokio::pin!(open);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(99), &mut open)
            .await
            .is_err()
    );
    assert_eq!(free(server), all - 1);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(2), &mut open)
            .await
            .is_err()
    );
    assert_eq!(free(server), all);
}

#[tokio::test(start_paused = true)]
async fn after_a_refusal_the_place_waits_for_the_open_answer() {
    let server = "refused.invalid:443";
    let all = free(server);
    let slot = HandshakeSlot::take(server).await.unwrap();
    assert!(HandshakeSlot::estimating(server));
    slot.refused();
    assert!(!HandshakeSlot::estimating(server));
    let (mut inner, mut relay) = tokio::io::duplex(64);
    let open = slot.open_status(
        &mut inner,
        Instant::now(),
        std::time::Duration::from_millis(5),
    );
    tokio::pin!(open);
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(30), &mut open)
            .await
            .is_err()
    );
    assert_eq!(free(server), all - 1);
    relay.write_u8(1).await.unwrap();
    assert_eq!(open.await.unwrap(), 1);
    assert_eq!(free(server), all);
    // A later flow on the same relay: still no estimate.
    let next = HandshakeSlot::take(server).await.unwrap();
    assert!(!next.estimate.load(Ordering::Acquire));
}

#[tokio::test]
async fn a_dropped_attempt_gives_its_place_back() {
    let server = "dropped.invalid:443";
    let all = free(server);
    let slot = HandshakeSlot::take(server).await.unwrap();
    assert_eq!(free(server), all - 1);
    drop(slot);
    assert_eq!(free(server), all);
}
