use super::*;

#[tokio::test]
async fn legacy_open_is_refused_without_an_application_session() {
    for fetch in [false, true] {
        let mut fixture = Fixture::new(true, fetch, usize::MAX).await;
        fixture.limits.tcp_rotation.enabled = false;
        let tasks = SessionTasks::default();
        let error = match fixture.client(&tasks).await {
            Ok(_) => panic!("legacy OPEN must be refused"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("rotation"));
        timeout(DEADLINE, tasks.ended()).await.unwrap();
        assert!(fixture.accepted.try_recv().is_err());
        assert_eq!(fixture.server.stats().active_sessions, 0);
        fixture.finish().await;
    }
}

#[tokio::test]
async fn large_server_tls_flight_refuses_before_delivering_upload() {
    for fetch in [false, true] {
        let mut limits = Limits::default();
        limits.tcp_rotation.byte_limit = 16383;
        limits.in_flight = 2;
        let mut fixture = Fixture::with_padding(true, fetch, usize::MAX, limits, 9_000).await;
        let tasks = SessionTasks::default();
        let mut client = fixture.client(&tasks).await.unwrap();
        let (mut application, authentication) = fixture.accepted.recv().await.unwrap().into_parts();
        authentication.mark_authenticated().unwrap();
        let payload = payload(fixture.limits.tcp_rotation.frame_bytes(), 17);
        client.write_all(&payload).await.unwrap();
        let mut byte = [0];
        assert!(timeout(DEADLINE, client.read(&mut byte))
            .await
            .unwrap()
            .is_err());
        // A refusal before commit must leave the application completely untouched.
        assert!(
            timeout(Duration::from_millis(100), application.read(&mut byte))
                .await
                .is_err()
        );
        drop(client);
        drop(application);
        timeout(DEADLINE, tasks.ended()).await.unwrap();
        // Discovery and OPEN, then at most two in-flight POSTs with one
        // explicit retry each. Cancellation may end a later attempt early.
        assert!((4..=6).contains(&tasks.connections_opened()));
        assert!(fixture.wire.directions.lock().unwrap()[2][1].load(Ordering::SeqCst) > 9000);
        fixture.finish().await;
    }
}

#[tokio::test]
async fn uncommitted_frame_retries_on_shorter_flight_without_losing_or_duplicating_bytes() {
    for fetch in [false, true] {
        let mut limits = Limits::default();
        limits.tcp_rotation.byte_limit = 16383;
        limits.in_flight = 2;
        // Discovery and OPEN fit. The first DATA connection has a large
        // certificate; its explicit refusal precedes the short retry flight.
        let tls = tls_padded_until(9_000, 3);
        let mut fixture = Fixture::with_tls(true, fetch, CUT, limits, tls).await;
        let frame = fixture.limits.tcp_rotation.frame_bytes();
        transfer(&mut fixture, &payload(frame, 4), &payload(frame, 9))
            .await
            .unwrap();
        assert_eq!(fixture.wire.cuts.load(Ordering::SeqCst), 0);
        assert!(fixture.wire.directions.lock().unwrap().len() >= 4);
        fixture.finish().await;
    }
}

#[tokio::test]
async fn explicit_directional_accounting_works_and_mode_mismatch_refuses_admission() {
    let mut limits = Limits::default();
    limits.tcp_rotation.accounting = aegis_web_carrier::TcpRotationAccounting::PerDirection;
    let mut fixture = Fixture::with_limits(true, false, usize::MAX, limits).await;
    transfer(&mut fixture, &payload(17_031, 3), &payload(19_019, 6))
        .await
        .unwrap();
    for connection in fixture.wire.directions.lock().unwrap().iter() {
        assert!(connection[0].load(Ordering::SeqCst) <= 12288);
        assert!(connection[1].load(Ordering::SeqCst) <= 12288);
    }
    fixture.finish().await;

    let mut fixture = Fixture::new(true, false, usize::MAX).await;
    fixture.limits.tcp_rotation.accounting = aegis_web_carrier::TcpRotationAccounting::PerDirection;
    let tasks = SessionTasks::default();
    assert!(fixture.client(&tasks).await.is_err());
    timeout(DEADLINE, tasks.ended()).await.unwrap();
    assert!(fixture.accepted.try_recv().is_err());
    fixture.finish().await;
}
