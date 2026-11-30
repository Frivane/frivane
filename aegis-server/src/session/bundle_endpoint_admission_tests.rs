//! Audit 55: endpoint admission, finite store waits and per-peer canonical
//! miss accounting on the actual redemption path.
use super::tests::transaction_fixture;
use super::*;

fn limited(ctx: &BundleEndpointContext, limits: BundleAdmissionLimits) -> BundleEndpointContext {
    BundleEndpointContext::with_limits(
        (*ctx.config).clone(),
        BundleTokenStore::load(&ctx.config.token_store_path).unwrap(),
        Default::default(),
        limits,
    )
}

fn peer(last: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, last], 40_000))
}

fn miss_query() -> String {
    format!("token={}", "0".repeat(64))
}

#[tokio::test(start_paused = true)]
async fn canonical_miss_flood_is_bounded_and_finite_while_store_mutex_is_held() {
    let (_dir, base, _token, _bundle) = transaction_fixture();
    let ctx = limited(&base, BundleAdmissionLimits::default());
    let held = ctx.store.clone().lock_owned().await;
    let query = miss_query();
    let mut flood = tokio::task::JoinSet::new();
    for last in 1..=16 {
        let ctx = ctx.clone();
        let query = query.clone();
        flood.spawn(
            async move { redeem_bundle_bytes(&ctx, "/bundle", Some(&query), peer(last)).await },
        );
    }
    // Over the admission bound: refused at once, without waiting.
    tokio::time::sleep(Duration::from_millis(10)).await;
    let mut refused_at_once = 0;
    while let Some(done) = flood.try_join_next() {
        assert!(matches!(done.unwrap(), Err(BundleHandlerError::Busy)));
        refused_at_once += 1;
    }
    assert_eq!(refused_at_once, 16 - MAX_BUNDLE_TRANSACTIONS);
    assert_eq!(ctx.transactions.available_permits(), 0);
    // Admitted waiters stop at the finite mutex budget, never hold the lock.
    tokio::time::sleep(STORE_MUTEX_WAIT).await;
    let mut refused_after_wait = 0;
    while let Some(done) = flood.join_next().await {
        assert!(matches!(done.unwrap(), Err(BundleHandlerError::Busy)));
        refused_after_wait += 1;
    }
    assert_eq!(refused_after_wait, MAX_BUNDLE_TRANSACTIONS);
    assert_eq!(
        ctx.transactions.available_permits(),
        MAX_BUNDLE_TRANSACTIONS
    );
    // No store work happened, so no identity was charged.
    assert!(ctx
        .misses
        .lock()
        .unwrap()
        .peers
        .values()
        .all(|(count, _)| *count == 0));
    drop(held);
}

#[tokio::test]
async fn canonical_misses_are_charged_per_peer_before_waiting_or_store_io() {
    let (_dir, base, token, _bundle) = transaction_fixture();
    let ctx = limited(
        &base,
        BundleAdmissionLimits {
            misses_per_peer: 3,
            ..BundleAdmissionLimits::default()
        },
    );
    let query = miss_query();
    for _ in 0..3 {
        assert!(matches!(
            redeem_bundle_bytes(&ctx, "/bundle", Some(&query), peer(1)).await,
            Err(BundleHandlerError::Token(BundleTokenError::NotFound))
        ));
    }
    let held = ctx.store.clone().lock_owned().await;
    // Spent budget: refused before the held mutex, even for an issued token.
    let valid = format!("token={token}");
    for query in [&query, &valid] {
        let refused = tokio::time::timeout(
            Duration::from_millis(50),
            redeem_bundle_bytes(&ctx, "/bundle", Some(query), peer(1)),
        )
        .await;
        assert!(matches!(refused, Ok(Err(BundleHandlerError::RateLimited))));
    }
    // Another admitted peer is not refused by that budget: it reaches the
    // store path and waits for the held mutex.
    let other = tokio::time::timeout(
        Duration::from_millis(50),
        redeem_bundle_bytes(&ctx, "/bundle", Some(&valid), peer(2)),
    )
    .await;
    assert!(
        other.is_err(),
        "other peer waits for the store, not refused"
    );
    drop(held);
    assert_eq!(
        redeem_bundle_bytes(&ctx, "/bundle", Some(&valid), peer(2))
            .await
            .unwrap(),
        b"fixture archive"
    );
    // A missing admitted identity gets no store transaction at all.
    assert!(matches!(
        redeem_for_identity(
            &ctx,
            "/bundle",
            Some(&query),
            peer(3),
            None,
            tokio::fs::read
        )
        .await,
        Err(BundleHandlerError::RateLimited)
    ));
}

#[tokio::test]
async fn started_transaction_keeps_custody_after_finite_wait_and_cancellation() {
    let (_dir, base, token, _bundle) = transaction_fixture();
    let ctx = limited(
        &base,
        BundleAdmissionLimits {
            transactions: 1,
            transaction_wait: Duration::from_millis(200),
            ..BundleAdmissionLimits::default()
        },
    );
    // Another process's transaction: the actual OS sidecar lock is held, so
    // the started blocking transaction spends its own lock budget.
    let mut lock_path = ctx.config.token_store_path.clone().into_os_string();
    lock_path.push(".lock");
    let os_lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(std::path::PathBuf::from(lock_path))
        .unwrap();
    os_lock.lock().unwrap();
    let valid = format!("token={token}");
    let started = std::time::Instant::now();
    let waited = redeem_bundle_bytes(&ctx, "/bundle", Some(&valid), peer(1)).await;
    assert!(matches!(
        waited,
        Err(BundleHandlerError::TransactionTimeout)
    ));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "finite async wait"
    );
    // The blocking transaction still owns the endpoint mutex and admission.
    assert_eq!(ctx.transactions.available_permits(), 0);
    assert!(ctx.store.try_lock().is_err());
    assert!(matches!(
        redeem_bundle_bytes(&ctx, "/bundle", Some(&valid), peer(2)).await,
        Err(BundleHandlerError::Busy)
    ));
    // A request cancelled while waiting is not left holding anything.
    os_lock.unlock().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while ctx.transactions.available_permits() == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "blocking transaction ended"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let held = ctx.store.clone().lock_owned().await;
    let request_ctx = ctx.clone();
    let query = valid.clone();
    let waiting = tokio::spawn(async move {
        redeem_bundle_bytes(&request_ctx, "/bundle", Some(&query), peer(3)).await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(ctx.transactions.available_permits(), 0);
    waiting.abort();
    assert!(waiting.await.unwrap_err().is_cancelled());
    assert_eq!(ctx.transactions.available_permits(), 1);
    drop(held);
    // Fresh locked authorization still decides; the token was never consumed.
    assert_eq!(
        redeem_bundle_bytes(&ctx, "/bundle", Some(&valid), peer(4))
            .await
            .unwrap(),
        b"fixture archive"
    );
}

#[tokio::test]
async fn revocation_after_read_still_wins_under_bounded_admission() {
    let (_dir, base, token, _bundle) = transaction_fixture();
    let ctx = limited(&base, BundleAdmissionLimits::default());
    let store_path = ctx.config.token_store_path.clone();
    let hash = crate::bundle_tokens::hash_token(&token);
    let query = format!("token={token}");
    let result = redeem_for_identity(
        &ctx,
        "/bundle",
        Some(&query),
        peer(1),
        Some(peer(1).ip()),
        |path| async move {
            tokio::task::spawn_blocking(move || {
                BundleTokenStore::load(store_path)
                    .unwrap()
                    .revoke_by_prefix(&hash)
                    .unwrap();
            })
            .await
            .unwrap();
            tokio::fs::read(path).await
        },
    )
    .await;
    assert!(matches!(
        result,
        Err(BundleHandlerError::Token(BundleTokenError::AlreadyConsumed))
    ));
    assert_eq!(
        ctx.transactions.available_permits(),
        MAX_BUNDLE_TRANSACTIONS
    );
}
