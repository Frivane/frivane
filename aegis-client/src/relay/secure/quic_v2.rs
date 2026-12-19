//! Резервная v2 открывает новое соединение после N таймаутов v1 при живом H2.
//! Совместимое переключение внутри соединения (RFC 9368) вне объёма этого пути.
//! Версию выбирает Brain до подключения; VN не разрешает повтор или downgrade.
//! Прикладной трафик не воспроизводится.
use super::super::carrier_failover::Ticket;
use super::*;
use std::future::Future;

tokio::task_local! { static VERSION_TWO: bool; }

pub(super) fn configure(config: &mut quinn::ClientConfig, endpoint: &mut quinn::EndpointConfig) {
    if selected() {
        config.version(aegis_core::brain::carrier_failover::quic_v2::VERSION);
        endpoint.supported_versions(vec![
            1,
            aegis_core::brain::carrier_failover::quic_v2::VERSION,
        ]);
    }
}

pub(super) async fn open<F, T>(
    ticket: Option<&Ticket>,
    channel: Option<CarrierChannel>,
    opening: F,
) -> anyhow::Result<T>
where
    F: Future<Output = anyhow::Result<T>>,
{
    let Some(ticket) = ticket else {
        return opening.await;
    };
    let version = (channel == Some(CarrierChannel::MasqueQuic))
        .then(|| ticket.remembered_version())
        .flatten();
    let selected = version.is_some();
    let result = VERSION_TWO.scope(selected, opening).await;
    if let Some(version) = version {
        version.finish(result.is_ok());
    } else if channel == Some(CarrierChannel::MasqueQuic) {
        let timeout = result.as_ref().err().is_some_and(|error| {
            error.chain().any(|cause| {
                cause
                    .downcast_ref::<DialFailure>()
                    .is_some_and(|dial| dial.is_quic_timeout())
            })
        });
        ticket.version_one_result(timeout);
    }
    if result.is_ok() && channel == Some(CarrierChannel::DirectH2) {
        if let Some((settings, version)) = ticket.h2_probe() {
            let established = AtomicBool::new(false);
            let duration = std::time::Duration::from_millis(settings.connect_timeout_ms);
            // Only authenticated outer QUIC/H3 is probed. The already opened
            // H2 target and its application stream remain owned by this session.
            let probe = VERSION_TWO
                .scope(
                    true,
                    outer_enrolled_quic(
                        &settings,
                        &established,
                        Some((duration, QUIC_CRYPTO_BUDGET)),
                    ),
                )
                .await;
            version.finish(probe.is_ok());
            drop(probe);
        }
    }
    result
}

pub(super) fn selected() -> bool {
    VERSION_TWO.try_with(|selected| *selected).unwrap_or(false)
}
