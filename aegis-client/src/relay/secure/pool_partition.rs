use super::{Purpose, RelaySettings};

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct OuterPoolKey {
    udp: bool,
    server: String,
    server_name: String,
    ca_cert: Option<std::path::PathBuf>,
    bridge_authority: Option<String>,
    bridge_path: Option<String>,
    bridge_credential: Option<std::path::PathBuf>,
}

pub(super) fn outer_pool_key(settings: &RelaySettings) -> OuterPoolKey {
    let bridge = settings.https_bridge.as_ref();
    OuterPoolKey {
        udp: current(),
        server: settings.server.clone(),
        server_name: settings.server_name.clone(),
        ca_cert: settings.ca_cert.clone(),
        bridge_authority: bridge.map(|bridge| bridge.authority.clone()),
        bridge_path: bridge.map(|bridge| bridge.path(Purpose::Traffic).to_string()),
        bridge_credential: bridge.map(|bridge| bridge.credential_file.clone()),
    }
}

tokio::task_local! {
    static UDP_POOL: bool;
}

fn current() -> bool {
    UDP_POOL.try_with(|udp| *udp).unwrap_or(false)
}

pub(super) async fn for_transport<F: std::future::Future>(
    transport: super::secure_channel::Transport,
    future: F,
) -> F::Output {
    let udp =
        cfg!(feature = "udp-quic-datagram") && transport == super::secure_channel::Transport::Udp;
    UDP_POOL.scope(udp, future).await
}

/// A prewarmed connection retains the partition of the flow that requested it.
pub(super) fn inherit<F: std::future::Future>(
    future: F,
) -> impl std::future::Future<Output = F::Output> {
    UDP_POOL.scope(current(), future)
}

#[cfg(all(test, feature = "udp-quic-datagram"))]
mod tests {
    use super::*;
    use aegis_core::secure_channel::Transport;

    #[tokio::test]
    async fn warm_dial_keeps_udp_partition_across_spawn() {
        for_transport(Transport::Udp, async {
            let before = outer_pool_key(&RelaySettings::default());
            let warm = tokio::spawn(inherit(async { outer_pool_key(&RelaySettings::default()) }))
                .await
                .unwrap();
            assert!(before == warm);
            let tcp = for_transport(Transport::Tcp, async {
                outer_pool_key(&RelaySettings::default())
            })
            .await;
            assert!(before != tcp);
        })
        .await;
    }
}
