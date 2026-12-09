//! Fleet template admission, shared by path-based and held adapters.
use aegis_core::RelaySettings;
use anyhow::{ensure, Result};

#[cfg(test)]
mod tests;

pub fn validate_template(settings: &RelaySettings) -> Result<()> {
    use aegis_core::carrier_program::CarrierChannel;
    ensure!(
        settings.https_bridge.is_none()
            && settings.web_response.is_none()
            && settings.carrier_program.as_ref().is_none_or(|program| {
                program.bridge.is_none()
                    && program.web_response.is_none()
                    && program.routes.iter().all(|route| {
                        !matches!(
                            route.channel,
                            CarrierChannel::OwnHttpsBridge
                                | CarrierChannel::WebResponse
                                | CarrierChannel::SfuMedia
                        )
                    })
            }),
        "fleet v1 has no per-server private bridge, web-response or media declaration"
    );
    ensure!(
        settings
            .masque_server
            .as_ref()
            .is_none_or(|address| address == &settings.server)
            && settings
                .masque_server_name
                .as_ref()
                .is_none_or(|name| name == &settings.server_name),
        "fleet v1 has no independent QUIC address or TLS authority"
    );
    ensure!(
        settings
            .endpoints
            .iter()
            .all(|endpoint| endpoint.server == settings.server
                && endpoint.server_name == settings.server_name
                && endpoint
                    .masque_server
                    .as_ref()
                    .is_none_or(|address| address == &settings.server)
                && endpoint
                    .masque_server_name
                    .as_ref()
                    .is_none_or(|name| name == &settings.server_name)),
        "fleet v1 has no independent CDN endpoint or TLS authority"
    );
    ensure!(
        settings
            .carrier_program
            .as_ref()
            .is_none_or(|program| program.fronted_ech_authority.is_none()),
        "fleet v1 cannot project a separately declared fronted ECH authority"
    );
    Ok(())
}
