//! Installer-side pure profile plan: source of bind/firewall/forwarder choices.
use anyhow::{ensure, Context};
use serde_json::{json, Value};
use std::path::Path;

pub fn plan(profile: &Value, legacy_port: u16) -> anyhow::Result<Value> {
    let relay: std::net::SocketAddr = profile["relay_server"]
        .as_str()
        .context("relay endpoint missing")?
        .parse()?;
    ensure!(
        legacy_port != 0 && legacy_port != relay.port(),
        "authority port conflicts with relay"
    );
    let public: std::net::SocketAddr = profile["enrollment"]["authority_server"]
        .as_str()
        .context("enrollment endpoint missing")?
        .parse()?;
    let same = profile["enrollment"].get("grpc_path");
    if let Some(path) = same {
        aegis_core::enrollment_route::carrier_path(Some(
            path.as_str().context("enrollment route type")?,
        ))?;
        ensure!(
            relay == public && legacy_port >= 1024,
            "same-tuple authority must be private/high"
        );
        ensure!(
            profile["secure_grpc_path"].as_str() != path.as_str(),
            "enrollment and traffic routes collide"
        );
    } else {
        ensure!(
            public.port() == legacy_port,
            "legacy authority port mismatch"
        );
    }
    Ok(
        json!({"authority_sandbox": if same.is_some() { "IPAddressDeny=any\nIPAddressAllow=localhost\n" } else { "" },
        "refresh_sandbox": "PrivateNetwork=true\nRestrictAddressFamilies=\nRestrictAddressFamilies=AF_UNIX\nIPAddressDeny=any\n",
        "listen": if same.is_some() { format!("127.0.0.1:{legacy_port}") } else { format!("0.0.0.0:{legacy_port}") },
        "private_port": legacy_port, "public_enroll_port": public.port(),
        "public_ports": if same.is_some() { vec![relay.port()] } else { vec![relay.port(), legacy_port] }}),
    )
}

pub fn transport(profile: &Value, config_root: &Path, port: u16) -> anyhow::Result<String> {
    let network = plan(profile, port)?;
    let Some(path) = profile["enrollment"].get("grpc_path") else {
        return Ok(String::new());
    };
    let identity = profile["enrollment"]["outer_server_name"]
        .as_str()
        .context("enrollment identity missing")?;
    let settings = crate::own_enrollment::Settings {
        path: path.as_str().context("mount type")?.into(),
        authority: identity.into(),
        upstream: aegis_core::fronted_origin::EnrollmentForwardSettings {
            authority_address: network["listen"]
                .as_str()
                .context("private address missing")?
                .parse()?,
            server_name: identity.into(),
            ca: config_root.join("ca.pem"),
            max_concurrent: 8,
        },
    };
    let quote = |s: String| toml::Value::String(s).to_string();
    Ok(format!("[transport.own_enrollment]\npath = {}\nauthority = {}\n[transport.own_enrollment.upstream]\nauthority_address = {}\nserver_name = {}\nca = {}\nmax_concurrent = 8\n",
        quote(settings.path), quote(settings.authority), quote(settings.upstream.authority_address.to_string()),
        quote(settings.upstream.server_name), quote(settings.upstream.ca.to_string_lossy().into_owned())))
}
