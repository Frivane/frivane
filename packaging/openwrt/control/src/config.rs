use crate::{secure::Directory, Result};
use zeroize::Zeroizing;

fn table<'a>(value: &'a mut toml::Value, key: &str) -> Result<&'a mut toml::value::Table> {
    value
        .get_mut(key)
        .and_then(toml::Value::as_table_mut)
        .ok_or_else(|| {
            "Required configuration section is missing.\nНет обязательного раздела конфигурации."
                .into()
        })
}

pub(crate) fn router(value: &mut toml::Value) -> Result<()> {
    let root = value
        .as_table_mut()
        .ok_or("Invalid configuration.\nНекорректная конфигурация.")?;
    root.insert("mode".into(), "relay".into());
    let ingress = table(value, "ingress")?;
    ingress.insert("primary".into(), "wide".into());
    ingress.insert("allow_fallback".into(), false.into());
    let wide = ingress
        .get_mut("wide")
        .and_then(toml::Value::as_table_mut)
        .ok_or("The ingress.wide section is missing.\nНет раздела ingress.wide.")?;
    for (key, item) in [
        ("platform_backend", "linux_tproxy"),
        ("listen", "0.0.0.0:15080"),
        ("dns_capture_policy", "required"),
        ("udp_capture_contract", "generic_capture_unstable"),
        ("rollout_profile", "transparent_privileged"),
    ] {
        wide.insert(key.into(), item.into());
    }
    wide.insert("enabled".into(), true.into());
    wide.insert("capture_dns".into(), true.into());
    wide.insert("ipv6_tun_carried".into(), false.into());
    wide.insert("default_mark".into(), 41749.into());
    wide.remove("dns_preview_listen");
    // Маршруты и DNS меняет gateway, клиент работает только с сокетами TPROXY.
    Ok(())
}

pub fn convert(root: &Directory) -> Result<()> {
    let bytes = Zeroizing::new(root.read("client.toml", 1024 * 1024)?);
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| "Invalid configuration.\nНекорректная конфигурация.")?;
    let mut value: toml::Value =
        toml::from_str(text).map_err(|_| "Invalid configuration.\nНекорректная конфигурация.")?;
    router(&mut value)?;
    let pins = crate::egress::pins(&value)?;
    let encoded = Zeroizing::new(
        toml::to_string(&value)
            .map_err(|_| "Failed to write the configuration.\nОшибка записи конфигурации.")?,
    );
    root.write("client.toml", encoded.as_bytes())?;
    root.write("gateway-egress.json", &serde_json::to_vec(&pins)?)
}
