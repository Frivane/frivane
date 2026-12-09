//! Captured SOCKS endpoint selection and pure AUTO credential updates.
use crate::profile_auto_render::{fresh_token, Options};
use aegis_core::Settings;
use toml_edit::{value, DocumentMut, Item, Table};
use zeroize::Zeroizing;

pub(crate) fn reserve(
    settings: &Settings,
    mode: &crate::profile_auto_render::SelectedMode,
) -> Result<Option<std::net::TcpListener>, &'static str> {
    if *mode != crate::profile_auto_render::SelectedMode::SocksOnly {
        return Ok(None);
    }
    aegis_core::local_socks_endpoint::reserve(&settings.socks)
        .map_err(|_| "auto_socks_port_unavailable")
}

pub(crate) fn apply_listener(
    doc: &mut DocumentMut,
    original: &Settings,
    options: &Options,
) -> Result<(), &'static str> {
    if options.mode != crate::profile_auto_render::SelectedMode::SocksOnly
        || original.socks.listen.port() != 0
    {
        return Ok(());
    }
    let listen = options
        .local_socks_listen
        .ok_or("auto_socks_port_missing")?;
    if listen.port() == 0 || listen.ip() != original.socks.listen.ip() || !listen.ip().is_loopback()
    {
        return Err("auto_socks_port_invalid");
    }
    if !doc.as_table().contains_key("socks") {
        doc.insert("socks", Item::Table(Table::new()));
    }
    let socks = doc["socks"]
        .as_table_mut()
        .ok_or("auto_render_table_invalid")?;
    let mut item = value(listen.to_string());
    if let (Some(old), Some(new)) = (
        socks.get("listen").and_then(Item::as_value),
        item.as_value_mut(),
    ) {
        *new.decor_mut() = old.decor().clone();
    }
    socks.insert("listen", item);
    Ok(())
}

pub(crate) fn token_for_upgrade(existing: bool, settings: &Settings) -> Option<Zeroizing<String>> {
    if settings.socks.auth_file.is_some() || (existing && settings.socks.auth_token.is_some()) {
        None
    } else {
        Some(fresh_token())
    }
}

pub(crate) fn apply(
    doc: &mut DocumentMut,
    original: &Settings,
    options: &Options,
) -> Result<(), &'static str> {
    if original.socks.auth_file.is_some() {
        if options.fresh_local_token.is_some() {
            return Err("auto_render_unexpected_token");
        }
        return Ok(());
    }
    let Some(token) = &options.fresh_local_token else {
        return Ok(());
    };
    if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("auto_render_token_invalid");
    }
    if original.socks.auth_token.is_some() {
        return Err("auto_render_unexpected_token");
    }
    if !doc.as_table().contains_key("socks") {
        doc.insert("socks", Item::Table(Table::new()));
    }
    let socks = doc
        .get_mut("socks")
        .and_then(Item::as_table_mut)
        .ok_or("auto_render_table_invalid")?;
    if !socks.contains_key("listen") {
        socks.insert("listen", value(original.socks.listen.to_string()));
    }
    socks.insert("auth_token", value(token.as_str()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile_auto_render::{InputKind, SelectedMode};

    #[test]
    fn old_install_upgrade_generates_only_when_missing_and_preserves_new_record() {
        let source = "mode = 'relay'\n[socks]\nlisten = '127.0.0.1:1080'\n";
        let mut cfg: Settings = toml::from_str(source).unwrap();
        let token = token_for_upgrade(true, &cfg).unwrap();
        assert_eq!(token.len(), 64);
        assert_ne!(
            token.as_str(),
            token_for_upgrade(true, &cfg).unwrap().as_str()
        );
        let mut options = Options {
            mode: SelectedMode::SocksOnly,
            input: InputKind::ExistingUpgrade,
            final_ca: "/srv/ca.pem".into(),
            final_state: "/srv/state.json".into(),
            logical_original_base: "/srv".into(),
            logical_final_base: "/srv".into(),
            local_socks_listen: Some("127.0.0.1:19081".parse().unwrap()),
            fresh_local_token: Some(token),
            masque_server: None,
            final_masque_ca: None,
            captured_bundle_ca: None,
            captured_masque_ca: None,
            captured_previous_state: None,
            relay_pin: None,
            state_path_needs_relocation: false,
            wide_interface: None,
        };
        let mut document: DocumentMut = source.parse().unwrap();
        apply(&mut document, &cfg, &options).unwrap();
        let updated: Settings = toml::from_str(&document.to_string()).unwrap();
        assert_eq!(
            updated.socks.auth_token.as_deref(),
            options.fresh_local_token.as_deref().map(|s| s.as_str())
        );
        assert!(token_for_upgrade(true, &updated).is_none());
        apply_listener(&mut document, &cfg, &options).unwrap();
        assert_eq!(document["socks"]["listen"].as_str(), Some("127.0.0.1:1080"));
        cfg.socks.listen.set_port(0);
        apply_listener(&mut document, &cfg, &options).unwrap();
        assert_eq!(
            document["socks"]["listen"].as_str(),
            Some("127.0.0.1:19081")
        );
        options.local_socks_listen = None;
        assert_eq!(
            apply_listener(&mut document, &cfg, &options),
            Err("auto_socks_port_missing")
        );
        options.local_socks_listen = Some("0.0.0.0:19081".parse().unwrap());
        assert_eq!(
            apply_listener(&mut document, &cfg, &options),
            Err("auto_socks_port_invalid")
        );
        cfg.socks.auth_file = Some("/private/identity/socks-auth.json".into());
        assert!(token_for_upgrade(true, &cfg).is_none());
        assert!(
            apply(&mut document, &cfg, &options).is_err(),
            "private file must never be shadowed by inline auth"
        );
    }
}
