#[test]
fn ech_is_absent_by_default_and_requires_the_build_feature() {
    let prefix = "listen = '127.0.0.1:0'\ncert = 'cert.pem'\nkey = 'key.pem'\n";
    let ordinary: crate::config::ServerConfig = toml::from_str(prefix).unwrap();
    assert!(ordinary.transport.ech.is_none());
    let document =
        format!("{prefix}[transport.ech]\nkey_file = 'ech.json'\npublic_name = 'cover.test'\npublic_cert = 'public.pem'\npublic_key = 'public.key'\n");
    let configured = toml::from_str::<crate::config::ServerConfig>(&document);
    if cfg!(feature = "server-ech") {
        assert!(configured.is_ok());
    } else {
        assert!(configured.unwrap_err().to_string().contains("server-ech"));
        let mut constructed = ordinary;
        constructed.transport.ech = Some(super::EchSettings {
            key_file: "ech.json".into(),
            public_name: "cover.test".into(),
            public_cert: "public.pem".into(),
            public_key: "public.key".into(),
        });
        assert!(super::Acceptor::new(&constructed).is_err());
    }
}

#[test]
fn ech_requires_explicit_public_identity_paths() {
    let prefix = "listen = '127.0.0.1:0'\ncert = 'cert.pem'\nkey = 'key.pem'\n";
    for fields in [
        "",
        "public_cert = 'public.pem'\n",
        "public_key = 'public.key'\n",
    ] {
        let document = format!(
            "{prefix}[transport.ech]\nkey_file = 'ech.json'\npublic_name = 'cover.test'\n{fields}"
        );
        assert!(toml::from_str::<crate::config::ServerConfig>(&document).is_err());
    }
}
