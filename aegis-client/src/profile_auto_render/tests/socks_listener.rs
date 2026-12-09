use super::tests::{fixture, options};
use super::*;

#[test]
fn fresh_missing_socks_materializes_the_captured_free_port() {
    let source = fixture();
    let out = render(
        source.as_bytes(),
        &options(SelectedMode::SocksOnly, InputKind::FreshBundle),
    )
    .unwrap();
    let parsed: Settings = toml::from_str(&out.bytes).unwrap();
    let value: toml::Value = toml::from_str(&out.bytes).unwrap();
    assert_eq!(
        parsed.socks.listen,
        "127.0.0.1:19081".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(value["socks"]["listen"].as_str(), Some("127.0.0.1:19081"));
    assert_eq!(
        parsed.socks.auth_token.as_deref(),
        Some("b".repeat(64).as_str())
    );
}
