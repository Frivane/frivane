use super::*;

#[test]
fn per_install_mounts_cannot_fall_back_to_common_or_injected_routes() {
    assert!(valid("/bQw24_hU9/GN7rk-hn5sj"));
    for value in [
        "/",
        "/socket",
        "/rpc.Tunnel/Open",
        "/tunnel.v1.Channel/Connect",
        "/aegisIsNotANeutralMount",
        "/1234567890123456?x=1",
        "/1234567890123456\n",
        "/1234567890123456/..",
        "/1234567890123456//x",
        "https://example.org/path",
    ] {
        assert!(!valid(value), "{value:?}");
    }
}
