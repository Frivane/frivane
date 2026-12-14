use super::for_mode;

#[test]
fn media_packages_are_opt_in_for_both_binaries() {
    for mode in [None, Some("0")] {
        assert!(for_mode(mode, true).unwrap().is_empty());
        assert_eq!(
            for_mode(mode, false).unwrap(),
            ["raw-socket", "chrome-like-tls", "chrome-like-quic"]
        );
    }
    assert_eq!(for_mode(Some("1"), true).unwrap(), ["sfu-media-vp8"]);
    assert_eq!(
        for_mode(Some("1"), false).unwrap(),
        [
            "raw-socket",
            "chrome-like-tls",
            "chrome-like-quic",
            "sfu-media-vp8",
        ]
    );
}

#[test]
fn malformed_media_switch_cannot_mislabel_a_package() {
    for mode in ["", "true", "01", "2", "1 ", "privacy-stand-h3-keylog"] {
        for server in [false, true] {
            assert!(for_mode(Some(mode), server).is_err());
        }
    }
}
