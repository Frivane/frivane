use super::*;

#[test]
fn legacy_absence_only_and_explicit_routes_are_strict() {
    assert_eq!(carrier_path(None).unwrap(), LEGACY_PATH);
    assert_eq!(
        carrier_path(Some("/a-private-enrollment")).unwrap(),
        "/a-private-enrollment"
    );
    for path in [
        "",
        "/",
        "//alias",
        "/bad?query",
        "/bad#fragment",
        "/bad%2fpath",
        LEGACY_PATH,
    ] {
        assert!(carrier_path(Some(path)).is_err(), "{path}");
    }
}
