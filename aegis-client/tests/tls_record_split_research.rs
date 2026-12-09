use aegis_client::tls_record_split_research::prepare_first_flight;
use aegis_core::Settings;

#[test]
fn absent_or_disabled_flag_never_inspects_or_changes_bytes() {
    let settings = Settings::default();
    assert_eq!(
        prepare_first_flight(&settings, true, b"invalid").unwrap(),
        None
    );
    let settings: Settings = toml::from_str(
        "mode = 'auto'\n[research.tls_record_split]\nenabled = false\nboundaries = [0]",
    )
    .unwrap();
    assert_eq!(
        prepare_first_flight(&settings, true, b"invalid").unwrap(),
        None
    );
    let implicit: Settings =
        toml::from_str("mode = 'auto'\n[research.tls_record_split]\nboundaries = [2]").unwrap();
    assert_eq!(
        prepare_first_flight(&implicit, true, b"invalid").unwrap(),
        None
    );
}

#[test]
fn explicit_opt_in_also_requires_a_blocked_primary_path() {
    let settings: Settings = toml::from_str(
        "mode = 'auto'\n[research.tls_record_split]\nenabled = true\nboundaries = [2]",
    )
    .unwrap();
    assert!(prepare_first_flight(&settings, false, b"invalid").is_err());
    assert!(prepare_first_flight(&settings, true, b"invalid").is_err());
    // Проверяется формат, а не семантика тела ClientHello.
    let hello = [22, 3, 1, 0, 5, 1, 0, 0, 1, 0];
    assert_eq!(
        prepare_first_flight(&settings, true, &hello)
            .unwrap()
            .unwrap(),
        [22, 3, 1, 0, 2, 1, 0, 22, 3, 1, 0, 3, 0, 1, 0]
    );
}

#[test]
fn enabled_invalid_boundaries_are_rejected() {
    let settings: Settings = toml::from_str(
        "mode = 'auto'\n[research.tls_record_split]\nenabled = true\nboundaries = [0]",
    )
    .unwrap();
    assert!(prepare_first_flight(&settings, true, &[]).is_err());
}

#[test]
fn production_geneva_strategy_refuses_tls_split_even_in_a_decoy() {
    let result = aegis_core::strategies::GenevaStrategy::from_dsl(
        r"[TCP:flags:PA]-duplicate(tamper{IP:ttl:replace:4}(tls_record_split{2}()),)-| \/",
    );
    assert!(result.is_err());
}
