use super::{compare_exit_timezone, TimezoneAssessment, UnknownReason, WarningLanguage};
use TimezoneAssessment::{Compatible, CountryMismatch, Unknown};

// Синтетическая локальная таблица с форматом tzdb, без геобазы IP.
const ZONES: &str = "# countries\tcoordinates\tzone\tcomment\n\
ES\t+4024-00341\tEurope/Madrid\tmainland\n\
ES\t+2806-01524\tAtlantic/Canary\tCanary Islands\n\
FR,MC\t+4852+00220\tEurope/Paris\n\
US\t+404251-0740023\tAmerica/New_York\n\
US\t+340308-1181434\tAmerica/Los_Angeles\n";

#[test]
fn every_zone_of_a_country_is_compatible() {
    for zone in ["Europe/Madrid", "Atlantic/Canary"] {
        assert_eq!(
            compare_exit_timezone(Some("ES"), Some(zone), ZONES),
            Compatible
        );
    }
    for zone in ["America/New_York", "America/Los_Angeles"] {
        assert_eq!(
            compare_exit_timezone(Some("US"), Some(zone), ZONES),
            Compatible
        );
    }
}

#[test]
fn zone1970_accepts_each_country_and_ascii_case() {
    for country in ["FR", "MC", "fr", "mc"] {
        assert_eq!(
            compare_exit_timezone(Some(country), Some("Europe/Paris"), ZONES),
            Compatible
        );
    }
}

#[test]
fn different_countries_warn_even_when_current_offsets_can_agree() {
    assert_eq!(
        compare_exit_timezone(Some("FR"), Some("Europe/Madrid"), ZONES),
        CountryMismatch
    );
    assert_eq!(
        compare_exit_timezone(Some("ES"), Some("America/New_York"), ZONES),
        CountryMismatch
    );
}

#[test]
fn missing_metadata_and_timezone_remain_unknown() {
    assert_eq!(
        compare_exit_timezone(None, Some("Europe/Madrid"), ZONES),
        Unknown(UnknownReason::MissingExitCountry)
    );
    for zone in [None, Some("")] {
        assert_eq!(
            compare_exit_timezone(Some("ES"), zone, ZONES),
            Unknown(UnknownReason::MissingSystemTimezone)
        );
    }
}

#[test]
fn invalid_country_does_not_create_a_warning() {
    for country in ["", "ESP", "E1", " ES", "ES\n", "é", "🙂"] {
        assert_eq!(
            compare_exit_timezone(Some(country), Some("Europe/Madrid"), ZONES),
            Unknown(UnknownReason::InvalidExitCountry)
        );
    }
    assert_eq!(
        compare_exit_timezone(Some("ZZ"), Some("Europe/Madrid"), ZONES),
        Unknown(UnknownReason::UnmappedExitCountry)
    );
}

#[test]
fn offsets_abbreviations_aliases_and_absent_tables_remain_unknown() {
    for zone in [
        "UTC",
        "Etc/UTC",
        "+01:00",
        "CET",
        "US/Eastern",
        "europe/madrid",
    ] {
        assert_eq!(
            compare_exit_timezone(Some("ES"), Some(zone), ZONES),
            Unknown(UnknownReason::UnmappedSystemTimezone)
        );
    }
    assert_eq!(
        compare_exit_timezone(Some("ES"), Some("Europe/Madrid"), ""),
        Unknown(UnknownReason::UnmappedSystemTimezone)
    );
}

#[test]
fn malformed_or_duplicate_zone_entries_are_inconclusive() {
    for row in [
        "ES,\t+4024-00341\tEurope/Madrid\n",
        "\t+4024-00341\tEurope/Madrid\n",
        "ES\t\tEurope/Madrid\n",
    ] {
        assert_eq!(
            compare_exit_timezone(Some("ES"), Some("Europe/Madrid"), row),
            Unknown(UnknownReason::InvalidTimezoneEntry)
        );
    }
    let duplicate = format!("{ZONES}FR\t+4024-00341\tEurope/Madrid\n");
    assert_eq!(
        compare_exit_timezone(Some("ES"), Some("Europe/Madrid"), &duplicate),
        Unknown(UnknownReason::AmbiguousTimezoneEntry)
    );
}

#[test]
fn comments_blank_lines_and_crlf_do_not_change_assessment() {
    let crlf = format!("\n# ES\t+0000+00000\tEurope/Madrid\n{ZONES}").replace('\n', "\r\n");
    assert_eq!(
        compare_exit_timezone(Some("ES"), Some("Europe/Madrid"), &crlf),
        Compatible
    );
}

#[test]
fn only_known_mismatches_have_localized_neutral_copy() {
    let ru = CountryMismatch.warning(WarningLanguage::Ru).unwrap();
    let en = CountryMismatch.warning(WarningLanguage::En).unwrap();
    assert!(ru.contains("указанная оператором"));
    assert!(en.contains("supplied by the operator"));
    assert_ne!(ru, en);
    for assessment in [Compatible, Unknown(UnknownReason::UnmappedSystemTimezone)] {
        for language in [WarningLanguage::Ru, WarningLanguage::En] {
            assert_eq!(assessment.warning(language), None);
        }
    }
}
