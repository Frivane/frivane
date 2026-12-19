#[path = "../src/ui/language.rs"]
mod language;

#[test]
fn russian_locale_variants_and_english_fallback() {
    for text in ["ru", "ru_RU.UTF-8", "ru_BY", "RU-ru", "ru.UTF-8"] {
        assert!(language::russian(text));
    }
    for text in ["en_US.UTF-8", "zh_CN.UTF-8", "C", "", "russian", "br_RU"] {
        assert!(!language::russian(text));
    }
    assert!(["English", "Русский"].contains(&language::tr("English", "Русский")));
}

#[test]
fn connection_language_follows_desktop_locale() {
    use aegis_desktop::connection::{local, Code};
    let expected = local(&language::language(), "English", "Русский", "Español");
    assert_eq!(language::tr3("English", "Русский", "Español"), expected);
    assert_eq!(
        Code::NetworkChanged.text("es_ES.UTF-8"),
        "La red ha cambiado"
    );
    assert_eq!(Code::NetworkChanged.text("ru"), "Сеть изменилась");
    assert_eq!(Code::NetworkChanged.text("C"), "Network changed");
}
