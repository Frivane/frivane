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
