pub fn tr(en: &'static str, ru: &'static str) -> &'static str {
    if russian(&std::env::var("LANG").unwrap_or_default()) {
        ru
    } else {
        en
    }
}

pub fn russian(lang: &str) -> bool {
    let lang = lang.to_ascii_lowercase();
    lang == "ru" || lang.starts_with("ru_") || lang.starts_with("ru-") || lang.starts_with("ru.")
}
