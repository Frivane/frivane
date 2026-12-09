use aegis_client::android_screen::language_pref;

#[test]
fn android_language_keeps_spanish_across_restart() {
    assert_eq!(language_pref("es\n"), "es");
    assert_eq!(language_pref("en"), "en");
    assert_eq!(language_pref("ru"), "ru");
    assert_eq!(language_pref("system"), "system");
    assert_eq!(language_pref("unknown"), "system");
}
