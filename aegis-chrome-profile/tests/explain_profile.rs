use std::{
    io::Write,
    sync::{Arc, Mutex},
};
#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);
impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn capture(f: impl FnOnce()) -> String {
    let output = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(output.clone());
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, f);
    let bytes = output.lock().unwrap().clone();
    String::from_utf8(bytes).unwrap()
}

#[test]
fn explain_catalog_selection_and_refusal_do_not_echo_requested_identity() {
    std::env::set_var("RUST_LOG", "aegis::explain=info");
    let output = capture(|| {
        assert_eq!(
            aegis_chrome_profile::profile_for_selection(None)
                .unwrap()
                .user_agent
                .major,
            157
        );
        aegis_chrome_profile::profile_for_selection(Some(
            aegis_chrome_profile::active_browser_profile_id(),
        ))
        .unwrap();
        assert!(
            aegis_chrome_profile::profile_for_selection(Some("192.0.2.19-private.example"))
                .is_err()
        );
    });
    assert_eq!(output.lines().count(), 3);
    for code in ["legacy_catalog", "signed_catalog", "unknown_profile", "157"] {
        assert!(output.contains(code), "{output}");
    }
    assert!(!output.contains("192.0.2.19"));
    assert!(!output.contains("private.example"));
}
