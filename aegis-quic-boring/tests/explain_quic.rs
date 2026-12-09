#![cfg(feature = "boring")]

mod support;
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
fn explain_quic_first_flight_once_without_sni_or_crypto_bytes() {
    std::env::set_var("RUST_LOG", "aegis::explain=info");
    use quinn_proto::crypto::ClientConfig;
    let output = capture(|| {
        let config = Arc::new(
            aegis_quic_boring::session::client_config::ChromeQuicClientConfig::h3_system_roots()
                .unwrap(),
        );
        let mut session = config
            .start_session(1, "private.example", &support::enrolled_client_parameters())
            .unwrap();
        let mut hello = Vec::new();
        session.write_handshake(&mut hello);
        assert!(!hello.is_empty());
        session.write_handshake(&mut Vec::new());
    });
    assert_eq!(
        output
            .lines()
            .filter(|line| line.contains("chrome_recipe"))
            .count(),
        1,
        "first hello must be explained once: {output}"
    );
    for code in ["quic", "ech_grease", "chrome_recipe", "extensions="] {
        assert!(output.contains(code), "{output}");
    }
    assert!(!output.contains("private.example"));
    assert!(!output.contains("server_name"));
}
