//! Process output of the real `aegis-server` binary that bypasses the
//! per-runtime operational log policy: the panic hook and third-party log
//! records bridged into the relay's subscriber. Every value below is a
//! synthetic test marker, not a credential or a client identity.

use rcgen::{generate_simple_self_signed, CertifiedKey};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SERVER: &str = env!("CARGO_BIN_EXE_aegis-server");
/// A client-chosen TLS server name, i.e. request content from the peer.
const CLIENT_SNI_MARKER: &str = "f21-private-sni-marker.example";
const FAKE_SHARED_TOKEN: &str = "f21f21f21f21f21f21f21f21f21f21f21f21f21f21f21f21f21f21f21f21f21f";

struct OwnedChild(Child);

impl Drop for OwnedChild {
    fn drop(&mut self) {
        // Only this test-owned child is signalled; always reap it.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn write_private(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn relay_config(dir: &Path, include_sensitive_context: bool) -> (PathBuf, std::net::SocketAddr) {
    let CertifiedKey { cert, key_pair } =
        generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    write_private(&dir.join("cert.pem"), cert.pem().as_bytes());
    write_private(&dir.join("key.pem"), key_pair.serialize_pem().as_bytes());
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    let logging = if include_sensitive_context {
        "[logging]\ninclude_sensitive_context = true\n"
    } else {
        ""
    };
    let text = format!(
        "listen = \"{address}\"\ncert = \"cert.pem\"\nkey = \"key.pem\"\nauth_token = \"{FAKE_SHARED_TOKEN}\"\nfallback = \"close\"\n{logging}[rate_limit]\nenabled = false\n[limits]\nshutdown_grace_ms = 100\n[transport]\nquic_listen = \"127.0.0.1:0\"\n"
    );
    let path = dir.join("server.toml");
    write_private(&path, text.as_bytes());
    drop(reservation);
    (path, address)
}

fn read_log(path: &Path) -> String {
    String::from_utf8_lossy(&std::fs::read(path).unwrap()).into_owned()
}

fn wait_for(child: &mut OwnedChild, log: &Path, expected: &str, within: Duration) {
    let deadline = Instant::now() + within;
    while !read_log(log).contains(expected) {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "relay exited before {expected:?}: {}",
            read_log(log)
        );
        assert!(
            Instant::now() < deadline,
            "deadline waiting for {expected:?}: {}",
            read_log(log)
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Run the relay with a third-party TRACE filter, send one ClientHello naming
/// `CLIENT_SNI_MARKER` and return everything the relay printed.
fn relay_output_after_client_hello(include_sensitive_context: bool) -> String {
    let dir = tempfile::tempdir().unwrap();
    let (config, address) = relay_config(dir.path(), include_sensitive_context);
    let log_path = dir.path().join("relay.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let mut child = OwnedChild(
        Command::new(SERVER)
            .arg("--config")
            .arg(&config)
            .current_dir(dir.path())
            .env("AEGIS_NO_BANNER", "1")
            .env("NO_COLOR", "1")
            // An operator raising one dependency's verbosity: the relay's own
            // emitters cannot be widened this way, dependency records can.
            .env("RUST_LOG", "rustls=trace")
            .env_remove("RUST_BACKTRACE")
            .env_remove("RUST_LIB_BACKTRACE")
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap(),
    );
    wait_for(
        &mut child,
        &log_path,
        "server_ingress_ready",
        Duration::from_secs(20),
    );

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        // No trusted root: the handshake fails on the client after the relay
        // has already parsed the ClientHello. Only the hello matters here.
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
        let name = rustls::pki_types::ServerName::try_from(CLIENT_SNI_MARKER)
            .unwrap()
            .to_owned();
        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let handshake =
            tokio::time::timeout(Duration::from_secs(5), connector.connect(name, stream)).await;
        assert!(
            matches!(handshake, Ok(Err(_))),
            "untrusted relay certificate must fail the client handshake"
        );
    });

    // Positive control: the dependency emitter was actually reached. Only
    // rustls is raised above INFO, so a bridged TRACE record is its record;
    // the default output labels it `log_bridge`, the opt-in shows its target.
    let control = if include_sensitive_context {
        "TRACE rustls::"
    } else {
        "TRACE log_bridge:"
    };
    wait_for(&mut child, &log_path, control, Duration::from_secs(5));
    drop(child);
    read_log(&log_path)
}

#[test]
fn default_relay_does_not_print_client_hello_from_dependency_trace() {
    let output = relay_output_after_client_hello(false);
    assert!(
        !output.contains(CLIENT_SNI_MARKER),
        "dependency trace printed peer request content: {output}"
    );
}

#[test]
fn opted_in_relay_keeps_dependency_trace_detail() {
    let output = relay_output_after_client_hello(true);
    assert!(
        output.contains(CLIENT_SNI_MARKER),
        "explicit configuration must restore dependency detail: {output}"
    );
}

#[test]
fn real_binary_panic_prints_only_the_minimal_record_and_keeps_exit_status() {
    // `--version` writes to a pipe whose reader is already closed. The real
    // `println!` then panics on the main thread with an I/O payload.
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let output = Command::new(SERVER)
        .arg("--version")
        .env("AEGIS_NO_BANNER", "1")
        .env("NO_COLOR", "1")
        .env_remove("RUST_LOG")
        .env_remove("RUST_BACKTRACE")
        .env_remove("RUST_LIB_BACKTRACE")
        .stdin(Stdio::null())
        .stdout(writer)
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(101),
        "panic exit status must stay unchanged: {stderr}"
    );
    assert!(
        stderr.contains("event_code=\"process_panicked\""),
        "panic must reach the process output policy: {stderr}"
    );
    assert!(
        !stderr.contains("failed printing to stdout") && !stderr.contains("panicked at"),
        "the standard hook printed the panic payload: {stderr}"
    );
}
