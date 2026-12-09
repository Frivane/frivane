use anyhow::Context;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

pub fn load_server_config(cert: &Path, key: &Path) -> anyhow::Result<Arc<ServerConfig>> {
    let cert_file = File::open(cert).with_context(|| format!("open {}", cert.display()))?;
    let key_bytes = aegis_core::secret_file::read_config(key, 1024 * 1024)
        .context("private_key_file_access_rejected")?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .context("parse cert pem")?;
    let key = PrivateKeyDer::from_pem_slice(&key_bytes).context("read private key")?;
    // Explicit provider: X25519MLKEM768 for a client listing it first (Chrome,
    // the Chrome-class carriers), X25519 for one without ML-KEM. The process
    // default is never read.
    let mut cfg = ServerConfig::builder_with_provider(aegis_core::tls_provider::relay())
        .with_safe_default_protocol_versions()
        .context("relay TLS protocol versions")?
        .with_no_client_auth()
        .with_cert_resolver(aegis_core::secure_channel::server_identity::resolver(
            certs,
            key,
            &aegis_core::tls_provider::relay(),
            cert,
        )?);
    // Prefer h2 when a provider edge offers both protocols. Cloudflare gRPC
    // origin fetches need the relay to select h2, while bundle bootstrap keeps
    // using explicit HTTP/1.1.
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    cfg.key_log = Arc::new(rustls::NoKeyLog);
    Ok(Arc::new(cfg))
}

/// What the relay does with the first TLS record before rustls reads it.
///
/// Task 40 stand, 8 November 2026 (linux-builder netns, the relay against OpenSSL
/// 3.0.13, which is the TLS library of nginx 1.24 on Ubuntu 24.04): for a first
/// handshake record that is not a usable ClientHello, rustls either closed with
/// no byte at all (a handshake message declared larger than 64 KiB: its `?`
/// path skips the alert) or sent `decode_error`, where OpenSSL sent
/// `unexpected_message` (first message not a ClientHello), `illegal_parameter`
/// (ClientHello longer than 131396 bytes) or kept reading (a ClientHello of
/// 64 KiB to 131396 bytes). A prober that sends 0x16 and random bytes nearly
/// always declares such a length. The relay now answers these cases as
/// OpenSSL does; every other first record, every real ClientHello among them,
/// still goes to rustls untouched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FirstRecord {
    /// A plausible ClientHello start, or too few bytes to tell: rustls decides.
    Rustls,
    /// Read the whole record, send this fatal alert, close.
    Alert(u8),
    /// Keep reading without answering until the peer stops or the admission
    /// deadline passes, as OpenSSL waits for the rest of the ClientHello.
    Hold,
}

const HANDSHAKE_RECORD: u8 = 0x16;
const CLIENT_HELLO: u8 = 1;
const MAX_PLAINTEXT_RECORD: usize = 16 * 1024;
/// rustls refuses a handshake message declared longer than this, without an alert.
const RUSTLS_MAX_HANDSHAKE: usize = 0xffff;
/// OpenSSL 3.0 `CLIENT_HELLO_MAX_LENGTH`; a longer ClientHello gets illegal_parameter.
const OPENSSL_MAX_CLIENT_HELLO: usize = 131_396;
const UNEXPECTED_MESSAGE: u8 = 10;
const ILLEGAL_PARAMETER: u8 = 47;

/// Classify the first bytes the peer sent (record header and handshake header).
pub(crate) fn classify_first_record(head: &[u8]) -> FirstRecord {
    let [HANDSHAKE_RECORD, 3, _, record_hi, record_lo, message, len_0, len_1, len_2, ..] = *head
    else {
        return FirstRecord::Rustls;
    };
    let record_len = usize::from(u16::from_be_bytes([record_hi, record_lo]));
    // The handshake header must lie inside this record; an oversized record is
    // rustls's own refusal.
    if !(4..=MAX_PLAINTEXT_RECORD).contains(&record_len) {
        return FirstRecord::Rustls;
    }
    if message != CLIENT_HELLO {
        return FirstRecord::Alert(UNEXPECTED_MESSAGE);
    }
    match u32::from_be_bytes([0, len_0, len_1, len_2]) as usize {
        len if len <= RUSTLS_MAX_HANDSHAKE => FirstRecord::Rustls,
        len if len <= OPENSSL_MAX_CLIENT_HELLO => FirstRecord::Hold,
        _ => FirstRecord::Alert(ILLEGAL_PARAMETER),
    }
}

/// Answer the first record when [`classify_first_record`] says so. Returns
/// whether the connection was answered here (the caller then drops it).
pub(crate) async fn answer_first_record(
    sock: &mut tokio::net::TcpStream,
    deadline: tokio::time::Instant,
) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut head = [0u8; 9];
    let Ok(Ok(seen)) = tokio::time::timeout_at(deadline, sock.peek(&mut head)).await else {
        return false;
    };
    match classify_first_record(&head[..seen]) {
        FirstRecord::Rustls => false,
        FirstRecord::Alert(description) => {
            // OpenSSL reads the whole record before it parses the handshake
            // header; bytes after the record stay unread.
            let record_len = usize::from(u16::from_be_bytes([head[3], head[4]]));
            let mut record = vec![0u8; 5 + record_len];
            let _ = tokio::time::timeout_at(deadline, async {
                sock.read_exact(&mut record).await?;
                sock.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, description])
                    .await?;
                sock.shutdown().await
            })
            .await;
            true
        }
        FirstRecord::Hold => {
            let _ = tokio::time::timeout_at(deadline, async {
                let mut scratch = [0u8; 4096];
                while matches!(sock.read(&mut scratch).await, Ok(read) if read > 0) {}
            })
            .await;
            true
        }
    }
}

#[cfg(test)]
mod first_record_tests {
    use super::*;

    fn head(record: [u8; 5], handshake: [u8; 4]) -> Vec<u8> {
        [&record[..], &handshake[..]].concat()
    }

    #[test]
    fn real_client_hellos_and_short_reads_go_to_rustls() {
        // Chrome 157 (1961-byte ClientHello in one record) and a ClientHello
        // split over records.
        for sample in [
            head([0x16, 3, 1, 0x07, 0xad], [1, 0, 0x07, 0xa9]),
            head([0x16, 3, 1, 0x02, 0x00], [1, 0, 0xff, 0xff]),
            head([0x16, 3, 3, 0x00, 0x04], [1, 0, 0x10, 0x00]),
        ] {
            assert_eq!(classify_first_record(&sample), FirstRecord::Rustls);
        }
        for short in 0..9 {
            let sample = head([0x16, 3, 1, 0, 42], [0x5a, 0xff, 0xff, 0xff]);
            assert_eq!(classify_first_record(&sample[..short]), FirstRecord::Rustls);
        }
        // Not a handshake record, not TLS major version 3, the handshake
        // header outside this record, or an oversized record: rustls decides.
        for sample in [
            head([0x17, 3, 3, 0, 42], [0x5a, 0xff, 0xff, 0xff]),
            head([0x16, 0x77, 0x77, 0, 42], [0x5a, 0xff, 0xff, 0xff]),
            head([0x16, 3, 1, 0, 3], [0x5a, 0xff, 0xff, 0xff]),
            head([0x16, 3, 1, 0x40, 0x01], [0x5a, 0xff, 0xff, 0xff]),
        ] {
            assert_eq!(classify_first_record(&sample), FirstRecord::Rustls);
        }
    }

    /// The answers OpenSSL 3.0.13 gave on the task 40 stand.
    #[test]
    fn malformed_first_handshakes_get_the_openssl_answer() {
        for message in [0u8, 2, 4, 11, 20, 0x5a] {
            for length in [[0, 0, 38], [0xff, 0xff, 0xff]] {
                let sample = head(
                    [0x16, 3, 1, 0, 42],
                    [message, length[0], length[1], length[2]],
                );
                assert_eq!(
                    classify_first_record(&sample),
                    FirstRecord::Alert(UNEXPECTED_MESSAGE)
                );
            }
        }
        for (length, answer) in [
            (65_535u32, FirstRecord::Rustls),
            (65_536, FirstRecord::Hold),
            (131_396, FirstRecord::Hold),
            (131_397, FirstRecord::Alert(ILLEGAL_PARAMETER)),
            (0xff_ffff, FirstRecord::Alert(ILLEGAL_PARAMETER)),
        ] {
            let [_, a, b, c] = length.to_be_bytes();
            let sample = head([0x16, 3, 1, 0, 42], [1, a, b, c]);
            assert_eq!(classify_first_record(&sample), answer, "{length}");
        }
    }
}

/// The relay process's default rustls provider. No relay configuration reads
/// it: each names `aegis_core::tls_provider::relay()`. It is installed so a
/// dependency that falls back to the default gets that same provider. If a
/// different default is already installed, startup refuses instead of running
/// with two providers.
pub fn install_process_default() -> anyhow::Result<()> {
    let relay = aegis_core::tls_provider::relay();
    match relay.as_ref().clone().install_default() {
        Ok(()) => Ok(()),
        Err(installed) => ensure_same_provider(&installed, &relay),
    }
}

fn ensure_same_provider(installed: &CryptoProvider, relay: &CryptoProvider) -> anyhow::Result<()> {
    fn shape(
        provider: &CryptoProvider,
    ) -> (
        Vec<rustls::NamedGroup>,
        Vec<rustls::CipherSuite>,
        Vec<rustls::SignatureScheme>,
    ) {
        (
            provider
                .kx_groups
                .iter()
                .map(|group| group.name())
                .collect(),
            provider
                .cipher_suites
                .iter()
                .map(|suite| suite.suite())
                .collect(),
            provider
                .signature_verification_algorithms
                .supported_schemes(),
        )
    }
    let (installed, relay) = (shape(installed), shape(relay));
    anyhow::ensure!(
        installed == relay,
        "another rustls process default is installed ({:?}); the relay requires {:?}",
        installed.0,
        relay.0
    );
    Ok(())
}

#[cfg(test)]
#[path = "tls/hybrid_kx_tests.rs"]
pub(crate) mod hybrid_kx_tests;

#[cfg(all(test, feature = "webrtc-carrier"))]
#[path = "tls/pq_audit_tests.rs"]
mod pq_audit_tests;
