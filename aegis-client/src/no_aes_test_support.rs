//! Test-only: rerun one test in a child process whose AWS-LC sees no AES.
//!
//! On a CPU without hardware AES, BoringSSL and AWS-LC order TLS 1.3 suites
//! ChaCha20-first and pick ChaCha20 as the GREASE ECH AEAD. The product pins
//! Chrome-with-AES behaviour; these helpers let a test on any machine check it.

use std::process::Command;

const MARK: &str = "AEGIS_TEST_NO_AES";

/// True in the child. The parent reruns `test` (its full harness name) with
/// AES disabled through AWS-LC's CPU-capability variables and asserts that
/// exactly that one test passed there.
pub(crate) fn rerun_without_aes(test: &str) -> bool {
    if std::env::var_os(MARK).is_some() {
        // SAFETY: a plain query of AWS-LC's CPU capabilities.
        let aes = unsafe { aws_lc_sys::EVP_has_aes_hardware() };
        assert_eq!(aes, 0, "OPENSSL_ia32cap/OPENSSL_armcap did not disable AES");
        return true;
    }
    let out = Command::new(std::env::current_exe().unwrap())
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(MARK, "1")
        // x86: CPUID.1:ECX bit 25 (AES-NI) is bit 57 of the first value.
        .env("OPENSSL_ia32cap", "~0x200000000000000")
        // ARM and AArch64: ARMV8_AES in openssl/arm_arch.h.
        .env("OPENSSL_armcap", "~0x4")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "child without AES failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    false
}

/// The harness name of a test function in the calling module.
pub(crate) fn harness_name(module: &str, function: &str) -> String {
    match module.split_once("::") {
        Some((_, rest)) => format!("{rest}::{function}"),
        None => function.to_owned(),
    }
}

fn be16(bytes: &[u8], at: usize) -> usize {
    usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]))
}

fn grease(value: u16) -> bool {
    let [hi, lo] = value.to_be_bytes();
    hi == lo && hi & 0x0f == 0x0a
}

/// Cipher ids without GREASE, in order, and the GREASE ECH AEAD id of a
/// ClientHello given as a TLS record or a bare handshake message.
pub(crate) fn ciphers_and_ech_aead(bytes: &[u8]) -> (Vec<u16>, Option<u16>) {
    let handshake = if bytes[0] == 22 { &bytes[5..] } else { bytes };
    assert_eq!(handshake[0], 1, "a ClientHello");
    let body = &handshake[4..];
    let mut at = 34;
    at += 1 + usize::from(body[at]);
    let suites = be16(body, at);
    at += 2;
    let ciphers = body[at..at + suites]
        .chunks_exact(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
        .filter(|value| !grease(*value))
        .collect();
    at += suites;
    at += 1 + usize::from(body[at]);
    let end = at + 2 + be16(body, at);
    at += 2;
    let mut aead = None;
    while at + 4 <= end {
        let (id, len) = (be16(body, at), be16(body, at + 2));
        at += 4;
        if id == 0xfe0d {
            // ECHClientHello: type (outer = 0), then kdf_id, then aead_id.
            aead = Some(be16(body, at + 3) as u16);
        }
        at += len;
    }
    (ciphers, aead)
}
