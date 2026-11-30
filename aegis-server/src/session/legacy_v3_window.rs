//! Process-wide memory of legacy v3 session nonces.
//!
//! One window lives for the life of the process. Every keyring built while
//! that process is alive shares it, so replacing the keyring on a settings
//! reload does not forget nonces. The map key is the SHA-256 of the credential
//! bytes, not the public id and not the credential. The id `"current"` is
//! reused when the operator rotates the primary credential; the bytes that
//! move to a legacy id keep the nonce memory they already had.
//!
//! A repeated nonce returns [`aegis_core::AegisError::Auth`], the same error a
//! decrypted frame with a bad session tag already returns. The text does not
//! say that the frame was repeated. The target is not opened: callers connect
//! only after this function returns `Ok`.
//!
//! The window holds at most [`PROPOSED_KEYS`] credentials and
//! [`PROPOSED_NONCES_PER_KEY`] nonces for each, and forgets a nonce
//! [`PROPOSED_RETAIN`] after it was first admitted. A newer nonce is admitted
//! by evicting the oldest. A credential that has gone longest without a new
//! nonce is the one evicted when a ninth credential appears. After eviction,
//! after retention, or after the process exits, the same frame can be accepted
//! again.

use std::sync::{Arc, OnceLock};
use std::time::Instant;

use aegis_core::tunnel::legacy_v3_replay::{
    Bounds, Window, PROPOSED_KEYS, PROPOSED_NONCES_PER_KEY, PROPOSED_RETAIN,
};
use aegis_core::tunnel::{open_tunnel_request_with_nonce, TunnelRequestKind};
use aegis_core::AegisError;
use sha2::{Digest, Sha256};

pub(crate) type SharedWindow = Arc<Window>;

pub(super) fn installed_bounds() -> Bounds {
    Bounds {
        max_keys: PROPOSED_KEYS,
        max_nonces_per_key: PROPOSED_NONCES_PER_KEY,
        retain: PROPOSED_RETAIN,
    }
}

pub(crate) fn process_window() -> SharedWindow {
    static WINDOW: OnceLock<SharedWindow> = OnceLock::new();
    WINDOW
        .get_or_init(|| {
            Arc::new(
                Window::try_new(installed_bounds())
                    .expect("installed legacy v3 replay bounds are within the hard maximum"),
            )
        })
        .clone()
}

/// Nonce memory for a keyring built in a test, not the process window.
///
/// A repeated frame on that keyring is still refused. Other tests keep their
/// own bounds, so filling one window cannot evict another test's nonce.
#[cfg(test)]
pub(crate) fn isolated_window() -> SharedWindow {
    Arc::new(
        Window::try_new(installed_bounds())
            .expect("installed legacy v3 replay bounds are within the hard maximum"),
    )
}

pub(super) fn credential_label(secret: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(secret);
    let mut label = [0u8; 32];
    label.copy_from_slice(&digest);
    label
}

/// A successful open carries the matching key, which holds the credential.
/// Debug names the type and nothing else.
impl std::fmt::Debug for super::AuthenticatedTunnelRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let _ = self.kind;
        f.write_str("AuthenticatedTunnelRequest([redacted])")
    }
}

impl super::TunnelAuthKeyring {
    /// Admit a fresh nonce, or refuse a repeat, before the caller opens a target.
    ///
    /// `allow_datagram` is false for raw TLS, WebSocket and MASQUE. A datagram
    /// frame on those paths is rejected before it occupies a nonce slot, so the
    /// gRPC datagram path can still admit it once.
    pub(super) fn open_authenticated(
        &self,
        frame: &[u8],
        now_unix_secs: u64,
        allow_datagram: bool,
    ) -> aegis_core::Result<super::AuthenticatedTunnelRequest> {
        let mut primary_error = None;
        for key in self.keys.iter() {
            if !key.is_active_at(now_unix_secs) {
                continue;
            }
            match open_tunnel_request_with_nonce(frame, key.secret()) {
                Ok((opened, nonce)) => {
                    if !allow_datagram && opened.kind != TunnelRequestKind::Stream {
                        return Err(AegisError::RelayCodec(
                            "bad tunnel request version/kind".into(),
                        ));
                    }
                    if self
                        .replay
                        .admit(&credential_label(key.secret()), &nonce, Instant::now())
                        .is_err()
                    {
                        return Err(AegisError::Auth);
                    }
                    return Ok(super::AuthenticatedTunnelRequest {
                        request: opened.request,
                        kind: opened.kind,
                        key: key.clone(),
                    });
                }
                Err(error) if !key.legacy => primary_error = Some(error),
                Err(_) => {}
            }
        }
        Err(primary_error.unwrap_or(AegisError::Auth))
    }

    #[cfg(test)]
    fn with_replay(mut self, replay: SharedWindow) -> Self {
        self.replay = replay;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{LegacyAuthTokenConfig, ServerConfig};
    use crate::session::TunnelAuthKeyring;
    use aegis_core::tunnel::legacy_v3_replay::{
        AdmitError, Bounds, PROPOSED_KEYS, PROPOSED_NONCES_PER_KEY, PROPOSED_RETAIN,
    };
    use aegis_core::tunnel::{
        seal_tunnel_datagram_request, seal_tunnel_request, TunnelRequest, TunnelRequestKind,
    };
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::{Duration, Instant};

    const SECRET: &str = "7f0bfd1d31eade038cc6d5581467707af913a1a43e16d7cad86894b3e2a9721e";
    const LEGACY: &str = "3c1fadb246cc88b5fa39a5392cadbc14390abbab8bafa1d7a507777d880a84d3";
    const ROTATED: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn request() -> TunnelRequest {
        TunnelRequest {
            host: "replay.example".into(),
            port: 443,
        }
    }

    fn config(token: &str, legacy: Option<(&str, &str, u64)>) -> ServerConfig {
        ServerConfig {
            research: None,
            listen: "127.0.0.1:8443".into(),
            cert: "cert.pem".into(),
            key: "key.pem".into(),
            auth_token: token.into(),
            legacy_auth_tokens: legacy
                .map(|(id, secret, not_after)| {
                    vec![LegacyAuthTokenConfig {
                        id: id.into(),
                        auth_token: secret.into(),
                        not_after_unix_secs: not_after,
                    }]
                })
                .unwrap_or_default(),
            process_alias: None,
            logging: Default::default(),
            fallback: "close".into(),
            limits: Default::default(),
            rate_limit: Default::default(),
            target_policy: Default::default(),
            transport: Default::default(),
            bundle_endpoint: Default::default(),
        }
    }

    fn private_window(keys: usize, nonces: usize) -> SharedWindow {
        Arc::new(
            Window::try_new(Bounds {
                max_keys: keys,
                max_nonces_per_key: nonces,
                retain: Duration::from_secs(600),
            })
            .unwrap(),
        )
    }

    fn keyring_with(token: &str, window: SharedWindow) -> TunnelAuthKeyring {
        TunnelAuthKeyring::from_config(&config(token, None))
            .unwrap()
            .with_replay(window)
    }

    fn nonce_at(index: u16) -> [u8; 16] {
        let mut nonce = [0u8; 16];
        nonce[..2].copy_from_slice(&index.to_be_bytes());
        nonce
    }

    #[test]
    fn installed_bounds_name_the_eviction_boundary() {
        let bounds = installed_bounds();
        assert_eq!(bounds.max_keys, 8);
        assert_eq!(bounds.max_nonces_per_key, 1024);
        assert_eq!(bounds.retain, Duration::from_secs(15 * 60));
        assert_eq!(PROPOSED_KEYS, 8);
        assert_eq!(PROPOSED_NONCES_PER_KEY, 1024);
        assert_eq!(PROPOSED_RETAIN, Duration::from_secs(15 * 60));
    }

    #[test]
    fn reloading_the_keyring_keeps_the_same_process_window() {
        let first = TunnelAuthKeyring::from_config(&config(SECRET, None)).unwrap();
        let second = TunnelAuthKeyring::from_config(&config(ROTATED, None)).unwrap();
        assert!(Arc::ptr_eq(&first.replay, &second.replay));
        assert!(Arc::ptr_eq(&first.replay, &process_window()));
    }

    #[test]
    fn a_repeat_is_auth_failed_and_a_fresh_client_frame_is_not() {
        let keyring = keyring_with(SECRET, private_window(2, 8));
        let frame = seal_tunnel_request(&request(), SECRET.as_bytes()).unwrap();
        let opened = keyring.open_request_at(&frame, 1).unwrap();
        assert_eq!(opened.request, request());
        let opened_debug = format!("{opened:?}");
        assert_eq!(opened_debug, "AuthenticatedTunnelRequest([redacted])");
        assert!(!opened_debug.contains(SECRET));
        assert!(!opened_debug.contains("replay.example"));
        let repeated = keyring.open_request_at(&frame, 1).unwrap_err();
        assert!(matches!(repeated, AegisError::Auth));
        assert_eq!(repeated.to_string(), "auth failed");
        let rendered = format!("{repeated} {repeated:?}");
        assert!(!rendered.contains(SECRET));
        assert!(!rendered.contains("replay.example"));
        assert!(!rendered.to_ascii_lowercase().contains("replay"));
        assert!(!rendered.contains("already"));
        let fresh = seal_tunnel_request(&request(), SECRET.as_bytes()).unwrap();
        assert!(keyring.open_request_at(&fresh, 1).is_ok());
    }

    #[test]
    fn stream_paths_do_not_consume_a_datagram_nonce() {
        let keyring = keyring_with(SECRET, private_window(2, 4));
        let frame = seal_tunnel_datagram_request(&request(), SECRET.as_bytes()).unwrap();
        assert!(matches!(
            keyring.open_request_at(&frame, 1).unwrap_err(),
            AegisError::RelayCodec(_)
        ));
        let opened = keyring.open_request_any(&frame).unwrap();
        assert_eq!(opened.kind, TunnelRequestKind::Datagram);
        assert!(matches!(
            keyring.open_request_any(&frame).unwrap_err(),
            AegisError::Auth
        ));
        let fresh = seal_tunnel_datagram_request(&request(), SECRET.as_bytes()).unwrap();
        assert!(keyring.open_request_any(&fresh).is_ok());
    }

    #[test]
    fn a_stream_repeat_is_refused_on_the_any_path_too() {
        let keyring = keyring_with(SECRET, private_window(2, 4));
        let frame = seal_tunnel_request(&request(), SECRET.as_bytes()).unwrap();
        assert!(keyring.open_request_any(&frame).is_ok());
        assert!(matches!(
            keyring.open_request(&frame).unwrap_err(),
            AegisError::Auth
        ));
    }

    #[test]
    fn rotation_and_a_second_keyring_keep_the_nonce() {
        let window = private_window(4, 8);
        let before = TunnelAuthKeyring::from_config(&config(SECRET, None))
            .unwrap()
            .with_replay(Arc::clone(&window));
        let frame = seal_tunnel_request(&request(), SECRET.as_bytes()).unwrap();
        assert!(before.open_request_at(&frame, 50).is_ok());
        let after =
            TunnelAuthKeyring::from_config(&config(ROTATED, Some(("previous", SECRET, 10_000))))
                .unwrap()
                .with_replay(window);
        assert!(matches!(
            after.open_request_at(&frame, 50).unwrap_err(),
            AegisError::Auth
        ));
        let again = seal_tunnel_request(&request(), SECRET.as_bytes()).unwrap();
        let opened = after.open_request_at(&again, 50).unwrap();
        assert!(opened.key.legacy);
        assert_eq!(&*opened.key.id, "previous");
        assert!(after
            .open_request_at(
                &seal_tunnel_request(&request(), ROTATED.as_bytes()).unwrap(),
                50
            )
            .is_ok());
    }

    #[test]
    fn a_full_window_still_admits_a_new_client_nonce_and_forgets_the_oldest() {
        let bounds = installed_bounds();
        let window = Arc::new(Window::try_new(bounds).unwrap());
        let keyring = keyring_with(SECRET, Arc::clone(&window));
        let label = credential_label(SECRET.as_bytes());
        let now = Instant::now();
        for index in 0..1024u16 {
            window.admit(&label, &nonce_at(index), now).unwrap();
        }
        assert!(matches!(
            window.admit(&label, &nonce_at(0), now),
            Err(AdmitError::Replay)
        ));
        let fresh = seal_tunnel_request(&request(), SECRET.as_bytes()).unwrap();
        assert!(keyring.open_request_at(&fresh, 1).is_ok());
        assert!(window.admit(&label, &nonce_at(0), now).is_ok());
        assert!(matches!(
            keyring.open_request_at(&fresh, 1).unwrap_err(),
            AegisError::Auth
        ));
    }

    #[test]
    fn eight_parallel_copies_have_one_winner() {
        let keyring = keyring_with(SECRET, private_window(2, 8));
        let frame = seal_tunnel_request(&request(), SECRET.as_bytes()).unwrap();
        let barrier = Arc::new(Barrier::new(8));
        let joins: Vec<_> = (0..8)
            .map(|_| {
                let keyring = keyring.clone();
                let frame = frame.clone();
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    keyring.open_request_at(&frame, 1).is_ok()
                })
            })
            .collect();
        let wins = joins
            .into_iter()
            .map(|join| join.join().expect("replay copy"))
            .filter(|won| *won)
            .count();
        assert_eq!(wins, 1);
        assert!(matches!(
            keyring.open_request_at(&frame, 1).unwrap_err(),
            AegisError::Auth
        ));
    }

    #[test]
    fn a_wrong_secret_does_not_block_the_real_frame() {
        let keyring = keyring_with(SECRET, private_window(1, 1));
        let frame = seal_tunnel_request(&request(), SECRET.as_bytes()).unwrap();
        let wrong = seal_tunnel_request(&request(), LEGACY.as_bytes()).unwrap();
        assert!(keyring.open_request_at(&wrong, 1).is_err());
        assert!(keyring.open_request_at(&frame, 1).is_ok());
        assert!(matches!(
            keyring.open_request_at(&frame, 1).unwrap_err(),
            AegisError::Auth
        ));
    }
}
