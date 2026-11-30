use super::flight2::*;
use super::*;
use crate::config::*;
use crate::conn::*;
use crate::extension::*;
use crate::handshake::*;
use crate::record_layer::record_layer_header::*;
use crate::*;
use shared::error::Error;

use log::debug;
use std::fmt;

#[derive(Debug, PartialEq)]
pub(crate) struct Flight0;

impl fmt::Display for Flight0 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Flight 0")
    }
}

impl Flight for Flight0 {
    fn parse(
        &self,
        //_tx: &mut mpsc::Sender<mpsc::Sender<()>>,
        state: &mut State,
        cache: &HandshakeCache,
        cfg: &HandshakeConfig,
    ) -> Result<Box<dyn Flight>, (Option<Alert>, Option<Error>)> {
        let (seq, msgs) = match cache.full_pull_map(
            0,
            &[HandshakeCachePullRule {
                typ: HandshakeType::ClientHello,
                epoch: cfg.initial_epoch,
                is_client: true,
                optional: false,
            }],
        ) {
            Ok((seq, msgs)) => (seq, msgs),
            Err(_) => return Err((None, None)),
        };

        state.handshake_recv_sequence = seq;

        if let Some(message) = msgs.get(&HandshakeType::ClientHello) {
            // Validate type
            let client_hello = match message {
                HandshakeMessage::ClientHello(client_hello) => client_hello,
                _ => {
                    return Err((
                        Some(Alert {
                            alert_level: AlertLevel::Fatal,
                            alert_description: AlertDescription::InternalError,
                        }),
                        None,
                    ));
                }
            };

            if client_hello.version != PROTOCOL_VERSION1_2 {
                return Err((
                    Some(Alert {
                        alert_level: AlertLevel::Fatal,
                        alert_description: AlertDescription::ProtocolVersion,
                    }),
                    Some(Error::ErrUnsupportedProtocolVersion),
                ));
            }

            state.remote_random = client_hello.random.clone();

            if let Ok(id) =
                find_matching_cipher_suite(&client_hello.cipher_suites, &cfg.local_cipher_suites)
            {
                if let Ok(cipher_suite) = cipher_suite_for_id(id) {
                    debug!(
                        "[handshake:{}] use cipher suite: {}",
                        srv_cli_str(state.is_client),
                        cipher_suite.to_string()
                    );
                    state.cipher_suite = Some(cipher_suite);
                }
            } else {
                return Err((
                    Some(Alert {
                        alert_level: AlertLevel::Fatal,
                        alert_description: AlertDescription::InsufficientSecurity,
                    }),
                    Some(Error::ErrCipherSuiteNoIntersection),
                ));
            }

            for extension in &client_hello.extensions {
                match extension {
                    Extension::SupportedEllipticCurves(e) => {
                        let Some(curve) = e
                            .elliptic_curves
                            .iter()
                            .find(|curve| cfg.local_named_curves.contains(curve))
                        else {
                            return Err((
                                Some(Alert {
                                    alert_level: AlertLevel::Fatal,
                                    alert_description: AlertDescription::InsufficientSecurity,
                                }),
                                Some(Error::ErrNoSupportedEllipticCurves),
                            ));
                        };
                        state.named_curve = *curve;
                    }
                    Extension::UseSrtp(e) => {
                        if let Ok(profile) = find_matching_srtp_profile(
                            &e.protection_profiles,
                            &cfg.local_srtp_protection_profiles,
                        ) {
                            state.srtp_protection_profile = profile;
                        } else {
                            return Err((
                                Some(Alert {
                                    alert_level: AlertLevel::Fatal,
                                    alert_description: AlertDescription::InsufficientSecurity,
                                }),
                                Some(Error::ErrServerNoMatchingSrtpProfile),
                            ));
                        }
                    }
                    Extension::UseExtendedMasterSecret(_)
                        if cfg.extended_master_secret != ExtendedMasterSecretType::Disable =>
                    {
                        state.extended_master_secret = true;
                    }
                    Extension::ServerName(e) => {
                        state.server_name.clone_from(&e.server_name); // remote server name
                    }
                    Extension::Opaque {
                        extension_type: 0x000a,
                        data,
                    } if !super::chrome_client_hello::apply_supported_groups(
                        data,
                        &cfg.local_named_curves,
                        state,
                    ) =>
                    {
                        return Err((
                            Some(Alert {
                                alert_level: AlertLevel::Fatal,
                                alert_description: AlertDescription::InsufficientSecurity,
                            }),
                            Some(Error::ErrNoSupportedEllipticCurves),
                        ));
                    }
                    _ => {}
                }
            }

            if cfg.extended_master_secret == ExtendedMasterSecretType::Require
                && !state.extended_master_secret
            {
                return Err((
                    Some(Alert {
                        alert_level: AlertLevel::Fatal,
                        alert_description: AlertDescription::InsufficientSecurity,
                    }),
                    Some(Error::ErrServerRequiredButNoClientEms),
                ));
            }

            if state.local_keypair.is_none() {
                state.local_keypair = match state
                    .named_curve
                    .generate_keypair_with_crypto(cfg.provider().crypto())
                {
                    Ok(local_keypar) => Some(local_keypar),
                    Err(err) => {
                        return Err((
                            Some(Alert {
                                alert_level: AlertLevel::Fatal,
                                alert_description: AlertDescription::IllegalParameter,
                            }),
                            Some(err),
                        ));
                    }
                };
            }

            Ok(Box::new(Flight2 {}))
        } else {
            Err((
                Some(Alert {
                    alert_level: AlertLevel::Fatal,
                    alert_description: AlertDescription::InternalError,
                }),
                None,
            ))
        }
    }

    fn generate(
        &self,
        state: &mut State,
        _cache: &HandshakeCache,
        cfg: &HandshakeConfig,
    ) -> Result<Vec<Packet>, (Option<Alert>, Option<Error>)> {
        // Initialize
        state.cookie = vec![0; COOKIE_LENGTH];
        if let Err(error) = cfg.provider().random().fill(state.cookie.as_mut_slice()) {
            return Err((None, Some(Error::Crypto(error.to_string()))));
        }

        state.local_epoch = 0;
        state.remote_epoch = 0;

        state.named_curve = DEFAULT_NAMED_CURVE;
        if cfg.local_psk_callback.is_none() {
            state.named_curve = cfg.local_named_curves[0];
        }
        if let Err(error) = state.local_random.populate(cfg.provider().random()) {
            return Err((None, Some(error)));
        }

        Ok(vec![])
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::curve::named_curve::NamedCurve;
    use std::sync::Arc;

    #[test]
    fn test_flight0_chrome_srtp_profiles() {
        use crate::extension::extension_use_srtp::SrtpProtectionProfile::*;

        let provider = ::crypto::default_provider().expect("crypto provider");
        for (local, expected) in [
            (
                vec![Srtp_Aes128_Cm_Hmac_Sha1_80],
                Some(Srtp_Aes128_Cm_Hmac_Sha1_80),
            ),
            (vec![Srtp_Aead_Aes_256_Gcm], Some(Srtp_Aead_Aes_256_Gcm)),
            (vec![Srtp_Aead_Aes_128_Gcm], Some(Srtp_Aead_Aes_128_Gcm)),
            (
                vec![
                    Srtp_Aead_Aes_128_Gcm,
                    Srtp_Aead_Aes_256_Gcm,
                    Srtp_Aes128_Cm_Hmac_Sha1_80,
                ],
                Some(Srtp_Aes128_Cm_Hmac_Sha1_80),
            ),
            (vec![], None),
            (vec![Srtp_Aes128_Cm_Hmac_Sha1_32], None),
        ] {
            let cfg = ConfigBuilder::default()
                .with_crypto_provider(Arc::clone(&provider))
                .with_srtp_protection_profiles(local)
                .build(true, None)
                .expect("config");
            let mut state = State::new(Arc::clone(&provider), false);
            let mut cache = HandshakeCache::new();
            Flight0
                .generate(&mut state, &cache, &cfg)
                .expect("flight 0");
            let hello = super::super::chrome_client_hello::chrome_client_hello(&state, &cfg)
                .expect("client hello");
            let mut raw = vec![];
            Handshake::new(HandshakeMessage::ClientHello(hello))
                .marshal(&mut raw)
                .expect("marshal");
            cache.push(raw, cfg.initial_epoch, 0, HandshakeType::ClientHello, true);
            let result = Flight0.parse(&mut state, &cache, &cfg);
            if let Some(profile) = expected {
                assert_eq!(result.expect("common SRTP profile").to_string(), "Flight 2");
                assert_eq!(state.srtp_protection_profile, profile);
            } else {
                let (alert, error) = result.expect_err("no common SRTP profile");
                assert_eq!(error, Some(Error::ErrServerNoMatchingSrtpProfile));
                assert_eq!(
                    alert,
                    Some(Alert {
                        alert_level: AlertLevel::Fatal,
                        alert_description: AlertDescription::InsufficientSecurity,
                    })
                );
                assert!(state.local_keypair.is_none());
            }
        }
    }

    #[test]
    fn test_flight0_supported_groups_no_intersection() {
        let provider = ::crypto::default_provider().expect("crypto provider");
        let mut cfg = ConfigBuilder::default()
            .with_crypto_provider(Arc::clone(&provider))
            .build(true, None)
            .expect("config");
        cfg.local_named_curves = vec![NamedCurve::P256];
        for groups in [&[0, 2, 0, 0x1d][..], &[0, 2, 0x11, 0xec]] {
            let mut state = State::new(Arc::clone(&provider), false);
            let mut cache = HandshakeCache::new();
            Flight0
                .generate(&mut state, &cache, &cfg)
                .expect("flight 0");
            let mut hello = super::super::chrome_client_hello::chrome_client_hello(&state, &cfg)
                .expect("client hello");
            hello.extensions = vec![Extension::Opaque {
                extension_type: 0x000a,
                data: groups.to_vec(),
            }];
            let mut raw = vec![];
            Handshake::new(HandshakeMessage::ClientHello(hello))
                .marshal(&mut raw)
                .expect("marshal");
            cache.push(raw, cfg.initial_epoch, 0, HandshakeType::ClientHello, true);
            let (alert, error) = Flight0
                .parse(&mut state, &cache, &cfg)
                .expect_err("disjoint supported_groups must stop flight 0");
            assert_eq!(
                alert,
                Some(Alert {
                    alert_level: AlertLevel::Fatal,
                    alert_description: AlertDescription::InsufficientSecurity,
                })
            );
            assert_eq!(error, Some(Error::ErrNoSupportedEllipticCurves));
            assert!(state.local_keypair.is_none());
        }
    }
}
