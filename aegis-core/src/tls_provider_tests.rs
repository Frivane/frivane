use super::*;
use rustls::NamedGroup;

fn groups(provider: &CryptoProvider) -> Vec<NamedGroup> {
    provider
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect()
}

fn ids(algorithms: &[Algorithm]) -> Vec<(Vec<u8>, Vec<u8>)> {
    algorithms
        .iter()
        .map(|alg| {
            (
                alg.public_key_alg_id().as_ref().to_vec(),
                alg.signature_alg_id().as_ref().to_vec(),
            )
        })
        .collect()
}

#[test]
fn relay_offers_hybrid_ml_kem_first_then_chrome_classical_groups() {
    let relay = relay();
    assert_eq!(
        groups(&relay),
        [
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ]
    );
    let ring = rustls::crypto::ring::default_provider();
    assert_eq!(
        relay
            .cipher_suites
            .iter()
            .map(|suite| suite.suite())
            .collect::<Vec<_>>(),
        ring.cipher_suites
            .iter()
            .map(|suite| suite.suite())
            .collect::<Vec<_>>(),
        "the relay's cipher suite set and order are unchanged"
    );
}

#[test]
fn inner_keeps_its_suites_and_adds_hybrid_ml_kem_before_x25519() {
    let inner = inner();
    assert_eq!(
        inner
            .cipher_suites
            .iter()
            .map(|suite| suite.suite())
            .collect::<Vec<_>>(),
        [
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
        ]
    );
    assert_eq!(
        groups(&inner),
        [NamedGroup::X25519MLKEM768, NamedGroup::X25519]
    );
}

/// Certificate acceptance and the advertised signature_algorithms stay the
/// ring set: same algorithms, same scheme order, no P-521 and no ML-DSA.
#[test]
fn signature_verification_keeps_the_classical_ring_set() {
    let ring = rustls::crypto::ring::default_provider().signature_verification_algorithms;
    for provider in [relay(), inner()] {
        let ours = provider.signature_verification_algorithms;
        assert_eq!(ids(ours.all), ids(ring.all));
        assert_eq!(
            ours.mapping
                .iter()
                .map(|(scheme, algs)| (*scheme, ids(algs)))
                .collect::<Vec<_>>(),
            ring.mapping
                .iter()
                .map(|(scheme, algs)| (*scheme, ids(algs)))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            ours.supported_schemes(),
            ring.supported_schemes(),
            "signature_algorithms on the wire"
        );
        assert!(!ours.supported_schemes().iter().any(|scheme| matches!(
            scheme,
            SignatureScheme::ECDSA_NISTP521_SHA512
                | SignatureScheme::ML_DSA_44
                | SignatureScheme::ML_DSA_65
                | SignatureScheme::ML_DSA_87
        )));
        // Every algorithm is aws-lc-rs's, not ring's.
        let aws = aws_lc_rs::default_provider().signature_verification_algorithms;
        for alg in ours.all {
            assert!(aws
                .all
                .iter()
                .any(|candidate| std::ptr::addr_eq(*candidate, *alg)));
        }
    }
}

/// Installing either process default does not change these providers.
#[test]
fn providers_do_not_read_the_process_default() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    assert_eq!(groups(&relay())[0], NamedGroup::X25519MLKEM768);
    assert_eq!(groups(&inner())[0], NamedGroup::X25519MLKEM768);
    assert!(Arc::ptr_eq(&relay(), &relay()));
    assert!(Arc::ptr_eq(&inner(), &inner()));
}

/// No identifier pair, or two candidates with the same pair, keeps ring's own
/// algorithm for that entry instead of stopping the process.
#[test]
fn an_ambiguous_or_missing_equivalent_keeps_the_ring_algorithm() {
    let ring = rustls::crypto::ring::default_provider().signature_verification_algorithms;
    let aws = aws_lc_rs::default_provider().signature_verification_algorithms;
    for classic in ring.all {
        let unique = unique_equivalent(*classic, aws.all).expect("one aws-lc-rs equivalent");
        assert!(!std::ptr::addr_eq(unique, *classic));
        assert!(std::ptr::addr_eq(
            equivalent_or_classic(*classic, aws.all),
            unique
        ));
        for degenerate in [&[][..], &[unique, unique][..]] {
            assert!(unique_equivalent(*classic, degenerate).is_none());
            assert!(std::ptr::addr_eq(
                equivalent_or_classic(*classic, degenerate),
                *classic
            ));
        }
    }
}
