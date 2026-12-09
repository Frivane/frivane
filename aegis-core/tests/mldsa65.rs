use aegis_core::mldsa65::{
    verify, Domain, Mldsa65KeyPair, SignaturePair, PRIVATE_KEY_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN,
};
use aws_lc_rs::encoding::AsRawBytes;
use aws_lc_rs::signature::{
    Ed25519KeyPair, KeyPair, PqdsaKeyPair, UnparsedPublicKey, ED25519, ML_DSA_44,
    ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING,
};

const MESSAGE: &[u8] = b"canonical facts without signatures";
const ED_DOMAIN: &[u8] = b"AEGIS-TEST-ED25519-V1\0";
const PQ_DOMAIN: &[u8] = b"AEGIS-TEST-MLDSA65-V1\0";

fn domain() -> Domain<'static> {
    Domain::new(PQ_DOMAIN).unwrap()
}

fn ed_domain() -> Domain<'static> {
    Domain::new(ED_DOMAIN).unwrap()
}

fn ed_key(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

fn ed_sign(key: &Ed25519KeyPair) -> Vec<u8> {
    key.sign(&[ED_DOMAIN, MESSAGE].concat()).as_ref().to_vec()
}

#[test]
fn exact_constants_and_fresh_independent_keys() {
    assert_eq!(PUBLIC_KEY_LEN, 1952);
    assert_eq!(SIGNATURE_LEN, 3309);
    assert_eq!(PRIVATE_KEY_LEN, 4032);
    let a = Mldsa65KeyPair::generate().unwrap();
    let b = Mldsa65KeyPair::generate().unwrap();
    assert_ne!(a.public_key().unwrap(), b.public_key().unwrap());
    assert_ne!(*a.private_key().unwrap(), *b.private_key().unwrap());
}

#[test]
fn nist_acvp_keygen_known_answer_and_raw_roundtrip() {
    let seed = include_bytes!("fixtures/mldsa65-nist/seed.bin");
    let pk = include_bytes!("fixtures/mldsa65-nist/pk.bin");
    let sk = include_bytes!("fixtures/mldsa65-nist/sk.bin");
    let reference = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).unwrap();
    assert_eq!(reference.public_key().as_ref(), pk);
    assert_eq!(reference.private_key().as_raw_bytes().unwrap().as_ref(), sk);
    let key = Mldsa65KeyPair::from_private_key(sk).unwrap();
    assert_eq!(&key.public_key().unwrap(), pk);
    assert_eq!(key.private_key().unwrap().as_slice(), sk);
    let signature = key.sign(domain(), MESSAGE).unwrap();
    verify(pk, domain(), MESSAGE, &signature).unwrap();
}

#[test]
fn generated_key_export_import_and_signature_roundtrip() {
    let key = Mldsa65KeyPair::generate().unwrap();
    let raw = key.private_key().unwrap();
    assert_eq!(raw.len(), PRIVATE_KEY_LEN);
    let restored = Mldsa65KeyPair::from_private_key(&raw).unwrap();
    assert_eq!(key.public_key().unwrap(), restored.public_key().unwrap());
    let sig = restored.sign(domain(), MESSAGE).unwrap();
    assert_eq!(sig.len(), SIGNATURE_LEN);
    verify(&key.public_key().unwrap(), domain(), MESSAGE, &sig).unwrap();
}

#[test]
fn byte_tampering_wrong_key_message_and_domain_fail() {
    let key = Mldsa65KeyPair::generate().unwrap();
    let pk = key.public_key().unwrap();
    let sig = key.sign(domain(), MESSAGE).unwrap();
    let mut bad = sig;
    bad[100] ^= 1;
    assert!(verify(&pk, domain(), MESSAGE, &bad).is_err());
    let mut bad_pk = pk;
    bad_pk[100] ^= 1;
    assert!(verify(&bad_pk, domain(), MESSAGE, &sig).is_err());
    assert!(verify(&pk, domain(), b"changed facts", &sig).is_err());
    let other = Domain::new(b"AEGIS-TEST-OTHER-V1\0").unwrap();
    assert!(verify(&pk, other, MESSAGE, &sig).is_err());
    let foreign = Mldsa65KeyPair::generate().unwrap();
    assert!(verify(&foreign.public_key().unwrap(), domain(), MESSAGE, &sig).is_err());
}

#[test]
fn truncation_extra_bytes_and_empty_inputs_fail() {
    let key = Mldsa65KeyPair::generate().unwrap();
    let pk = key.public_key().unwrap();
    let sig = key.sign(domain(), MESSAGE).unwrap();
    let sk = key.private_key().unwrap();
    for size in [0, PUBLIC_KEY_LEN - 1, PUBLIC_KEY_LEN + 1] {
        let mut bad = pk.to_vec();
        bad.resize(size, 0);
        assert!(verify(&bad, domain(), MESSAGE, &sig).is_err());
    }
    for size in [0, SIGNATURE_LEN - 1, SIGNATURE_LEN + 1] {
        let mut bad = sig.to_vec();
        bad.resize(size, 0);
        assert!(verify(&pk, domain(), MESSAGE, &bad).is_err());
    }
    for size in [0, 32, PRIVATE_KEY_LEN - 1, PRIVATE_KEY_LEN + 1] {
        let mut bad = zeroize::Zeroizing::new(sk.to_vec());
        bad.resize(size, 0);
        assert!(Mldsa65KeyPair::from_private_key(&bad).is_err());
    }
}

#[test]
fn parameter_sets_44_and_87_fail_even_with_valid_signatures() {
    for (signing, verifying) in [
        (&ML_DSA_44_SIGNING, &ML_DSA_44),
        (&ML_DSA_87_SIGNING, &ML_DSA_87),
    ] {
        let key = PqdsaKeyPair::generate(signing).unwrap();
        let bytes = [PQ_DOMAIN, MESSAGE].concat();
        let mut sig = vec![0; signing.signature_len()];
        key.sign(&bytes, &mut sig).unwrap();
        UnparsedPublicKey::new(verifying, key.public_key().as_ref())
            .verify(&bytes, &sig)
            .unwrap();
        let pk65 = Mldsa65KeyPair::generate().unwrap().public_key().unwrap();
        assert!(verify(key.public_key().as_ref(), domain(), MESSAGE, &sig).is_err());
        let sig65 = Mldsa65KeyPair::generate()
            .unwrap()
            .sign(domain(), MESSAGE)
            .unwrap();
        assert!(verify(key.public_key().as_ref(), domain(), MESSAGE, &sig65).is_err());
        assert!(verify(&pk65, domain(), MESSAGE, &sig).is_err());
        let raw = key.private_key().as_raw_bytes().unwrap();
        assert!(Mldsa65KeyPair::from_private_key(raw.as_ref()).is_err());
    }
}

#[test]
fn domains_are_nonempty_and_nul_terminated_without_embedded_nuls() {
    for bad in [b"".as_slice(), b"\0", b"unterminated", b"a\0b\0"] {
        assert!(Domain::new(bad).is_err());
    }
    assert!(Domain::new(PQ_DOMAIN).is_ok());
    // Reject the ambiguous split domain="a", message="bc" versus "ab", "c".
    assert!(Domain::new(b"a").is_err());
    assert!(Domain::new(b"ab").is_err());
}

#[test]
fn pair_requires_both_present_and_exact_lengths() {
    let ed = ed_key(1);
    let pq = Mldsa65KeyPair::generate().unwrap();
    let es = ed_sign(&ed);
    let ps = pq.sign(domain(), MESSAGE).unwrap();
    assert!(SignaturePair::new(None, None).is_err());
    assert!(SignaturePair::new(Some(&es), None).is_err());
    assert!(SignaturePair::new(None, Some(&ps)).is_err());
    for size in [0, 63, 65] {
        let mut bad = es.clone();
        bad.resize(size, 0);
        assert!(SignaturePair::new(Some(&bad), Some(&ps)).is_err());
    }
    for size in [0, SIGNATURE_LEN - 1, SIGNATURE_LEN + 1] {
        let mut bad = ps.to_vec();
        bad.resize(size, 0);
        assert!(SignaturePair::new(Some(&es), Some(&bad)).is_err());
    }
    assert!(SignaturePair::new(Some(&ps), Some(&es)).is_err());
    let pair = SignaturePair::new(Some(&es), Some(&ps)).unwrap();
    pair.verify(
        ed.public_key().as_ref(),
        &pq.public_key().unwrap(),
        ed_domain(),
        domain(),
        MESSAGE,
    )
    .unwrap();
}

#[test]
fn pair_rejects_each_tampered_signature_and_one_key_rotation() {
    let ed = ed_key(2);
    let other_ed = ed_key(3);
    let pq = Mldsa65KeyPair::generate().unwrap();
    let other_pq = Mldsa65KeyPair::generate().unwrap();
    let es = ed_sign(&ed);
    let ps = pq.sign(domain(), MESSAGE).unwrap();
    let pk = pq.public_key().unwrap();
    let mut bad_ed = es.clone();
    bad_ed[0] ^= 1;
    let mut bad_pq = ps;
    bad_pq[0] ^= 1;
    for (e, p) in [
        (&bad_ed[..], &ps[..]),
        (&es[..], &bad_pq[..]),
        (&bad_ed, &bad_pq),
    ] {
        let pair = SignaturePair::new(Some(e), Some(p)).unwrap();
        assert!(pair
            .verify(
                ed.public_key().as_ref(),
                &pk,
                ed_domain(),
                domain(),
                MESSAGE
            )
            .is_err());
    }
    let pair = SignaturePair::new(Some(&es), Some(&ps)).unwrap();
    assert!(pair
        .verify(
            other_ed.public_key().as_ref(),
            &pk,
            ed_domain(),
            domain(),
            MESSAGE
        )
        .is_err());
    assert!(pair
        .verify(
            ed.public_key().as_ref(),
            &other_pq.public_key().unwrap(),
            ed_domain(),
            domain(),
            MESSAGE
        )
        .is_err());
    for size in [0, 31, 33] {
        assert!(pair
            .verify(&vec![0; size], &pk, ed_domain(), domain(), MESSAGE)
            .is_err());
    }
    // Substituting a valid signature from another key fails too.
    let foreign_ed = ed_sign(&other_ed);
    let foreign_pq = other_pq.sign(domain(), MESSAGE).unwrap();
    for (e, p) in [(&foreign_ed[..], &ps[..]), (&es[..], &foreign_pq[..])] {
        let mixed = SignaturePair::new(Some(e), Some(p)).unwrap();
        assert!(mixed
            .verify(
                ed.public_key().as_ref(),
                &pk,
                ed_domain(),
                domain(),
                MESSAGE
            )
            .is_err());
    }
}

#[test]
fn pair_binds_both_domains_and_same_message() {
    let ed = ed_key(4);
    let pq = Mldsa65KeyPair::generate().unwrap();
    let es = ed_sign(&ed);
    let ps = pq.sign(domain(), MESSAGE).unwrap();
    let pk = pq.public_key().unwrap();
    let pair = SignaturePair::new(Some(&es), Some(&ps)).unwrap();
    assert!(pair
        .verify(
            ed.public_key().as_ref(),
            &pk,
            ed_domain(),
            domain(),
            b"other"
        )
        .is_err());
    assert!(pair
        .verify(ed.public_key().as_ref(), &pk, domain(), domain(), MESSAGE)
        .is_err());
    assert!(pair
        .verify(
            ed.public_key().as_ref(),
            &pk,
            ed_domain(),
            ed_domain(),
            MESSAGE
        )
        .is_err());
    // Each half verifies alone, yet a pair covering different facts must fail.
    let other = pq.sign(domain(), b"other").unwrap();
    verify(&pk, domain(), b"other", &other).unwrap();
    UnparsedPublicKey::new(&ED25519, ed.public_key().as_ref())
        .verify(&[ED_DOMAIN, MESSAGE].concat(), &es)
        .unwrap();
    let mixed = SignaturePair::new(Some(&es), Some(&other)).unwrap();
    assert!(mixed
        .verify(
            ed.public_key().as_ref(),
            &pk,
            ed_domain(),
            domain(),
            MESSAGE
        )
        .is_err());
}
