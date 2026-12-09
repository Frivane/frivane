//! A CA-backed outer server for the fleet's exact CA pin contract.
use rcgen::{CertificateParams, CertifiedKey, ExtendedKeyUsagePurpose, KeyPair};

pub(crate) fn outer(name: &str) -> (CertifiedKey, Vec<u8>) {
    let (ca, ca_key) = crate::test_fixture::signing_ca();
    let mut params = CertificateParams::new(vec![name.into()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key_pair = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key_pair, &ca, &ca_key).unwrap();
    (CertifiedKey { cert, key_pair }, ca.pem().into_bytes())
}
