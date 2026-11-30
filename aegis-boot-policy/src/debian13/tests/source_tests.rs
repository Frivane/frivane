use super::*;

#[test]
fn synthetic_text_set_binds_all_fields_and_bytes_without_vendor_bodies() {
    let bytes = b"# synthetic unit source\n".to_vec();
    let pin = SourcePin {
        package: "unit-package".into(),
        path: "/unit/source".into(),
        sha256: digest(&bytes),
        size: bytes.len() as u64,
        mode: 0o644,
    };
    let fact = SourceFact {
        path: pin.path.clone(),
        package: pin.package.clone(),
        regular: true,
        uid: 0,
        gid: 0,
        mode: pin.mode,
        links: 1,
        stable: true,
        bytes,
    };
    verify_pins(std::slice::from_ref(&pin), std::slice::from_ref(&fact)).unwrap();
    for field in 0..10 {
        let mut changed = fact.clone();
        match field {
            0 => changed.path.push('x'),
            1 => changed.package.push('x'),
            2 => changed.uid = 1,
            3 => changed.gid = 1,
            4 => changed.mode ^= 2,
            5 => changed.links = 2,
            6 => changed.stable = false,
            7 => changed.regular = false,
            8 => changed.bytes[0] ^= 1,
            _ => changed.bytes.push(0),
        }
        assert!(
            verify_pins(std::slice::from_ref(&pin), &[changed]).is_err(),
            "field {field}"
        );
    }
    assert!(verify_pins(std::slice::from_ref(&pin), &[]).is_err());
    assert!(verify_pins(&[pin], &[fact.clone(), fact]).is_err());
}
