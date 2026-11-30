use super::*;

#[test]
fn qa_wire_own_server_signing_and_opening_refuse_marked_payload() {
    let server = b"ELF fixture\0AEGIS_QA_CLIENT_WIRE_ONLY_V1\0";
    let error = sign_package(server, b"installer", "x86_64", "test", b"not-a-key").unwrap_err();
    assert_eq!(error.code, ErrorCode::PackageInvalid);
    let manifest = Manifest {
        build_number: None,
        signing_key_id: None,
        arch: "x86_64".into(),
        installer_sha256: sha256_hex(b"installer"),
        schema: SCHEMA.into(),
        server_sha256: sha256_hex(server),
        version: "test".into(),
        registry_format: REGISTRY_FORMAT.into(),
    };
    let body = serde_json::to_vec(&manifest).unwrap();
    let mut rest = Vec::new();
    rest.extend_from_slice(&(server.len() as u64).to_le_bytes());
    rest.extend_from_slice(server);
    rest.extend_from_slice(&9u64.to_le_bytes());
    rest.extend_from_slice(b"installer");
    let error = match open_framed(Framed {
        manifest_bytes: &body,
        signature: vec![0; 64],
        rest: &rest,
    }) {
        Ok(_) => panic!("QA wire payload accepted as own server"),
        Err(error) => error,
    };
    assert_eq!(error.code, ErrorCode::PackageInvalid);
}
