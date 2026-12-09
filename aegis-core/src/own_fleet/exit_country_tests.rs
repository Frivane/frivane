//! Signed country metadata contracts; no IP geolocation or system I/O.
use super::tests::{manifest, signed, trust};
use super::{Error, Manifest, SignedManifest};
use serde_json::{json, Value};

fn country_body() -> Manifest {
    let mut value = serde_json::to_value(super::integration_tests::combined()).unwrap();
    value["servers"][1]["exit_country"] = json!("ES");
    value["home_exits"][0]["exit_country"] = json!("FR");
    serde_json::from_value(value).unwrap()
}

#[test]
fn signed_exit_countries_roundtrip_for_both_exit_roles() {
    let body = country_body();
    let bytes = signed(body.clone());
    let fleet = trust().verify(&bytes, 100, None).unwrap();
    assert_eq!(
        serde_json::to_value(&fleet.servers()[1]).unwrap()["exit_country"],
        "ES"
    );
    assert_eq!(
        serde_json::to_value(&fleet.home_exits()[0]).unwrap()["exit_country"],
        "FR"
    );
    assert_eq!(
        serde_json::to_vec(&serde_json::from_slice::<SignedManifest>(&bytes).unwrap()).unwrap(),
        bytes
    );
}

#[test]
fn replacing_or_removing_either_exit_country_requires_a_new_signature() {
    let original = signed(country_body());
    for pointer in ["/manifest/servers/1", "/manifest/home_exits/0"] {
        for replacement in [Some(json!("US")), None] {
            let mut value: Value = serde_json::from_slice(&original).unwrap();
            let object = value.pointer_mut(pointer).unwrap().as_object_mut().unwrap();
            match replacement {
                Some(country) => {
                    object.insert("exit_country".into(), country);
                }
                None => {
                    object.remove("exit_country");
                }
            }
            let changed: SignedManifest = serde_json::from_value(value).unwrap();
            assert_eq!(
                trust()
                    .verify(&serde_json::to_vec(&changed).unwrap(), 100, None)
                    .unwrap_err(),
                Error::Signature
            );
        }
    }
}

#[test]
fn country_changes_need_a_new_revision() {
    let body = country_body();
    let previous = trust().verify(&signed(body.clone()), 100, None).unwrap();
    let mut value = serde_json::to_value(body).unwrap();
    value["servers"][1]["exit_country"] = json!("US");
    let mut changed: Manifest = serde_json::from_value(value).unwrap();
    assert_eq!(
        trust()
            .verify(&signed(changed.clone()), 100, previous.checkpoint())
            .unwrap_err(),
        Error::Rollback
    );
    changed.revision += 1;
    assert!(trust()
        .verify(&signed(changed), 100, previous.checkpoint())
        .is_ok());
}

#[test]
fn countries_are_canonical_and_cannot_describe_the_ingress() {
    for pointer in ["/servers/1", "/home_exits/0"] {
        for invalid in [
            json!(""),
            json!("es"),
            json!("ESP"),
            json!("E1"),
            json!(" ES"),
            json!("é"),
            json!(12),
        ] {
            let mut value = serde_json::to_value(country_body()).unwrap();
            value.pointer_mut(pointer).unwrap()["exit_country"] = invalid;
            if let Ok(body) = serde_json::from_value::<Manifest>(value) {
                assert_eq!(body.signing_bytes().unwrap_err(), Error::Format);
            }
        }
    }
    let mut value = serde_json::to_value(country_body()).unwrap();
    value["servers"][0]["exit_country"] = json!("RU");
    let body: Manifest = serde_json::from_value(value).unwrap();
    assert_eq!(body.signing_bytes().unwrap_err(), Error::Format);
}

#[test]
fn omitted_country_preserves_old_bytes_and_null_is_noncanonical() {
    let bytes = signed(manifest());
    assert!(!String::from_utf8_lossy(&bytes).contains("exit_country"));
    let original = String::from_utf8(signed(country_body())).unwrap();
    for country in ["ES", "FR"] {
        let field = format!("\"exit_country\":\"{country}\"");
        for replacement in [
            "\"exit_country\":null".to_owned(),
            format!("{field},{field}"),
        ] {
            let text = original.replacen(&field, &replacement, 1);
            assert_ne!(text, original);
            assert_eq!(
                trust().verify(text.as_bytes(), 100, None).unwrap_err(),
                Error::Format
            );
        }
    }
}
