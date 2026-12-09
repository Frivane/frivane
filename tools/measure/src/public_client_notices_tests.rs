use super::*;

fn fixture() -> (Scratch, Value) {
    let work = Scratch::new().unwrap();
    fs::write(work.0.join("Cargo.toml"), "[workspace]\n").unwrap();
    let mut packages = Vec::new();
    for name in ["client", "runtime", "builder", "test-only"] {
        let directory = work.0.join(name);
        fs::create_dir(&directory).unwrap();
        fs::write(directory.join("Cargo.toml"), "[package]\n").unwrap();
        fs::write(directory.join("LICENSE"), format!("license of {name}\n")).unwrap();
        packages.push(json!({
            "id": name, "name": name, "version": "1", "license": "MIT",
            "manifest_path": directory.join("Cargo.toml"), "source": null
        }));
    }
    let meta = json!({
        "workspace_root": work.0, "workspace_members": [], "packages": packages,
        "resolve": {"nodes": [
            {"id": "client", "deps": [
                {"pkg": "runtime", "dep_kinds": [{"kind": null}]},
                {"pkg": "builder", "dep_kinds": [{"kind": "build"}]},
                {"pkg": "test-only", "dep_kinds": [{"kind": "dev"}]}
            ]},
            {"id": "runtime", "deps": []},
            {"id": "builder", "deps": []},
            {"id": "test-only", "deps": []}
        ]}
    });
    (work, meta)
}

#[test]
fn notices_keep_runtime_and_build_licenses_without_dev_only_packages() {
    let (work, meta) = fixture();
    let rendered =
        String::from_utf8(notices_from_metadata(&work.0, &meta, &["client"], "fixture\n").unwrap())
            .unwrap();
    for name in ["client", "runtime", "builder"] {
        assert!(rendered.contains(&format!("license of {name}\n")));
    }
    assert!(!rendered.contains("test-only"));
}

#[test]
fn notices_keep_a_package_with_both_dev_and_shipping_edges() {
    let (work, mut meta) = fixture();
    meta["resolve"]["nodes"][0]["deps"][2]["dep_kinds"] = json!([{"kind": "dev"}, {"kind": null}]);
    let rendered =
        String::from_utf8(notices_from_metadata(&work.0, &meta, &["client"], "fixture\n").unwrap())
            .unwrap();
    assert_eq!(rendered.matches("license of test-only\n").count(), 1);
}

#[test]
fn notices_refuse_missing_empty_or_unknown_dependency_kinds() {
    let (work, meta) = fixture();
    for kinds in [
        Value::Null,
        json!([]),
        json!([{}]),
        json!([{"kind": "future"}]),
    ] {
        let mut changed = meta.clone();
        changed["resolve"]["nodes"][0]["deps"][0]["dep_kinds"] = kinds;
        assert!(notices_from_metadata(&work.0, &changed, &["client"], "fixture\n").is_err());
    }
}

#[test]
fn notices_follow_transitive_shipping_edges_but_not_transitive_dev_edges() {
    let (work, mut meta) = fixture();
    meta["resolve"]["nodes"][0]["deps"] =
        json!([{"pkg": "runtime", "dep_kinds": [{"kind": null}]}]);
    meta["resolve"]["nodes"][1]["deps"] = json!([
        {"pkg": "builder", "dep_kinds": [{"kind": "build"}]},
        {"pkg": "test-only", "dep_kinds": [{"kind": "dev"}]}
    ]);
    let rendered =
        String::from_utf8(notices_from_metadata(&work.0, &meta, &["client"], "fixture\n").unwrap())
            .unwrap();
    assert!(rendered.contains("license of builder\n"));
    assert!(!rendered.contains("test-only"));
}
