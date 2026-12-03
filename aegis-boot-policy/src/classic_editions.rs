//! Finite reviewed Noble editions. No filesystem discovery, new paths, or admission.
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

type Result<T> = std::result::Result<T, &'static str>;
type Pin = (String, u64, u32);
type Builder = BTreeMap<String, (String, String, u64, u32)>;
const CATALOG: &[u8] = include_bytes!("../../scripts/lib/aegis_initrd_classic_editions.json");
const RESPONSE: &str = "aegis_classic_editions_response_v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Edition {
    deb_sha256: String,
    files: BTreeMap<String, Pin>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    schema: String,
    architectures: BTreeMap<String, BTreeMap<String, Edition>>,
    baseline: BTreeMap<String, Value>,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
enum Action {
    Catalog {},
    Control {
        pins: BTreeMap<String, String>,
    },
    File {
        path: String,
        original: Pin,
        package: Option<String>,
    },
    Build {
        installed: BTreeSet<String>,
        build: Builder,
    },
    Prerequisites {
        installed: BTreeSet<String>,
    },
}

fn need(ok: bool, error: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(error)
    }
}

fn package(identity: &str) -> &str {
    identity.split(':').next().unwrap_or("")
}

fn hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn pin_ok(pin: &Pin) -> bool {
    hex(&pin.0) && pin.1 > 0 && pin.1 <= 16 << 20 && matches!(pin.2, 0o644 | 0o755)
}

/// The raw catalog must match the build's reviewed source, including its baseline.
/// Duplicate fields and unknown request fields refuse before any selection.
fn evaluate(raw: &[u8]) -> Result<Value> {
    need(!raw.is_empty() && raw.len() <= 256 << 10, "request_size")?;
    let mut request = crate::runtime::unique_owner_json(raw).map_err(|_| "request_json")?;
    let object = request.as_object_mut().ok_or("request_object")?;
    let profile = object.remove("profile").ok_or("profile")?;
    let arch = match profile.as_str() {
        Some("initramfs-tools-0.142ubuntu25.8-arm64-local-v1") => "arm64",
        Some("initramfs-tools-0.142ubuntu25.8-amd64-local-v1") => "amd64",
        Some("dracut-110-deb-local-v1") => "dracut-amd64",
        _ => return Err("profile"),
    };
    let catalog = object.remove("catalog").ok_or("catalog")?;
    need(
        catalog.as_str().is_some_and(|s| s.as_bytes() == CATALOG),
        "catalog_changed",
    )?;
    let action: Action = serde_json::from_value(request).map_err(|_| "request_schema")?;
    if arch == "dracut-amd64" {
        need(matches!(action, Action::Catalog {}), "dracut_action")?;
        return Ok(json!({"schema": RESPONSE, "result": dracut_catalog()?}));
    }
    let catalog: Catalog = serde_json::from_slice(CATALOG).map_err(|_| "catalog_schema")?;
    need(
        catalog.schema == "aegis_classic_public_editions_v1" && !catalog.baseline.is_empty(),
        "catalog_schema",
    )?;
    let editions = catalog.architectures.get(arch).ok_or("architecture")?;
    for (identity, edition) in editions {
        need(
            identity.split_once(':').is_some_and(|(name, rest)| {
                !name.is_empty()
                    && rest
                        .split_once('=')
                        .is_some_and(|(a, v)| (a == arch || a == "all") && !v.is_empty())
            }) && hex(&edition.deb_sha256)
                && edition.files.values().all(pin_ok),
            "catalog_edition",
        )?;
    }
    let result = match action {
        Action::Control { pins } => control(editions, &pins)?,
        Action::Catalog {} => serde_json::from_slice::<Value>(CATALOG)
            .map_err(|_| "catalog_json")?["architectures"][arch]
            .clone(),
        Action::File {
            path,
            original,
            package: owner,
        } => {
            // Caller supplies an existing role. Additional pins never add a role.
            let mut pins = BTreeSet::from([original]);
            for (identity, edition) in editions {
                if owner.as_ref().is_none_or(|name| package(identity) == name) {
                    if let Some(pin) = edition.files.get(&path) {
                        pins.insert(pin.clone());
                    }
                }
            }
            json!(pins)
        }
        Action::Build {
            installed,
            mut build,
        } => {
            need(
                installed.len() <= 8192 && build.len() <= 4096,
                "inventory_size",
            )?;
            for (path, original) in &mut build {
                need(
                    installed
                        .iter()
                        .filter(|identity| package(identity) == package(&original.0))
                        .count()
                        <= 1,
                    "ambiguous_builder_edition",
                )?;
                let mut choices = editions.iter().filter(|(identity, edition)| {
                    installed.contains(*identity)
                        && package(identity) == package(&original.0)
                        && edition.files.contains_key(path)
                });
                if let Some((identity, edition)) = choices.next() {
                    need(choices.next().is_none(), "ambiguous_builder_edition")?;
                    let pin = &edition.files[path];
                    *original = (identity.clone(), pin.0.clone(), pin.1, pin.2);
                }
            }
            json!(build)
        }
        Action::Prerequisites { installed } => {
            need(
                installed.len() <= 8192
                    && ["9.4-3ubuntu6", "9.4-3ubuntu6.3"]
                        .iter()
                        .any(|v| installed.contains(&format!("coreutils:{arch}={v}")))
                    && ["3.0.13-0ubuntu3.16", "3.0.13-0ubuntu3.17"]
                        .iter()
                        .any(|version| {
                            ["libssl3t64", "openssl"]
                                .iter()
                                .all(|name| installed.contains(&format!("{name}:{arch}={version}")))
                        }),
                "classic_package_prerequisites",
            )?;
            json!(true)
        }
    };
    Ok(json!({"schema": RESPONSE, "result": result}))
}

fn control(editions: &BTreeMap<String, Edition>, pins: &BTreeMap<String, String>) -> Result<Value> {
    const SOURCES: [&str; 2] = ["init", "scripts/functions"];
    need(pins.len() == SOURCES.len(), "classic_control_sources")?;
    for (identity, edition) in editions {
        if package(identity) == "initramfs-tools-core"
            && SOURCES.iter().all(|name| {
                edition
                    .files
                    .get(&format!("/usr/share/initramfs-tools/{name}"))
                    .is_some_and(|pin| pins.get(*name) == Some(&pin.0))
            })
        {
            let hook = edition
                .files
                .get("/usr/share/initramfs-tools/hook-functions")
                .ok_or("classic_control_hook")?;
            return Ok(json!({"hook_sha256": hook.0}));
        }
    }
    Err("classic_control_edition")
}

fn dracut_catalog() -> Result<BTreeMap<String, BTreeSet<String>>> {
    let editions: BTreeMap<String, Edition> =
        serde_json::from_str(include_str!("dracut_editions.json")).map_err(|_| "dracut_catalog")?;
    let mut result = BTreeMap::<String, BTreeSet<String>>::new();
    for edition in editions.values() {
        need(hex(&edition.deb_sha256), "dracut_package")?;
        for (path, pin) in &edition.files {
            need(pin_ok(pin), "dracut_pin")?;
            result
                .entry(path.clone())
                .or_default()
                .insert(pin.0.clone());
        }
    }
    Ok(result)
}

/// Bounded stdin and a strict JSON response. This operation grants no boot authority.
#[cfg(target_os = "linux")]
pub fn execute() -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    std::io::stdin()
        .take((256 << 10) + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "request_read")?;
    let mut result = serde_json::to_vec(&evaluate(&raw)?).map_err(|_| "response_json")?;
    result.push(b'\n');
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(action: Value, arch: &str) -> Value {
        let mut action = action;
        action["profile"] = json!(format!("initramfs-tools-0.142ubuntu25.8-{arch}-local-v1"));
        action["catalog"] = json!(std::str::from_utf8(CATALOG).unwrap());
        action
    }

    fn run(value: &Value) -> Result<Value> {
        evaluate(&serde_json::to_vec(value).unwrap()).map(|value| value["result"].clone())
    }

    #[test]
    fn catalog_is_exact_and_architecture_bound() {
        for arch in ["amd64", "arm64"] {
            let input = request(json!({"action":"catalog"}), arch);
            let result = run(&input).unwrap();
            assert!(result
                .as_object()
                .unwrap()
                .keys()
                .all(|id| id.contains(&format!(":{arch}=")) || id.contains(":all=")));
            for change in ["", " ", "8.13"] {
                let mut changed = input.clone();
                changed["catalog"] =
                    json!(format!("{}{change}", input["catalog"].as_str().unwrap()));
                if !change.is_empty() {
                    assert!(run(&changed).is_err());
                }
            }
            let mut changed = input.clone();
            changed["profile"] = json!("unreviewed");
            assert!(run(&changed).is_err());
        }
    }

    #[test]
    fn file_pins_never_mix_metadata_or_cross_packages() {
        let original = json!(["a".repeat(64), 123, 420]);
        let input = request(
            json!({"action":"file", "path":"/usr/lib/x86_64-linux-gnu/libc.so.6", "original":original, "package":"libc6"}),
            "amd64",
        );
        let result = run(&input).unwrap();
        assert_eq!(result.as_array().unwrap().len(), 2);
        assert!(result.as_array().unwrap().contains(&json!([
            "755a371e86cc9f564ab54f66140747700fb0a103f698f659f2060f707897e09a",
            2129424,
            493
        ])));
        for (field, value) in [
            ("package", json!("native")),
            ("path", json!("/unreviewed")),
            (
                "profile",
                json!("initramfs-tools-0.142ubuntu25.8-arm64-local-v1"),
            ),
        ] {
            let mut changed = input.clone();
            changed[field] = value;
            assert_eq!(run(&changed).unwrap(), json!([original]));
        }
    }

    #[test]
    fn builder_selects_whole_pin_and_refuses_ambiguity() {
        for arch in ["amd64", "arm64"] {
            let base = json!({"/usr/share/initramfs-tools/hooks/udev": [format!("udev:{arch}=255.4-1ubuntu8.17"), "a".repeat(64), 1, 493]});
            let mut input = request(
                json!({"action":"build", "build":base, "installed":[format!("udev:{arch}=255.4-1ubuntu8.18")]}),
                arch,
            );
            let selected = run(&input).unwrap();
            assert_eq!(selected["/usr/share/initramfs-tools/hooks/udev"][2], 2650);
            assert_eq!(
                selected["/usr/share/initramfs-tools/hooks/udev"][0],
                format!("udev:{arch}=255.4-1ubuntu8.18")
            );
            input["installed"] = json!([
                format!("udev:{arch}=255.4-1ubuntu8.18"),
                format!("udev:{arch}=255.4-1ubuntu8.19")
            ]);
            assert!(run(&input).is_err());
            input["installed"] = json!([format!("udev:{arch}=unreviewed")]);
            assert_eq!(run(&input).unwrap(), base);
        }
    }

    #[test]
    fn openssl_versions_must_match_reviewed_pair() {
        for arch in ["amd64", "arm64"] {
            for lib in [
                "3.0.13-0ubuntu3.16",
                "3.0.13-0ubuntu3.17",
                "3.0.13-0ubuntu3.18",
            ] {
                for exe in [
                    "3.0.13-0ubuntu3.16",
                    "3.0.13-0ubuntu3.17",
                    "3.0.13-0ubuntu3.18",
                ] {
                    let input = request(
                        json!({"action":"prerequisites", "installed":[format!("coreutils:{arch}=9.4-3ubuntu6.3"), format!("libssl3t64:{arch}={lib}"), format!("openssl:{arch}={exe}")]}),
                        arch,
                    );
                    assert_eq!(run(&input).is_ok(), lib == exe && !lib.ends_with(".18"));
                }
            }
        }
    }

    #[test]
    fn malformed_duplicate_unknown_and_oversized_requests_refuse() {
        let mut input = request(json!({"action":"catalog"}), "amd64");
        input["extra"] = json!(false);
        assert!(run(&input).is_err());
        input.as_object_mut().unwrap().remove("extra");
        let raw = serde_json::to_string(&input).unwrap();
        assert!(evaluate(raw.replacen('{', "{\"action\":\"file\",", 1).as_bytes()).is_err());
        assert!(evaluate(&vec![b' '; (256 << 10) + 1]).is_err());
        assert!(evaluate(b"[]").is_err());
        assert!(evaluate(b"{}").is_err());
    }

    fn profile_request(profile: &str, action: serde_json::Value) -> Vec<u8> {
        let mut value = action;
        value["profile"] = json!(profile);
        value["catalog"] = json!(std::str::from_utf8(CATALOG).unwrap());
        serde_json::to_vec(&value).unwrap()
    }

    #[test]
    fn dracut_is_catalog_only_and_never_grants_a_classic_file_role() {
        let pins = dracut_catalog().unwrap();
        assert_eq!(pins.len(), 4);
        assert!(pins["/usr/lib/x86_64-linux-gnu/libc.so.6"]
            .contains("9941dc28e68bc5fd788d9cd024c69e68c791d63799e7538a97b6040dd9f50fb6"));
        assert!(evaluate(&profile_request(
            "dracut-110-deb-local-v1",
            json!({"action":"catalog"})
        ))
        .is_ok());
        assert!(evaluate(&profile_request("dracut-110-deb-local-v1", json!({
            "action":"file", "path":"/unreviewed", "original":["a".repeat(64),1,420], "package":null
        }))).is_err());
        assert!(evaluate(&profile_request(
            "dracut-unreviewed",
            json!({"action":"catalog"})
        ))
        .is_err());
    }

    #[test]
    fn release_builder_selection_rejects_multiple_installed_core_editions() {
        for arch in ["amd64", "arm64"] {
            let base = json!({"/usr/share/initramfs-tools/scripts/functions": [
                "initramfs-tools-core:all=0.142ubuntu25.8", "a".repeat(64), 1, 420]});
            let profile = format!("initramfs-tools-0.142ubuntu25.8-{arch}-local-v1");
            let raw = profile_request(
                &profile,
                json!({"action":"build", "build":base,
                "installed":["initramfs-tools-core:all=0.142ubuntu25"]}),
            );
            let selected = evaluate(&raw).unwrap();
            assert_eq!(
                selected["result"]["/usr/share/initramfs-tools/scripts/functions"][0],
                "initramfs-tools-core:all=0.142ubuntu25"
            );
            let raw = profile_request(
                &profile,
                json!({"action":"build", "build":base,
                "installed":["initramfs-tools-core:all=0.142ubuntu25",
                    "initramfs-tools-core:all=0.142ubuntu25.8"]}),
            );
            assert!(evaluate(&raw).is_err());
        }
    }
}
