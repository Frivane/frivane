//! User-owned Android per-app routing. Kotlin supplies PackageManager facts;
//! validation, eligibility, suggestions and durable settings belong here.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use serde::Deserialize;
use serde_json::{json, Value};

const SETTINGS: &str = "excluded-apps.json";
const MAX_SETTINGS: usize = 65_536;
const MAX_SELECTION: usize = 512;
const MAX_CATALOG: usize = 384 * 1024;
const SELF_PACKAGE: &str = "org.aegis.android";

// Suggestions never become settings without an explicit user choice.
const SUGGESTIONS: &[&str] = &[
    "ru.sberbankmobile",
    "ru.vtb24.mobilebanking.android",
    "com.idamob.tinkoff.android",
    "ru.raiffeisennews",
    "ru.rostel",
    "ru.oneme.app",
];

#[derive(Deserialize)]
struct Installed {
    package: String,
    uid: u32,
    system: bool,
}

struct Catalog {
    apps: BTreeMap<String, Installed>,
    uids: BTreeMap<u32, usize>,
}
type Result<T> = std::result::Result<T, &'static str>;

fn valid_name(name: &str) -> bool {
    name.len() <= 255
        && name.contains('.')
        && name.split('.').all(|part| {
            part.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        })
}

fn protected(name: &str) -> bool {
    name == SELF_PACKAGE
        || name == "android"
        || name.starts_with("android.")
        || name.starts_with("com.android.")
        || name.starts_with("com.google.android.networkstack")
        || name.starts_with("com.google.android.connectivity")
}

fn selection(text: &str) -> Result<Vec<String>> {
    if text.len() > MAX_SETTINGS {
        return Err("split_invalid");
    }
    let names: Vec<String> = serde_json::from_str(text).map_err(|_| "split_invalid")?;
    if names.len() > MAX_SELECTION
        || names
            .iter()
            .any(|name| !valid_name(name) || protected(name))
    {
        return Err("split_invalid");
    }
    Ok(names
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect())
}

fn catalog(text: &str) -> Result<Catalog> {
    if text.len() > MAX_CATALOG {
        return Err("split_inventory");
    }
    let apps: Vec<Installed> = serde_json::from_str(text).map_err(|_| "split_inventory")?;
    if apps.len() > 8192 {
        return Err("split_inventory");
    }
    let mut result = Catalog {
        apps: BTreeMap::new(),
        uids: BTreeMap::new(),
    };
    for app in apps {
        // Android itself is a valid inventory fact, but never an exclusion.
        if (!valid_name(&app.package) && app.package != "android")
            || result.apps.contains_key(&app.package)
        {
            return Err("split_inventory");
        }
        *result.uids.entry(app.uid).or_default() += 1;
        result.apps.insert(app.package.clone(), app);
    }
    Ok(result)
}

fn eligible(app: &Installed, apps: &Catalog) -> bool {
    !protected(&app.package)
        && !app.system
        // The appId part also covers secondary Android users.
        && app.uid % 100_000 >= 10_000
        // Android routes by UID. A shared UID would bypass other packages too.
        && apps.uids.get(&app.uid) == Some(&1)
}

/// Absence is the old all-apps-through-the-tunnel behavior. Corruption and
/// I/O errors are explicit failures, never an implicit change of routing.
pub fn load(root: &Path) -> Result<Vec<String>> {
    let file = match File::open(root.join(SETTINGS)) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err("split_storage"),
    };
    let mut text = String::new();
    file.take((MAX_SETTINGS + 1) as u64)
        .read_to_string(&mut text)
        .map_err(|_| "split_storage")?;
    selection(&text)
}

/// Validate the whole replacement before touching the previous setting.
/// The same-directory private temporary file is atomically renamed on success.
pub fn save(root: &Path, inventory: &str, text: &str) -> Result<()> {
    let names = selection(text)?;
    let apps = catalog(inventory)?;
    for name in &names {
        if !apps.apps.get(name).is_some_and(|app| eligible(app, &apps)) {
            return Err("split_unavailable");
        }
    }
    let bytes = serde_json::to_vec(&names).map_err(|_| "split_invalid")?;
    let mut pending = tempfile::NamedTempFile::new_in(root).map_err(|_| "split_storage")?;
    pending.write_all(&bytes).map_err(|_| "split_storage")?;
    pending.as_file().sync_all().map_err(|_| "split_storage")?;
    pending
        .persist(root.join(SETTINGS))
        .map_err(|_| "split_storage")?;
    Ok(())
}

/// A presentation model. The shell may search labels and edit a draft;
/// it must submit the complete draft through `save` before applying it.
pub fn entries(root: &Path, inventory: &str) -> Result<Value> {
    let apps = catalog(inventory)?;
    let selected = load(root)?;
    Ok(Value::Array(
        apps.apps
            .values()
            .map(|app| {
                json!({
                    "package": app.package,
                    "eligible": eligible(app, &apps),
                    "selected": selected.contains(&app.package),
                    "suggested": SUGGESTIONS.contains(&app.package.as_str()),
                })
            })
            .collect(),
    ))
}

/// Recheck current installed metadata on every interface rebuild. Uninstalled
/// choices are retained on disk but cannot be sent to addDisallowedApplication.
/// A selected package that became protected stops the rebuild for review.
pub fn tunnel_packages(root: &Path, inventory: &str) -> Result<Vec<String>> {
    let apps = catalog(inventory)?;
    let mut result = Vec::new();
    for name in load(root)? {
        if let Some(app) = apps.apps.get(&name) {
            if !eligible(app, &apps) {
                return Err("split_unavailable");
            }
            result.push(name);
        }
    }
    Ok(result)
}
