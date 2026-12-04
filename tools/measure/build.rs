#[path = "../../scripts/lib/research_build_target.rs"]
mod research_build_target;

fn main() {
    research_build_info();
    validate_embedded_helper_sources();
    if std::env::var("CARGO_CFG_WINDOWS").is_ok() {
        println!("cargo:rustc-link-arg=/STACK:8388608");
    }
}

fn validate_embedded_helper_sources() {
    let builder = include_str!("../../scripts/build-release-bundle.sh").replace("\r\n", "\n");
    let declarations = builder
        .split_once("\nHELPER_SCRIPTS=(\n")
        .expect("builder helper inventory missing")
        .1
        .split_once("\n)")
        .expect("builder helper inventory end missing")
        .0;
    let mut count = 0;
    let mut seen = std::collections::BTreeSet::new();
    for line in declarations.lines() {
        let leaf = line
            .strip_prefix("  \"")
            .and_then(|value| value.strip_suffix('"'))
            .expect("invalid helper declaration");
        let components: Vec<_> = std::path::Path::new(leaf).components().collect();
        assert!(
            !components.is_empty()
                && components
                    .iter()
                    .all(|part| matches!(part, std::path::Component::Normal(_)))
                && (leaf.ends_with(".sh")
                    || leaf.ends_with(".py")
                    || matches!(
                        leaf,
                        "lib/aegis_gateway_tomli/LICENSE" | "lib/aegis_gateway_tomli/py.typed"
                    )
                    || matches!(
                        leaf,
                        "lib/aegis_auto_ufw_pins.json" | "lib/aegis_initrd_classic_editions.json"
                    )),
            "unsafe helper declaration"
        );
        assert!(seen.insert(leaf), "duplicate helper declaration");
        let path = std::path::Path::new("../../scripts").join(leaf);
        let metadata = std::fs::symlink_metadata(&path).expect("missing helper source");
        assert!(
            metadata.is_file()
                && !metadata.file_type().is_symlink()
                && (1..=8_388_608).contains(&metadata.len()),
            "helper source must be a bounded regular file"
        );
        println!("cargo:rerun-if-changed={}", path.display());
        count += 1;
    }
    assert_eq!(count, 71, "helper inventory count changed");
    for terminal in [
        "lib/aegis_auto_terminal_witness.py",
        "lib/aegis_auto_terminal_boot_store.py",
        "lib/aegis_auto_terminal_register.py",
        "lib/aegis_auto_boot_transition.py",
    ] {
        assert!(
            seen.contains(terminal),
            "terminal helper absent from release inventory"
        );
    }
    println!("cargo:rerun-if-changed=../../scripts/build-release-bundle.sh");
}

fn research_build_info() {
    println!("cargo:rerun-if-changed=../../scripts/lib/research_build_target.rs");
    println!("cargo:rerun-if-env-changed=AEGIS_BUILD_GIT_SHA");
    println!("cargo:rerun-if-env-changed=AEGIS_BUILD_GIT_DIRTY");
    let commit = env_or_git("AEGIS_BUILD_GIT_SHA", &["rev-parse", "HEAD"]);
    let dirty = match std::env::var("AEGIS_BUILD_GIT_DIRTY") {
        Ok(value) if !value.trim().is_empty() => value,
        _ => match git_dirty() {
            Some(true) => "dirty".into(),
            Some(false) => "clean".into(),
            None => "unknown".into(),
        },
    };
    emit_build_value("AEGIS_RESEARCH_SOURCE_COMMIT", &commit);
    emit_build_value("AEGIS_RESEARCH_SOURCE_DIRTY", &dirty);
    if std::env::var("AEGIS_BUILD_GIT_SHA")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .is_none()
        || std::env::var("AEGIS_BUILD_GIT_DIRTY")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .is_none()
    {
        emit_git_inputs();
    }
    // Any `rerun-if-changed` disables Cargo's default "any file in the
    // package" rule. A source edit must rerun this script or a stale
    // `clean` flag survives it. The env vars stay the source of truth
    // when a wrapper sets them.
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src");
    for (input, output) in [
        ("AEGIS_CARGO_LOCK_SHA256", "AEGIS_RESEARCH_LOCK_SHA256"),
        ("AEGIS_BUILD_FEATURES", "AEGIS_RESEARCH_FEATURES"),
    ] {
        println!("cargo:rerun-if-env-changed={input}");
        let value = std::env::var(input).unwrap_or_else(|_| "unknown".into());
        emit_build_value(output, &value);
    }
    let target = std::env::var("TARGET").expect("Cargo target");
    assert!(
        research_build_target::safe_cargo_target(&target),
        "research target refused"
    );
    println!("cargo:rustc-env=AEGIS_RESEARCH_TARGET={target}");
    let output = std::process::Command::new(std::env::var_os("RUSTC").expect("Cargo rustc"))
        .arg("--version")
        .output()
        .expect("rustc version");
    assert!(
        output.status.success() && output.stdout.len() <= 512,
        "rustc version refused"
    );
    let version = std::str::from_utf8(&output.stdout)
        .expect("rustc version UTF8")
        .trim();
    assert!(
        version.starts_with("rustc ") && version.bytes().all(|b| b.is_ascii_graphic() || b == b' '),
        "rustc version directive refused"
    );
    println!("cargo:rustc-env=AEGIS_RESEARCH_RUSTC={version}");
}

fn emit_build_value(name: &str, value: &str) {
    assert!(
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b','),
        "research build directive refused"
    );
    println!("cargo:rustc-env={name}={value}");
}

fn env_or_git(key: &str, args: &[&str]) -> String {
    if let Ok(value) = std::env::var(key) {
        if !value.trim().is_empty() {
            return value;
        }
    }
    git_output(args).unwrap_or_else(|| "unknown".into())
}

fn git_dirty() -> Option<bool> {
    let output = std::process::Command::new("git")
        .args(["status", "--porcelain"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(output.stdout.iter().any(|byte| !byte.is_ascii_whitespace()))
}

fn git_output(args: &[&str]) -> Option<String> {
    let output = std::process::Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8(output.stdout).ok()?;
    Some(value.trim().to_string())
}

fn emit_git_inputs() {
    if let Some(top) = git_output(&["rev-parse", "--show-toplevel"]) {
        let marker = std::path::Path::new(&top).join(".git");
        if marker.is_file() {
            watch_existing(&marker);
        }
    }
    if let Some(head) = git_path("HEAD") {
        watch_existing(&head);
    }
    if let Some(reference) = git_output(&["rev-parse", "--symbolic-full-name", "HEAD"]) {
        if let Some(path) = reference
            .starts_with("refs/")
            .then(|| git_path(&reference))
            .flatten()
        {
            if path.exists() {
                watch_existing(&path);
            } else if let Some(parent) = path.ancestors().skip(1).find(|parent| parent.is_dir()) {
                watch_existing(parent);
            }
        }
    }
    if let Some(packed) = git_path("packed-refs") {
        watch_existing(&packed);
    }
    // Staging updates the index without moving HEAD. A source edit under
    // `src/` is watched below, so the dirty flag is not reused from the
    // previous build-script run.
    if let Some(index) = git_path("index") {
        watch_existing(&index);
    }
}

fn git_path(name: &str) -> Option<std::path::PathBuf> {
    git_output(&["rev-parse", "--git-path", name]).map(std::path::PathBuf::from)
}

fn watch_existing(path: &std::path::Path) {
    if path.exists() {
        let display = path.to_string_lossy();
        assert!(
            !display
                .bytes()
                .any(|byte| matches!(byte, b'\r' | b'\n' | 0)),
            "git metadata path refused"
        );
        println!("cargo:rerun-if-changed={display}");
    }
}
