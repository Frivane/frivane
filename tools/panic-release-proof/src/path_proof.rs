//! Release objects must not carry the absolute path of the build machine.
//!
//! `file!()` is stored in the binary for panic locations. A release build of
//! this binary goes through `scripts/lib/release-path-remap.sh`. The Android
//! release JNI library uses that same helper: remap flags are appended to
//! `CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS`, beside the page-size and
//! strip flags Cargo applies for that target. Debug and test builds do not
//! remap, so a failure still names the file on this machine. `trim-paths` is
//! not stable in Cargo 1.97.

fn main() {
    let location = file!();
    if location.starts_with('/') || location.contains('\\') {
        eprintln!("absolute-path {location}");
        std::process::exit(1);
    }
    let binary = std::env::current_exe().expect("current exe");
    let bytes = std::fs::read(&binary).expect("read release binary");
    let home = std::env::var("HOME").expect("HOME");
    let cargo = std::env::var("CARGO_HOME").unwrap_or_else(|_| format!("{home}/.cargo"));
    for needle in [home.as_bytes(), format!("{cargo}/registry").as_bytes()] {
        if bytes.windows(needle.len()).any(|window| window == needle) {
            eprintln!("binary-contains-build-path");
            std::process::exit(1);
        }
    }
    println!("release_paths_trimmed {location}");
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    fn workspace_root() -> PathBuf {
        let current = std::env::current_dir().expect("test package directory");
        if current.join("android/scripts/build-rust-jni.sh").is_file() {
            return current;
        }
        let root = current.join("../..");
        assert!(
            root.join("android/scripts/build-rust-jni.sh").is_file(),
            "workspace root from {}",
            current.display()
        );
        root
    }

    fn read_text(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap_or_else(|_| panic!("missing {}", path.display()))
    }

    fn earlier(text: &str, first: &str, second: &str) {
        let left = text
            .find(first)
            .unwrap_or_else(|| panic!("missing {first}"));
        let right = text
            .find(second)
            .unwrap_or_else(|| panic!("missing {second}"));
        assert!(left < right, "{first} must precede {second}");
    }

    #[test]
    fn jni_release_uses_the_accepted_path_remap() {
        let root = workspace_root();
        assert!(
            !root.join(".cargo/config.toml").exists(),
            "a workspace cargo config would choose the compiler"
        );
        assert!(
            !root.join("scripts/rustc-release-remap.sh").exists(),
            "release paths come from release-path-remap, not a rustc wrapper"
        );
        let library = read_text(&root.join("scripts/lib/release-path-remap.sh"));
        assert!(library.contains(
            r"admitted='^\[(net|http|registry|registries|source|term|cache|alias)(\.[^][]+)?\]$'"
        ));
        assert!(library.contains("aarch64-unknown-linux-gnu)"));
        assert!(library.contains("scoped=CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS"));
        assert!(library.contains("aarch64-linux-android)"));
        assert!(library.contains("scoped=CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS"));
        assert!(library.contains("--remap-path-prefix"));
        assert!(library.contains("release_export_path_remap()"));
        let script = read_text(&root.join("android/scripts/build-rust-jni.sh"));
        assert_jni_builds(&script);
        assert_release_block_keeps_target_flags(&script);
        assert_host_proof_does_not_hide_android_flags(&script);
    }

    fn assert_jni_builds(script: &str) {
        let mut builds = script
            .lines()
            .filter(|line| line.contains("cargo build -p aegis-android-jni"));
        let debug_build = builds.next().expect("debug jni build");
        assert!(!debug_build.contains("--release"));
        assert!(!debug_build.contains("release_remapped"));
        let release_build = builds.next().expect("release jni build");
        assert!(release_build.contains("release_remapped "));
        assert!(release_build.contains("--release"));
        assert!(release_build.contains("--target aarch64-linux-android"));
        assert!(builds.next().is_none(), "only one release jni build");
    }

    fn assert_release_block_keeps_target_flags(script: &str) {
        earlier(
            script,
            "-C link-arg=-Wl,-z,max-page-size=16384",
            "AEGIS_RELEASE_CROSS_TARGET=aarch64-linux-android",
        );
        earlier(
            script,
            "CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS} -C strip=symbols",
            "AEGIS_RELEASE_CROSS_TARGET=aarch64-linux-android",
        );
        earlier(
            script,
            "AEGIS_RELEASE_CROSS_TARGET=aarch64-linux-android",
            "release_remapped cargo build -p aegis-android-jni",
        );
        earlier(
            script,
            "-ffile-prefix-map=",
            "release_remapped cargo build -p aegis-android-jni",
        );
        let release_at = script
            .find("AEGIS_RELEASE_CROSS_TARGET=aarch64-linux-android")
            .expect("android cross target");
        let cargo_at = script
            .find("release_remapped cargo build -p aegis-android-jni")
            .expect("release jni cargo");
        let block = &script[release_at..cargo_at];
        assert!(!block.contains("RUSTFLAGS="));
        assert!(!block.contains("CARGO_ENCODED_RUSTFLAGS"));
        assert!(block.contains("release-path-remap.sh"));
    }

    fn assert_host_proof_does_not_hide_android_flags(script: &str) {
        earlier(
            script,
            "unset CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS",
            "release_remapped cargo build -p aegis-panic-release-proof",
        );
        earlier(
            script,
            "release_remapped cargo build -p aegis-panic-release-proof",
            "AEGIS_RELEASE_CROSS_TARGET=aarch64-linux-android",
        );
    }
}
