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

// The check of the Android JNI build script lives only in the private tree,
// which holds that host-pinned script. It is not part of this tree.
