//! The macOS library is opened by absolute path inside the application. Its
//! recorded install name must not be the path of the build directory.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // `aegis-provision --version`; the release build sets the commit.
    println!("cargo:rerun-if-env-changed=AEGIS_BUILD_GIT_SHA");
    let git = std::env::var("AEGIS_BUILD_GIT_SHA").unwrap_or_else(|_| "development".to_owned());
    assert!(!git.contains(['\n', '\r', '\0']));
    println!("cargo:rustc-env=AEGIS_BUILD_GIT_SHA={git}");
    let vendor = std::env::var("CARGO_CFG_TARGET_VENDOR").unwrap_or_default();
    if vendor == "apple" {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-install_name,@rpath/libaegis_provision.dylib");
    }
}
