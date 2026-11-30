//! The macOS library is opened by absolute path inside the application. Its
//! recorded install name must not be the path of the build directory.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let vendor = std::env::var("CARGO_CFG_TARGET_VENDOR").unwrap_or_default();
    if vendor == "apple" {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-install_name,@rpath/libaegis_provision.dylib");
    }
}
