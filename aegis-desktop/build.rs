fn main() {
    for key in [
        "AEGIS_BUILD_GIT_SHA",
        "AEGIS_BUILD_TARGET",
        "AEGIS_CARGO_LOCK_SHA256",
    ] {
        println!("cargo:rerun-if-env-changed={key}");
        let value = std::env::var(key).unwrap_or_else(|_| "development".to_owned());
        assert!(!value.contains(['\n', '\r', '\0']));
        println!("cargo:rustc-env={key}={value}");
    }
}
