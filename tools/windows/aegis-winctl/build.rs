//! Links the Frivane icon, version block and manifest into aegis-tray.exe.
//! aegis-winctl.exe gets only its dependent DLL search flag (see below).

#[path = "build/resource.rs"]
mod resource;

use std::path::PathBuf;

const ICON: &str = "assets/aegis-tray.ico";
const MANIFEST: &str = "build/aegis-tray.manifest";

fn main() {
    for path in ["build.rs", "build/resource.rs", ICON, MANIFEST] {
        println!("cargo:rerun-if-changed={path}");
    }
    let variable = |name: &str| std::env::var(name).expect(name);
    if variable("CARGO_CFG_TARGET_OS") != "windows" {
        return;
    }
    // Review 0354: winctl runs as administrator from a kit in a user folder.
    // Its static imports (fwpuclnt, userenv, iphlpapi and more) are bound
    // before `main` limits the search (src/dll_search.rs); this flag makes
    // the loader take them from System32 too (Windows 10 1607 and later).
    // MSVC links only: the GNU stand builds carry no load configuration.
    if variable("CARGO_CFG_TARGET_ENV") == "msvc" {
        println!("cargo:rustc-link-arg-bin=aegis-winctl=/DEPENDENTLOADFLAG:0x800");
    }
    let icon = std::fs::read(ICON).expect(ICON);
    let manifest = std::fs::read_to_string(MANIFEST).expect(MANIFEST);
    let version = variable("CARGO_PKG_VERSION");
    let about = resource::About {
        version: &version,
        name: "Frivane",
        file_name: "aegis-tray.exe",
    };
    let object = resource::object(&variable("CARGO_CFG_TARGET_ARCH"), &icon, &manifest, &about)
        .expect("aegis-tray resources");
    let path = PathBuf::from(variable("OUT_DIR")).join("aegis-tray-resources.obj");
    std::fs::write(&path, object).expect("write aegis-tray resources");
    println!("cargo:rustc-link-arg-bin=aegis-tray={}", path.display());
}
