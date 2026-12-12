use super::*;
use crate::app_group::PROVIDER_APP_GROUP;

fn name(build: &str) -> CString {
    of_build(build).unwrap()
}

#[test]
fn every_build_has_its_own_name_inside_the_app_group() {
    assert_eq!(UNVERSIONED, format!("{PROVIDER_APP_GROUP}.packet-tunnel"));
    assert_eq!(
        name("71").to_str().unwrap(),
        "group.ABCDE12345.dev.aegis.macos.packet-tunnel.71"
    );
    assert_ne!(name("71"), name("72"));
    assert_ne!(name("71").to_str().unwrap(), UNVERSIONED);
    // launchd refuses names of 128 bytes and more.
    assert!(name("999999999.999999999.999999999").as_bytes().len() < 128);
    for malformed in ["", "0", "071", "71 ", "7/1", "71.", "1.2.3.4", "71\0"] {
        assert!(of_build(malformed).is_none(), "{malformed:?}");
    }
}

#[test]
fn the_packaging_writes_the_same_name() {
    let assembler = include_str!("../assemble-unsigned.py");
    assert!(
        assembler.contains("mach_service=a.app_group+'.packet-tunnel.'+bundle_version"),
        "the assembler must name the service after the build"
    );
}

#[test]
fn its_own_extension_is_dialled_first() {
    let chosen = choose("71", vec!["70".into(), "72".into()], |_| true);
    assert_eq!(chosen, Some(name("71")));
}

/// The app was replaced and the update is not finished: the extension that
/// runs is the previous build's, under its own name or the shared old one.
#[test]
fn an_unfinished_update_still_reaches_the_running_extension() {
    let previous = name("71");
    let chosen = choose("72", vec!["71".into(), "72".into()], |n| *n == *previous);
    assert_eq!(chosen, Some(previous));
    let shared = CString::new(UNVERSIONED).unwrap();
    let chosen = choose("71", vec!["70".into()], |n| *n == *shared);
    assert_eq!(chosen, Some(shared));
}

/// A gateway helper that outlived the update looks for the newest extension
/// among those still waiting to be removed.
#[test]
fn an_older_process_reaches_the_newest_registered_extension() {
    let installed = vec!["9".into(), "broken".into(), "80".into(), "79".into()];
    let chosen = choose("71", installed, |n| *n != *name("71"));
    assert_eq!(chosen, Some(name("80")));
}

#[test]
fn nothing_registered_names_this_build() {
    let chosen = choose("71", vec!["70".into()], |_| false);
    assert_eq!(chosen, Some(name("71")));
    assert_eq!(choose("broken", vec!["70".into()], |_| true), None);
}

#[test]
fn installed_builds_are_read_from_the_copies_on_disk() {
    let root = std::env::temp_dir().join(format!("aegis-service-name-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for (copy, build) in [("A", "70"), ("B", "71")] {
        let contents = root
            .join(copy)
            .join(format!("{PROVIDER_ID}.systemextension/Contents"));
        std::fs::create_dir_all(&contents).unwrap();
        std::fs::write(
            contents.join("Info.plist"),
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>\
                 <key>CFBundleIdentifier</key><string>{PROVIDER_ID}</string>\
                 <key>CFBundleVersion</key><string>{build}</string></dict></plist>"
            ),
        )
        .unwrap();
    }
    std::fs::create_dir(root.join("unrelated")).unwrap();
    let mut builds = installed_builds(&root);
    builds.sort();
    assert_eq!(builds, ["70", "71"]);
    assert!(installed_builds(&root.join("absent")).is_empty());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn launchd_is_asked_without_starting_anything() {
    assert!(!registered(&name("999999999.999999999.999999999")));
}
