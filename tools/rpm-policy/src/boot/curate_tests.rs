use super::*;

#[test]
fn dracut_default_target_is_initrd_and_links_cannot_escape_root() {
    let path = "/usr/lib/systemd/system/default.target";
    assert_eq!(
        fixed_target(path),
        Some("/usr/lib/systemd/system/initrd.target")
    );
    assert_eq!(
        resolve(path, "initrd.target").unwrap(),
        fixed_target(path).unwrap()
    );
    assert_ne!(
        resolve(path, "graphical.target").unwrap(),
        fixed_target(path).unwrap()
    );
    assert!(resolve("/init", "../../foreign").is_err());
}
