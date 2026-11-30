use super::*;

#[test]
fn fstab_must_bind_the_actual_local_root_and_have_no_other_mounts() {
    let valid = "UUID=abcd / xfs defaults 0 0\nUUID=ef01 /boot xfs defaults 0 0\n";
    assert!(fstab_text(valid, "abcd").is_ok());
    assert!(fstab_text(valid, "bad").is_err());
    for bad in [
        valid.replace("UUID=abcd", "UUID="),
        format!("{valid}server:/x /foreign nfs defaults 0 0\n"),
        valid.replace("defaults", "defaults,x-initrd.mount"),
    ] {
        assert!(fstab_text(&bad, "abcd").is_err());
    }
}
