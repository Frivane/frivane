use super::explain;
use crate::distro::debian13::Debian13;

#[test]
fn debian_cloud_remnants_name_the_exact_command() {
    let raw = "action refused (exit Some(1))\nAEGIS initrd policy refused: {\"code\":\"cloud_init_present\",\"action\":\"purge_cloud_init_then_reboot\"}";
    let text = explain(&Debian13, raw);
    assert!(text.starts_with(raw));
    assert!(text.contains("rm -rf /etc/cloud /var/lib/cloud"), "{text}");
}

#[test]
fn unreviewed_kernel_says_what_it_means() {
    let raw = "AEGIS initrd policy refused: {\"code\": \"kernel_unreviewed\", \"action\": \"collect_and_review_distribution_profile\"}";
    let text = explain(&Debian13, raw);
    assert!(text.contains("What to do:"), "{text}");
    assert!(text.contains("Frivane update"), "{text}");
}

#[test]
fn unknown_text_is_unchanged() {
    assert_eq!(explain(&Debian13, "bind failed"), "bind failed");
    // A code mentioned in prose is not a refusal code.
    assert_eq!(explain(&Debian13, "kernel_unreviewed"), "kernel_unreviewed");
}
