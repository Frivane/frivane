use super::*;

fn stat_with_bounds(start: &str, end: &str) -> String {
    let mut fields = ["0"; 47];
    fields[0] = "S";
    fields[45] = start;
    fields[46] = end;
    format!("123 (name with ) and spaces) {}", fields.join(" "))
}

#[test]
fn parses_kernel_argv_fields_after_complex_comm() {
    assert_eq!(
        argument_region(&stat_with_bounds("4096", "4352")).unwrap(),
        (4096, 256)
    );
}

#[test]
fn refuses_missing_zero_reversed_and_unbounded_regions() {
    for stat in [
        "invalid".to_string(),
        "123 (comm) S".to_string(),
        stat_with_bounds("0", "32"),
        stat_with_bounds("32", "32"),
        stat_with_bounds("33", "32"),
        stat_with_bounds("1", "999999999"),
        stat_with_bounds("invalid", "32"),
    ] {
        assert!(argument_region(&stat).is_err());
    }
}

#[test]
fn allows_catalog_and_user_names_without_truncating() {
    for alias in [
        "netd-helper",
        "sysupdaterd",
        "cacheagentd",
        "desk-helper",
        "123456789012345",
    ] {
        validate_alias(alias).unwrap();
    }
}
