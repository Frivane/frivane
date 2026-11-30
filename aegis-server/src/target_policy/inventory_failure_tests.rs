use super::*;

#[test]
fn inventory_failure_never_opens_a_public_target() {
    let error = validate_target_with_inventory(
        "1.1.1.1:443".parse().unwrap(),
        &TargetPolicyConfig::default(),
        |_| Err(io::Error::from(io::ErrorKind::PermissionDenied)),
    );
    assert_eq!(
        error,
        Err(TargetDenyReason::LocalAddressInventoryUnavailable)
    );
}

#[test]
fn startup_inventory_errors_and_empty_results_refuse_with_an_actionable_error() {
    let policy = TargetPolicyConfig::default();
    let error = check_startup_inventory_with(&policy, || {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    })
    .unwrap_err();
    assert!(error.to_string().contains("AF_NETLINK"));
    assert!(check_startup_inventory_with(&policy, || Ok(Vec::new())).is_err());
    assert!(
        check_startup_inventory_with(&policy, || Ok(vec!["127.0.0.1".parse().unwrap()])).is_ok()
    );
    let opted_in = TargetPolicyConfig {
        profile: TargetPolicyProfile::FullVpnEgress,
        allow_local_network: true,
        ..Default::default()
    };
    check_startup_inventory_with(&opted_in, || {
        panic!("unused inventory must not be required for a fully opted-in lab")
    })
    .unwrap();
}
