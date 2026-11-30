use super::*;
use crate::{
    host_lifecycle::parse_host_args,
    manager::{saveable_manager, ProfileIntent},
    policy::FullWide,
};
use objc2::{rc::Retained, runtime::AnyObject};
use objc2_foundation::{NSMutableDictionary, NSString};

fn saved(lan_access: LanAccess) -> Retained<NETunnelProviderManager> {
    let policy = FullWide::new(
        "192.0.2.10".parse().unwrap(),
        vec!["198.19.255.2".parse().unwrap()],
        1280,
    )
    .unwrap();
    saveable_manager(&ProfileIntent {
        provider_id: PROVIDER_ID.into(),
        owner_generation: "generation-1".into(),
        lan_access,
        policy,
    })
    .unwrap()
}

fn protocol(manager: &NETunnelProviderManager) -> Retained<NETunnelProviderProtocol> {
    unsafe { manager.protocolConfiguration() }
        .unwrap()
        .downcast::<NETunnelProviderProtocol>()
        .unwrap()
}

/// The profile of an older build: the same payload, other protocol flags.
fn stale(lan_access: LanAccess) -> Retained<NETunnelProviderManager> {
    let manager = saved(lan_access);
    unsafe { protocol(&manager).setIncludeAllNetworks(false) };
    manager
}

fn payload(manager: &NETunnelProviderManager, key: &str, value: Option<&str>) {
    let protocol = protocol(manager);
    let config = unsafe { protocol.providerConfiguration() }.unwrap();
    let changed = NSMutableDictionary::dictionaryWithDictionary(&config);
    let key = NSString::from_str(key);
    match value {
        Some(value) => {
            let value = NSString::from_str(value);
            let value: &AnyObject = &value;
            changed.insert(&*key, value);
        }
        None => changed.removeObjectForKey(&key),
    }
    unsafe { protocol.setProviderConfiguration(Some(&changed)) };
}

#[test]
fn only_an_enabled_profile_with_the_known_payload_and_other_flags_is_stale() {
    for lan in [LanAccess::Block, LanAccess::Allow] {
        assert!(is_stale(&stale(lan), lan), "{lan:?}");
        // The profile this build saves is not rewritten.
        assert!(!is_stale(&saved(lan), lan));
    }
    // A five-key profile without `lan_access` reads as Block, as in Connect.
    let legacy = stale(LanAccess::Block);
    payload(&legacy, "lan_access", None);
    assert!(is_stale(&legacy, LanAccess::Block));
    // Any choice the menu did not see.
    assert!(!is_stale(&stale(LanAccess::Allow), LanAccess::Block));
    let manager = stale(LanAccess::Block);
    unsafe { manager.setEnabled(false) };
    assert!(!is_stale(&manager, LanAccess::Block), "not selected");
    let manager = stale(LanAccess::Block);
    unsafe { manager.setOnDemandEnabled(true) };
    assert!(!is_stale(&manager, LanAccess::Block), "on-demand");
    // Another provider's protocol is refused by the target, not here; a
    // profile without a protocol is nothing to rewrite.
    let manager = stale(LanAccess::Block);
    unsafe { manager.setProtocolConfiguration(None) };
    assert!(!is_stale(&manager, LanAccess::Block));
}

#[test]
fn a_payload_this_build_does_not_write_is_left_alone() {
    let changes: [(&str, Option<&str>); 6] = [
        ("schema", Some("aegis-ne-profile-v2")),
        ("schema", None),
        ("relay", None),
        ("owner_generation", None),
        ("mtu", None),
        ("later_key", Some("value")),
    ];
    for (key, value) in changes {
        let manager = stale(LanAccess::Block);
        payload(&manager, key, value);
        assert!(!is_stale(&manager, LanAccess::Block), "{key} {value:?}");
    }
    let manager = stale(LanAccess::Block);
    unsafe { protocol(&manager).setProviderConfiguration(None) };
    assert!(!is_stale(&manager, LanAccess::Block));
}

#[test]
fn the_verb_takes_exactly_the_provider_the_relay_and_the_lan_choice() {
    let parse = |tail: &[&str]| {
        let mut args = vec!["host".to_owned(), REWRITE_STALE_FLAG.to_owned()];
        args.extend(tail.iter().map(|arg| arg.to_string()));
        parse_host_args(&args)
    };
    for lan_access in [LanAccess::Block, LanAccess::Allow] {
        assert_eq!(
            parse(&[PROVIDER_ID, "192.0.2.1", "--lan", lan_access.code()]),
            Ok(HostCommand::RewriteStaleProfile {
                relay: "192.0.2.1".parse().unwrap(),
                lan_access,
            })
        );
    }
    let p = PROVIDER_ID;
    for (tail, code) in [
        (&[][..], "rewrite_operands_required"),
        (&[p, "192.0.2.1"], "rewrite_operands_required"),
        (&[p, "192.0.2.1", "--lan"], "rewrite_operands_required"),
        (
            &[p, "192.0.2.1", "--lan", "allow", "--replace-existing"],
            "rewrite_operands_required",
        ),
        (
            &["--lan", "allow", p, "192.0.2.1"],
            "rewrite_operands_required",
        ),
        (
            &["dev.aegis.macos.Other", "192.0.2.1", "--lan", "allow"],
            "provider_id_mismatch",
        ),
        (
            &[p, "relay.example", "--lan", "allow"],
            "numeric_relay_required",
        ),
        (&[p, "192.0.2.1", "--lan", "ALLOW"], "lan_value_invalid"),
    ] {
        assert_eq!(parse(tail), Err(code), "{tail:?}");
    }
}
