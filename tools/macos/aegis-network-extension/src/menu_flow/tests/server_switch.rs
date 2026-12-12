//! An invitation of another server replaces the identity; the profile saved
//! for the old server stays. Connect has to rewrite that one idle profile.
//!
//! The runner here keeps real `NETunnelProviderManager` objects and answers
//! each verb with the host's own decisions (`listing`, `host_policy`,
//! `save_target`, `apply_intent`, `verify_reloaded`, `OwnedTarget::resolve`).
//! Only the preference store and the tunnel status are simulated.
use super::*;
use crate::{
    configuration::{saved_provider_intent, LanAccess},
    manager::{
        apply_intent, fresh_owner_generation, listing, save_target, saveable_manager,
        verify_reloaded, OwnedTarget, ProfileIntent, SaveCandidate, SaveMode, SaveTarget,
    },
    profile_terms::host_policy,
};
use objc2::{msg_send, rc::Retained, AnyThread};
use objc2_foundation::NSString;
use objc2_network_extension::{NETunnelProviderManager, NETunnelProviderProtocol};

const OLD: &str = "192.0.2.10";
const NEW: &str = "198.51.100.20";
const DISCONNECTED: isize = 1;
const CONNECTED: isize = 3;

struct Saved {
    manager: Retained<NETunnelProviderManager>,
    status: isize,
}

struct Mac {
    profiles: Vec<Saved>,
    held: ProfileTerms,
    /// The store keeps the old profile although the save reported success.
    save_is_lost: bool,
    calls: Vec<String>,
}

fn held(relay: &str) -> ProfileTerms {
    ProfileTerms {
        relay: format!("{relay}:443").parse().unwrap(),
        dns: vec!["198.19.255.2".parse().unwrap()],
        mtu: 1280,
        profile_sha256: "c".repeat(64),
    }
}

fn saved_for(relay: &str, lan_access: LanAccess, status: isize) -> Saved {
    let manager = saveable_manager(&ProfileIntent {
        provider_id: PROVIDER_ID.into(),
        owner_generation: fresh_owner_generation(),
        policy: held(relay).policy().unwrap(),
        lan_access,
    })
    .unwrap();
    Saved { manager, status }
}

fn protocol(manager: &NETunnelProviderManager) -> Retained<NETunnelProviderProtocol> {
    unsafe { manager.protocolConfiguration() }
        .unwrap()
        .downcast()
        .unwrap()
}

/// What the saved profile names: relay, LAN choice, owner generation.
fn names(manager: &NETunnelProviderManager) -> (String, LanAccess, String) {
    let listed = listing(manager);
    assert!(listed.intent_valid);
    let relay = saved_provider_intent(&protocol(manager))
        .unwrap()
        .policy
        .relay();
    (
        relay.to_string(),
        listed.lan_access,
        listed.owner_generation.unwrap(),
    )
}

/// Another application's VPN, which no verb may touch.
fn foreign() -> Saved {
    let manager = saved_for(OLD, LanAccess::Allow, DISCONNECTED).manager;
    unsafe {
        let protocol: Retained<NETunnelProviderProtocol> =
            msg_send![NETunnelProviderProtocol::alloc(), init];
        protocol.setProviderBundleIdentifier(Some(&NSString::from_str("org.example.other.vpn")));
        protocol.setServerAddress(Some(&NSString::from_str("203.0.113.5")));
        manager.setProtocolConfiguration(Some(&protocol));
        manager.setLocalizedDescription(Some(&NSString::from_str("Other")));
    }
    Saved {
        manager,
        status: DISCONNECTED,
    }
}

impl Mac {
    /// The identity of `NEW` is installed; `profiles` is what macOS keeps.
    fn joined_new_server(profiles: Vec<Saved>) -> Self {
        Self {
            profiles,
            held: held(NEW),
            save_is_lost: false,
            calls: Vec::new(),
        }
    }

    fn count(&self, name: &str) -> usize {
        self.calls.iter().filter(|call| *call == name).count()
    }

    fn own(&self) -> Vec<&Saved> {
        self.profiles
            .iter()
            .filter(|saved| {
                unsafe { protocol(&saved.manager).providerBundleIdentifier() }
                    .is_some_and(|id| id.to_string() == PROVIDER_ID)
            })
            .collect()
    }

    fn intent(&self, generation: &str, relay: IpAddr, lan_access: LanAccess) -> ProfileIntent {
        let (_, policy) = host_policy(Ok(Reply::ProfileTerms(self.held.clone())), relay).unwrap();
        ProfileIntent {
            provider_id: PROVIDER_ID.into(),
            owner_generation: generation.into(),
            policy,
            lan_access,
        }
    }

    fn list(&self) -> Run {
        let lines: Vec<ProfileLine> = self
            .own()
            .iter()
            .enumerate()
            .map(|(index, saved)| {
                let listed = listing(&saved.manager);
                ProfileLine {
                    lan_access: listed.lan_access,
                    index,
                    owner_generation: listed.owner_generation,
                    scutil_service_id: None,
                    intent_valid: listed.intent_valid,
                    enabled: listed.enabled,
                    on_demand_enabled: listed.on_demand_enabled,
                    native_vpn_status: saved.status,
                }
            })
            .collect();
        list(&lines)
    }

    fn save(&mut self, relay: IpAddr, replace: bool, lan_access: LanAccess) -> Run {
        let generation = fresh_owner_generation();
        let intent = self.intent(&generation, relay, lan_access);
        let candidates: Vec<SaveCandidate> = self
            .profiles
            .iter()
            .map(|saved| SaveCandidate {
                same_provider: unsafe { protocol(&saved.manager).providerBundleIdentifier() }
                    .is_some_and(|id| id.to_string() == PROVIDER_ID),
                idle: saved.status <= DISCONNECTED,
                stale: false,
            })
            .collect();
        let mode = if replace {
            SaveMode::ReplaceExisting
        } else {
            SaveMode::New
        };
        let index = match save_target(&candidates, mode) {
            Ok(SaveTarget::Create) => {
                self.profiles.push(Saved {
                    manager: saveable_manager(&intent).unwrap(),
                    status: DISCONNECTED,
                });
                self.profiles.len() - 1
            }
            Ok(SaveTarget::Replace(index)) => index,
            Err(code) => {
                return failed_run(
                    2,
                    &format!("owner_generation={generation} saved=false\n"),
                    &format!("owner_generation={generation} {code}\n"),
                )
            }
        };
        if !self.save_is_lost {
            apply_intent(&self.profiles[index].manager, &intent).unwrap();
            verify_reloaded(&intent, &self.profiles[index].manager).unwrap();
        }
        saved(&generation)
    }

    /// `--connect`: the one own profile, held to the provider's terms.
    fn connect(&mut self, generation: &str, relay: IpAddr) -> Run {
        let target = OwnedTarget::Terms(self.intent(generation, relay, LanAccess::Block));
        let own = self.own();
        assert_eq!(own.len(), 1, "the flow refuses other counts before this");
        match target.resolve(&own[0].manager) {
            Ok(_) => started(generation),
            Err(code) => failed_run(2, "", &format!("owner_generation={generation} {code}\n")),
        }
    }
}

impl Runner for Mac {
    fn host(&mut self, verb: &HostVerb, _on_stderr: &mut dyn FnMut(&str)) -> Run {
        self.calls.push(verb.name().into());
        match verb {
            HostVerb::FilterStatus => filter("ok", 0, "open"),
            HostVerb::ProfileTerms => ok_run(&json(&Reply::ProfileTerms(self.held.clone()))),
            HostVerb::List => self.list(),
            HostVerb::SaveProfile {
                relay,
                replace_existing,
                lan_access,
            } => self.save(*relay, *replace_existing, *lan_access),
            HostVerb::Connect {
                owner_generation,
                relay,
            } => self.connect(owner_generation, *relay),
            other => panic!("unexpected verb {}", other.name()),
        }
    }

    fn extension_list(&mut self) -> Run {
        ok_run("")
    }
}

#[test]
fn connect_rewrites_the_one_idle_profile_of_the_old_server() {
    for lan in [LanAccess::Allow, LanAccess::Block] {
        let mut mac = Mac::joined_new_server(vec![foreign(), saved_for(OLD, lan, DISCONNECTED)]);
        let (_, _, before) = names(&mac.profiles[1].manager);
        // The step after joining leaves the profile and does not connect.
        assert!(save_enrolled_profile(&mut mac).ok);
        assert_eq!(mac.count("connect"), 0);

        let outcome = connect(&mut mac);
        assert!(outcome.ok, "{lan:?} {outcome:?}");
        assert_eq!(mac.profiles.len(), 2, "rewritten in place, none added");
        let (relay, kept, after) = names(&mac.profiles[1].manager);
        assert_eq!((relay.as_str(), kept), (NEW, lan));
        assert_ne!(before, after);
        assert_eq!(mac.count("save-profile --replace-existing"), 1);
        let other = &mac.profiles[0].manager;
        let address = unsafe { protocol(other).serverAddress() };
        assert_eq!(address.unwrap().to_string(), "203.0.113.5");
        let name = unsafe { other.localizedDescription() };
        assert_eq!(name.unwrap().to_string(), "Other");

        // The next Connect starts the rewritten profile as it is.
        assert!(connect(&mut mac).ok);
        assert_eq!(mac.count("save-profile --replace-existing"), 1);
    }
}

#[test]
fn a_running_tunnel_of_the_old_server_is_not_rewritten() {
    let mut mac = Mac::joined_new_server(vec![saved_for(OLD, LanAccess::Block, CONNECTED)]);
    let before = names(&mac.profiles[0].manager);
    let outcome = connect(&mut mac);
    assert!(!outcome.ok);
    assert!(
        outcome.message.contains("existing_profile_not_idle"),
        "{}",
        outcome.message
    );
    assert_eq!(names(&mac.profiles[0].manager), before);
    assert_eq!(mac.count("connect"), 1);
}

#[test]
fn two_profiles_are_refused_and_neither_is_rewritten() {
    let mut mac = Mac::joined_new_server(vec![
        saved_for(OLD, LanAccess::Allow, DISCONNECTED),
        saved_for(NEW, LanAccess::Allow, DISCONNECTED),
    ]);
    let before: Vec<_> = mac.profiles.iter().map(|p| names(&p.manager)).collect();
    let outcome = connect(&mut mac);
    assert!(!outcome.ok);
    assert!(
        outcome.message.starts_with("More than one Frivane"),
        "{}",
        outcome.message
    );
    let after: Vec<_> = mac.profiles.iter().map(|p| names(&p.manager)).collect();
    assert_eq!(before, after);
    assert_eq!(mac.count("save-profile --replace-existing"), 0);
    assert_eq!(mac.count("connect"), 0);
}

#[test]
fn a_profile_that_still_names_the_old_server_is_rewritten_once_and_explained() {
    let mut mac = Mac::joined_new_server(vec![saved_for(OLD, LanAccess::Allow, DISCONNECTED)]);
    mac.save_is_lost = true;
    let outcome = connect(&mut mac);
    assert!(!outcome.ok);
    assert_eq!(mac.count("save-profile --replace-existing"), 1);
    assert_eq!(mac.count("connect"), 2);
    assert!(
        outcome
            .message
            .contains("does not match your current server")
            && !outcome.message.contains("More than one"),
        "{}",
        outcome.message
    );
}

/// A rewrite the host could not verify never starts the tunnel.
#[test]
fn an_unverified_rewrite_does_not_connect() {
    let mut fake = Fake::new(vec![
        ("filter-status", filter("ok", 0, "open")),
        ("profile-terms", terms()),
        ("list", list(&[profile(true, DISCONNECTED)])),
        (
            "connect",
            failed_run(
                2,
                "",
                &format!("owner_generation={GENERATION} exact_owned_profile_required\n"),
            ),
        ),
        (
            "save-profile --replace-existing",
            failed_run(
                2,
                "owner_generation=new saved=unknown\n",
                "owner_generation=new profile_flags_not_persisted\n",
            ),
        ),
    ]);
    assert!(!connect(&mut fake).ok);
    assert!(fake.script.is_empty());
    assert_eq!(fake.names().iter().filter(|n| *n == "--connect").count(), 1);
}

/// The count an owned verb sees when it loads the profiles itself.
#[test]
fn an_owned_verb_names_several_profiles_only_when_there_are_several() {
    use crate::manager::one_owned;
    assert_eq!(one_owned(1), Ok(()));
    assert_eq!(one_owned(0), Err("exact_owned_profile_required"));
    for count in [2, 3] {
        assert_eq!(one_owned(count), Err("multiple_provider_profiles_refused"));
    }
}
