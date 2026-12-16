//! Whether a tunnel rebuild must rewrite the persistent kill-switch policy.
//!
//! Without a network the service retries a rebuild up to once a second, for
//! as long as the network stays away (`aegis-client` `windows_rebuild`). Each
//! attempt used to remove and re-add every persistent and boot-time WFP
//! filter, a write to the BFE persistent store each time. Review 0354: the
//! attempt now keeps the policy when the machine still holds exactly what
//! this process armed last: the provider names this executable, the relay
//! endpoint permits are the same pins, the filter count is unchanged and no
//! filter is disabled. Anything else (first attempt, other owner, removed or
//! partial policy, other pins) rewrites it. The decision has no `windows-sys`
//! dependency, so its tests run on every platform.

use std::collections::BTreeSet;
use std::net::SocketAddr;

/// What one successful arm of this process wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Armed {
    pins: BTreeSet<SocketAddr>,
    filters: usize,
}

impl Armed {
    /// `filters` is the persistent and boot-time filter count the arm added.
    pub fn new(pins: &[SocketAddr], filters: usize) -> Self {
        Self {
            pins: pins.iter().copied().collect(),
            filters,
        }
    }
}

/// The persistent and boot-time policy of the product provider as read now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Observed {
    /// The provider's owner blob names this executable.
    pub owned: bool,
    /// Persistent and boot-time filters of the provider.
    pub filters: usize,
    /// Of those, the disabled ones.
    pub disabled: usize,
    /// Address and port of every persistent permit that pins both.
    pub relay_endpoints: BTreeSet<SocketAddr>,
}

/// True when `now` is still exactly what `last` armed for `pins`.
pub fn still_armed(last: Option<&Armed>, pins: &[SocketAddr], now: &Observed) -> bool {
    let Some(last) = last else {
        return false;
    };
    let wanted: BTreeSet<SocketAddr> = pins.iter().copied().collect();
    last.filters > 0
        && now.owned
        && now.disabled == 0
        && now.filters == last.filters
        && last.pins == wanted
        && now.relay_endpoints == wanted
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pins() -> Vec<SocketAddr> {
        vec![
            "198.51.100.7:443".parse().unwrap(),
            "[2001:db8::7]:443".parse().unwrap(),
        ]
    }

    fn armed() -> Armed {
        Armed::new(&pins(), 42)
    }

    fn intact() -> Observed {
        Observed {
            owned: true,
            filters: 42,
            disabled: 0,
            relay_endpoints: pins().into_iter().collect(),
        }
    }

    #[test]
    fn an_unchanged_policy_is_kept() {
        assert!(still_armed(Some(&armed()), &pins(), &intact()));
        let reordered: Vec<SocketAddr> = pins().into_iter().rev().collect();
        assert!(still_armed(Some(&armed()), &reordered, &intact()));
    }

    #[test]
    fn the_first_attempt_always_writes() {
        assert!(!still_armed(None, &pins(), &intact()));
    }

    #[test]
    fn another_owner_is_rewritten() {
        let now = Observed {
            owned: false,
            ..intact()
        };
        assert!(!still_armed(Some(&armed()), &pins(), &now));
    }

    #[test]
    fn a_removed_or_partial_policy_is_rewritten() {
        for filters in [0, 41, 43] {
            let now = Observed {
                filters,
                ..intact()
            };
            assert!(!still_armed(Some(&armed()), &pins(), &now), "{filters}");
        }
        let disabled = Observed {
            disabled: 1,
            ..intact()
        };
        assert!(!still_armed(Some(&armed()), &pins(), &disabled));
    }

    #[test]
    fn other_relay_endpoints_are_rewritten() {
        let mut moved = intact();
        moved.relay_endpoints.remove(&pins()[0]);
        moved
            .relay_endpoints
            .insert("198.51.100.8:443".parse().unwrap());
        assert!(!still_armed(Some(&armed()), &pins(), &moved));
        let other: Vec<SocketAddr> = vec!["198.51.100.9:443".parse().unwrap()];
        assert!(!still_armed(Some(&armed()), &other, &intact()));
    }

    #[test]
    fn an_empty_arm_is_never_kept() {
        let empty = Armed::new(&pins(), 0);
        let now = Observed {
            filters: 0,
            ..intact()
        };
        assert!(!still_armed(Some(&empty), &pins(), &now));
    }
}
