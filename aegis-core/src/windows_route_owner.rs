//! Per-install ownership of a Windows tunnel route.
//!
//! IP Helper deletes a route by interface, destination and next hop. Those
//! fields also match a route that another installation substituted, so they
//! are not ownership. Each journal preparation stores one generation, stamps
//! it into the route's preferred lifetime, and may delete only a live row
//! that still carries that stamp.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Durable owner of one route-journal preparation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallOwner {
    /// Random value in `1..=MAX_GENERATION`. Zero and `u32::MAX` are the
    /// lifetimes Windows uses for routes this preparation did not stamp.
    /// A journal from an older beta may hold a value up to `u32::MAX - 1`.
    pub generation: u64,
}

/// Windows keeps a preferred lifetime up to this value and reads anything
/// above it back as infinite, which is not a stamp.
const MAX_GENERATION: u32 = i32::MAX as u32;

pub const JOURNAL_SCHEMA: u32 = 3;
/// Beta journals before the owner record (`3ff3ac39` and older). Their routes
/// carry no stamp; recovery reads them instead of failing on missing fields.
pub const LEGACY_JOURNAL_SCHEMA: u32 = 2;

impl InstallOwner {
    pub fn generate() -> Self {
        loop {
            let generation = rand::random::<u32>() & MAX_GENERATION;
            let owner = Self {
                generation: u64::from(generation),
            };
            if owner.stamp().is_some() {
                return owner;
            }
        }
    }

    /// Preferred-lifetime value written on every route this preparation creates.
    pub fn stamp(self) -> Option<u32> {
        u32::try_from(self.generation)
            .ok()
            .filter(|value| (1..u32::MAX).contains(value))
    }
}

/// Route identity stored in the journal, including the generation it was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordedRoute {
    pub luid: u64,
    pub prefix_address: IpAddr,
    pub prefix_length: u8,
    pub next_hop: IpAddr,
    pub scope_id: u32,
    pub metric: u32,
    pub owner_generation: u64,
}

/// Live IP Helper readback. The delete key is only a subset of these fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteObservation {
    pub luid: u64,
    pub prefix_address: IpAddr,
    pub prefix_length: u8,
    pub next_hop: IpAddr,
    pub scope_id: u32,
    pub metric: u32,
    pub preferred_lifetime: u32,
    pub valid_lifetime: u32,
    pub immortal: bool,
    pub protocol_netmgmt: bool,
}

/// True only when this preparation's owner record still matches the live row.
/// The same destination and gateway are not enough.
#[must_use]
pub fn removal_authorized(
    owner: InstallOwner,
    recorded: RecordedRoute,
    observed: RouteObservation,
) -> bool {
    let Some(stamp) = owner.stamp() else {
        return false;
    };
    recorded.owner_generation == owner.generation
        && observed.luid == recorded.luid
        && observed.prefix_address == recorded.prefix_address
        && observed.prefix_length == recorded.prefix_length
        && observed.next_hop == recorded.next_hop
        && observed.scope_id == recorded.scope_id
        && observed.metric == recorded.metric
        && observed.preferred_lifetime == stamp
        && observed.valid_lifetime == u32::MAX
        && observed.immortal
        && observed.protocol_netmgmt
}

/// A schema 2 journal recorded no owner. The old client created each row
/// with metric 0, network-management protocol and infinite valid and
/// preferred lifetimes. Every schema 3 row carries a finite stamp instead, so
/// this check never matches a route that a current install created.
#[must_use]
pub fn legacy_removal_authorized(recorded: RecordedRoute, observed: RouteObservation) -> bool {
    recorded.owner_generation == 0
        && recorded.metric == 0
        && observed.luid == recorded.luid
        && observed.prefix_address == recorded.prefix_address
        && observed.prefix_length == recorded.prefix_length
        && observed.next_hop == recorded.next_hop
        && observed.scope_id == recorded.scope_id
        && observed.metric == recorded.metric
        && observed.preferred_lifetime == u32::MAX
        && observed.valid_lifetime == u32::MAX
        && observed.protocol_netmgmt
}

/// What a journal entry proves about the live row with its delete key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof {
    /// Schema 3: the live row must carry this preparation's stamp.
    Stamp(InstallOwner),
    /// Schema 2 committed route: the exact unstamped row the old client wrote.
    Legacy,
    /// Schema 2 pending route: creation was never confirmed. Never delete.
    ReportOnly,
}

/// Recovery's decision for one journal entry after a live readback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// No live row has this delete key.
    Absent,
    /// The live row is proven to be this entry's row.
    Delete,
    /// A live row exists and is not proven to be ours. Leave it and report it.
    Leave,
}

#[must_use]
pub fn decide(
    proof: Proof,
    recorded: RecordedRoute,
    observed: Option<RouteObservation>,
) -> Decision {
    let Some(observed) = observed else {
        return Decision::Absent;
    };
    let proven = match proof {
        Proof::Stamp(owner) => removal_authorized(owner, recorded, observed),
        Proof::Legacy => legacy_removal_authorized(recorded, observed),
        Proof::ReportOnly => false,
    };
    if proven {
        Decision::Delete
    } else {
        Decision::Leave
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner() -> InstallOwner {
        InstallOwner {
            generation: 0x00A1_6E15,
        }
    }

    fn recorded() -> RecordedRoute {
        RecordedRoute {
            luid: 7,
            prefix_address: "192.0.2.7".parse().unwrap(),
            prefix_length: 32,
            next_hop: "0.0.0.0".parse().unwrap(),
            scope_id: 0,
            metric: 0,
            owner_generation: owner().generation,
        }
    }

    fn observed_owned() -> RouteObservation {
        let route = recorded();
        RouteObservation {
            luid: route.luid,
            prefix_address: route.prefix_address,
            prefix_length: route.prefix_length,
            next_hop: route.next_hop,
            scope_id: route.scope_id,
            metric: route.metric,
            preferred_lifetime: owner().stamp().unwrap(),
            valid_lifetime: u32::MAX,
            immortal: true,
            protocol_netmgmt: true,
        }
    }

    #[test]
    fn destination_and_gateway_alone_do_not_authorize_removal() {
        let mut observed = observed_owned();
        observed.preferred_lifetime = u32::MAX;
        assert_eq!(observed.prefix_address, recorded().prefix_address);
        assert_eq!(observed.next_hop, recorded().next_hop);
        assert!(!removal_authorized(owner(), recorded(), observed));
    }

    /// Windows keeps a preferred lifetime up to `i32::MAX` and returns
    /// `u32::MAX` for anything above it, so a larger stamp never reads back.
    #[test]
    fn generated_owners_fit_the_lifetime_that_windows_keeps() {
        for _ in 0..256 {
            let generation = InstallOwner::generate().generation;
            assert!((1..=0x7fff_ffff).contains(&generation), "{generation:#x}");
        }
    }

    #[test]
    fn another_install_stamp_is_not_this_owner() {
        let mut observed = observed_owned();
        observed.preferred_lifetime = 0x00B0_B0B0;
        assert!(!removal_authorized(owner(), recorded(), observed));
        let mut foreign = recorded();
        foreign.owner_generation = 0x00B0_B0B0;
        assert!(!removal_authorized(owner(), foreign, observed_owned()));
    }

    #[test]
    fn matching_owner_record_authorizes_removal() {
        assert!(removal_authorized(owner(), recorded(), observed_owned()));
    }

    #[test]
    fn zero_and_infinite_lifetimes_are_not_owners() {
        assert!(InstallOwner { generation: 0 }.stamp().is_none());
        assert!(InstallOwner {
            generation: u64::from(u32::MAX)
        }
        .stamp()
        .is_none());
        assert!(InstallOwner {
            generation: u64::from(u32::MAX) + 1
        }
        .stamp()
        .is_none());
        assert_eq!(owner().stamp(), Some(0x00A1_6E15));
        for _ in 0..32 {
            assert!(InstallOwner::generate().stamp().is_some());
        }
    }

    #[test]
    fn a_different_gateway_or_metric_blocks_removal() {
        let mut observed = observed_owned();
        observed.next_hop = "192.0.2.9".parse().unwrap();
        assert!(!removal_authorized(owner(), recorded(), observed));
        observed = observed_owned();
        observed.metric = 1;
        assert!(!removal_authorized(owner(), recorded(), observed));
        observed = observed_owned();
        observed.immortal = false;
        assert!(!removal_authorized(owner(), recorded(), observed));
        observed = observed_owned();
        observed.protocol_netmgmt = false;
        assert!(!removal_authorized(owner(), recorded(), observed));
        observed = observed_owned();
        observed.valid_lifetime = owner().stamp().unwrap();
        assert!(!removal_authorized(owner(), recorded(), observed));
    }

    fn legacy_recorded() -> RecordedRoute {
        RecordedRoute {
            owner_generation: 0,
            ..recorded()
        }
    }

    fn observed_legacy() -> RouteObservation {
        RouteObservation {
            preferred_lifetime: u32::MAX,
            immortal: false,
            ..observed_owned()
        }
    }

    #[test]
    fn legacy_row_is_released_only_in_its_exact_unstamped_shape() {
        assert!(legacy_removal_authorized(
            legacy_recorded(),
            observed_legacy()
        ));
        // A current install's row always carries a finite stamp.
        assert!(!legacy_removal_authorized(
            legacy_recorded(),
            observed_owned()
        ));
        // A schema 3 record never takes the legacy path.
        assert!(!legacy_removal_authorized(recorded(), observed_legacy()));
        let mut observed = observed_legacy();
        observed.next_hop = "192.0.2.9".parse().unwrap();
        assert!(!legacy_removal_authorized(legacy_recorded(), observed));
        observed = observed_legacy();
        observed.valid_lifetime = 600;
        assert!(!legacy_removal_authorized(legacy_recorded(), observed));
        observed = observed_legacy();
        observed.protocol_netmgmt = false;
        assert!(!legacy_removal_authorized(legacy_recorded(), observed));
        observed = observed_legacy();
        observed.metric = 5;
        assert!(!legacy_removal_authorized(legacy_recorded(), observed));
    }

    #[test]
    fn decisions_delete_only_a_proven_row_and_leave_every_other_row() {
        assert_eq!(
            decide(Proof::Stamp(owner()), recorded(), None),
            Decision::Absent
        );
        assert_eq!(
            decide(Proof::Stamp(owner()), recorded(), Some(observed_owned())),
            Decision::Delete
        );
        // Windows dropping or normalizing the stamp leaves the row in place.
        let mut normalized = observed_owned();
        normalized.preferred_lifetime = u32::MAX;
        assert_eq!(
            decide(Proof::Stamp(owner()), recorded(), Some(normalized)),
            Decision::Leave
        );
        assert_eq!(
            decide(Proof::Legacy, legacy_recorded(), Some(observed_legacy())),
            Decision::Delete
        );
        assert_eq!(
            decide(Proof::Legacy, legacy_recorded(), Some(observed_owned())),
            Decision::Leave
        );
        assert_eq!(
            decide(
                Proof::ReportOnly,
                legacy_recorded(),
                Some(observed_legacy())
            ),
            Decision::Leave
        );
        assert_eq!(
            decide(Proof::ReportOnly, legacy_recorded(), None),
            Decision::Absent
        );
    }
}
