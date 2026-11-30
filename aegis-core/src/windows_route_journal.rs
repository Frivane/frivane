//! Durable Windows route journal and its recovery, without IP Helper.
//!
//! `windows_tunnel::lifecycle` supplies file I/O and the machine mutex;
//! `windows_tunnel::network` supplies the native route table through
//! [`RouteRows`]. What recovery may delete, and what it must leave in place
//! and report, is decided here so it runs on every host's tests.
//!
//! Recovery never deletes a row it cannot prove it created, and it never
//! refuses forever because of such a row: the entry is reported and dropped.
//! An explicit disconnect, uninstall or abandoned upgrade removes the
//! persistent block whatever route recovery reports ([`release_then_unblock`]).

use crate::tunnel_policy::Prefix;
use crate::windows_route_owner::{
    decide, removal_authorized, Decision, InstallOwner, Proof, RecordedRoute, RouteObservation,
    JOURNAL_SCHEMA, LEGACY_JOURNAL_SCHEMA,
};
use serde::{Deserialize, Serialize};
use std::{io, net::IpAddr, path::PathBuf};

/// Journals hold at most this many committed routes.
pub const MAX_ROUTES: usize = 260;

fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// One tunnel or relay route, as recorded before native creation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub luid: u64,
    pub index: u32,
    pub prefix: Prefix,
    pub next_hop: IpAddr,
    pub scope_id: u32,
    pub metric: u32,
    /// Generation from the journal preparation that created this row. Zero is
    /// not an owner: a schema 2 journal or a route that was never begun.
    /// Omitted when zero, so a schema 2 journal keeps its original shape.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub owner_generation: u64,
}

impl Route {
    pub fn owner(&self) -> InstallOwner {
        InstallOwner {
            generation: self.owner_generation,
        }
    }

    pub fn recorded(&self) -> RecordedRoute {
        RecordedRoute {
            luid: self.luid,
            prefix_address: self.prefix.address,
            prefix_length: self.prefix.length,
            next_hop: self.next_hop,
            scope_id: self.scope_id,
            metric: self.metric,
            owner_generation: self.owner_generation,
        }
    }
}

/// The native route table, seen through the route delete key (interface,
/// destination prefix and next hop).
pub trait RouteRows {
    /// The live row with this route's delete key, if any.
    fn observe(&mut self, route: &Route) -> io::Result<Option<RouteObservation>>;
    /// Create the row stamped with `route`'s owner generation.
    fn create(&mut self, route: &Route) -> io::Result<()>;
    /// Delete the row with this delete key. `false` when none existed.
    fn delete(&mut self, route: &Route) -> io::Result<bool>;
}

/// Result of releasing one journal entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Release {
    /// The proven row was deleted.
    Removed,
    /// No row with the delete key was present.
    Absent,
    /// A row is present and is not proven to be this entry's. It was left.
    NotOwned,
    /// The proven row was deleted, and a row with the same key was present
    /// again at once. That new row was left. IP Helper has no conditional
    /// delete: a third party that replaced the row between the readback and
    /// the delete would also look like this.
    Reappeared,
}

/// Create `route` with its owner stamp. The key must be absent first: an
/// identical row is never adopted, because recovery would later delete it.
/// After creation the caller (holding the machine mutex) owns the row at this
/// key. It is kept only when the readback carries the stamp; otherwise it is
/// deleted before the error returns, so no unproven row survives the call.
pub fn install_owned(rows: &mut impl RouteRows, route: &Route) -> io::Result<()> {
    let owner = route.owner();
    if owner.stamp().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "route has no install owner",
        ));
    }
    if rows.observe(route)?.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "capture route already exists; refusing to adopt it",
        ));
    }
    rows.create(route)?;
    let problem = match rows.observe(route) {
        Ok(Some(observed)) if removal_authorized(owner, route.recorded(), observed) => {
            return Ok(())
        }
        Ok(Some(observed)) => io::Error::new(
            io::ErrorKind::InvalidData,
            format!("route owner stamp was not retained: {observed:?}"),
        ),
        Ok(None) => io::Error::new(
            io::ErrorKind::NotFound,
            "created route was not present on readback",
        ),
        Err(error) => error,
    };
    match rows.delete(route) {
        Ok(_) => Err(io::Error::new(
            problem.kind(),
            format!("{problem}; the new row was removed"),
        )),
        Err(cleanup) => Err(io::Error::new(
            problem.kind(),
            format!("{problem}; removing the new row also failed: {cleanup}"),
        )),
    }
}

/// Delete the row only when `proof` holds for the live readback.
pub fn release_owned(
    rows: &mut impl RouteRows,
    route: &Route,
    proof: Proof,
) -> io::Result<Release> {
    // Read, decide and delete back to back. The delete key ignores the
    // stamp, so the readback is the only ownership evidence.
    let observed = rows.observe(route)?;
    match decide(proof, route.recorded(), observed) {
        Decision::Absent => Ok(Release::Absent),
        Decision::Leave => Ok(Release::NotOwned),
        Decision::Delete => {
            let deleted = rows.delete(route)?;
            if rows.observe(route)?.is_some() {
                return Ok(Release::Reappeared);
            }
            Ok(if deleted {
                Release::Removed
            } else {
                Release::Absent
            })
        }
    }
}

/// Durable route intent. Schema 3 has one owner per preparation; schema 2
/// (no owner, no route generations) is read for recovery only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub schema: u32,
    /// One owner for this preparation; every route carries its generation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<InstallOwner>,
    /// Routes whose native creation returned success and whose ownership was
    /// then durably recorded.
    pub routes: Vec<Route>,
    /// The route being created.
    #[serde(default)]
    pub pending: Option<Route>,
    /// Deletion was durably announced.
    #[serde(default)]
    pub removing: Option<Route>,
}

fn invalid_journal() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid Windows route journal")
}

impl Journal {
    pub fn with_owner(owner: InstallOwner) -> Self {
        Self {
            schema: JOURNAL_SCHEMA,
            owner: Some(owner),
            routes: Vec::new(),
            pending: None,
            removing: None,
        }
    }

    pub fn fresh() -> Self {
        Self::with_owner(InstallOwner::generate())
    }

    /// Parse and validate. Every refusal is `InvalidData`.
    pub fn parse(bytes: &[u8]) -> io::Result<Self> {
        let journal: Self = serde_json::from_slice(bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        journal.validate()?;
        Ok(journal)
    }

    pub fn to_bytes(&self) -> io::Result<Vec<u8>> {
        self.validate()?;
        serde_json::to_vec(self).map_err(io::Error::other)
    }

    pub fn is_legacy(&self) -> bool {
        self.schema == LEGACY_JOURNAL_SCHEMA
    }

    fn entries(&self) -> impl Iterator<Item = &Route> {
        self.routes
            .iter()
            .chain(self.pending.iter())
            .chain(self.removing.iter())
    }

    pub fn validate(&self) -> io::Result<()> {
        let generation = match (self.schema, self.owner) {
            (JOURNAL_SCHEMA, Some(owner)) if owner.stamp().is_some() => owner.generation,
            (LEGACY_JOURNAL_SCHEMA, None) => 0,
            _ => return Err(invalid_journal()),
        };
        if self.routes.len() > MAX_ROUTES || (self.pending.is_some() && self.removing.is_some()) {
            return Err(invalid_journal());
        }
        for route in self.entries() {
            let length = if route.prefix.address.is_ipv4() {
                32
            } else {
                128
            };
            if route.prefix.length > length
                || route.luid == 0
                || route.metric != 0
                || route.owner_generation != generation
            {
                return Err(invalid_journal());
            }
        }
        Ok(())
    }

    /// Record the route to create next. Only a schema 3 preparation creates.
    pub fn begin(&mut self, mut route: Route) -> io::Result<Route> {
        self.validate()?;
        let Some(owner) = self.owner.filter(|_| !self.is_legacy()) else {
            return Err(invalid_journal());
        };
        if self.pending.is_some() || self.removing.is_some() || self.routes.len() >= MAX_ROUTES {
            return Err(invalid_journal());
        }
        route.owner_generation = owner.generation;
        self.pending = Some(route.clone());
        self.validate()?;
        Ok(route)
    }

    pub fn commit(&mut self) -> io::Result<()> {
        self.validate()?;
        let route = self.pending.take().ok_or_else(invalid_journal)?;
        self.routes.push(route);
        self.validate()
    }

    pub fn begin_removal(&mut self) -> io::Result<Option<Route>> {
        self.validate()?;
        if self.pending.is_some() || self.removing.is_some() {
            return Err(invalid_journal());
        }
        let Some(route) = self.routes.pop() else {
            return Ok(None);
        };
        self.removing = Some(route.clone());
        self.validate()?;
        Ok(Some(route))
    }

    pub fn finish_removal(&mut self) -> io::Result<()> {
        self.validate()?;
        if self.removing.take().is_none() {
            return Err(invalid_journal());
        }
        self.validate()
    }

    fn committed_proof(&self) -> Proof {
        match self.owner {
            Some(owner) if !self.is_legacy() => Proof::Stamp(owner),
            _ => Proof::Legacy,
        }
    }

    fn pending_proof(&self) -> Proof {
        match self.owner {
            Some(owner) if !self.is_legacy() => Proof::Stamp(owner),
            // The old client could not prove a pending creation.
            _ => Proof::ReportOnly,
        }
    }
}

/// A live row recovery did not delete. It stays until reboot or manual
/// removal; recovery itself does not stop on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LeftRoute {
    pub route: Route,
    /// `pending` or `committed`.
    pub entry: &'static str,
    pub reason: &'static str,
}

/// Outcome of one completed recovery.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Recovery {
    /// Proven rows deleted now.
    pub removed: usize,
    /// Entries whose row was already gone.
    pub already_absent: usize,
    pub left_in_place: Vec<LeftRoute>,
    /// The journal was schema 2.
    pub legacy_schema: bool,
}

impl Recovery {
    /// Journal entries whose rows are gone now.
    pub fn recovered_routes(&self) -> usize {
        self.removed + self.already_absent
    }

    fn record(&mut self, route: Route, entry: &'static str, proof: Proof, release: Release) {
        let reason = match (release, proof) {
            (Release::Removed, _) => {
                self.removed += 1;
                return;
            }
            (Release::Absent, _) => {
                self.already_absent += 1;
                return;
            }
            (Release::Reappeared, _) => {
                self.removed += 1;
                "row_reappeared_after_delete"
            }
            (Release::NotOwned, Proof::Stamp(_)) => "owner_stamp_not_present",
            (Release::NotOwned, Proof::Legacy) => "legacy_row_changed",
            (Release::NotOwned, Proof::ReportOnly) => "legacy_pending_unproven",
        };
        self.left_in_place.push(LeftRoute {
            route,
            entry,
            reason,
        });
    }

    /// Log every row left in place. Recovery has already finished.
    pub fn log_left_in_place(&self, phase: &str) {
        for left in &self.left_in_place {
            tracing::warn!(
                phase,
                entry = left.entry,
                reason = left.reason,
                route = ?left.route,
                "Windows route left in place: not proven to be this install's"
            );
        }
    }
}

/// Recover every journal entry. `persist` writes the journal after each step,
/// so a failure keeps the remaining entries for a retry. Rows that cannot be
/// proven ours are left, reported and dropped from the journal.
pub fn recover(
    journal: &mut Journal,
    rows: &mut impl RouteRows,
    mut persist: impl FnMut(&Journal) -> io::Result<()>,
) -> io::Result<Recovery> {
    journal.validate()?;
    let mut report = Recovery {
        legacy_schema: journal.is_legacy(),
        ..Recovery::default()
    };
    if let Some(route) = journal.pending.clone() {
        let proof = journal.pending_proof();
        let release = release_owned(rows, &route, proof)?;
        report.record(route, "pending", proof, release);
        journal.pending = None;
        persist(journal)?;
    }
    let proof = journal.committed_proof();
    if let Some(route) = journal.removing.clone() {
        let release = release_owned(rows, &route, proof)?;
        report.record(route, "committed", proof, release);
        journal.finish_removal()?;
        persist(journal)?;
    }
    while let Some(route) = journal.begin_removal()? {
        persist(journal)?;
        let release = release_owned(rows, &route, proof)?;
        report.record(route, "committed", proof, release);
        journal.finish_removal()?;
        persist(journal)?;
    }
    Ok(report)
}

/// Route side of an explicit disconnect, uninstall or abandoned upgrade.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RouteRelease {
    /// Recovery finished; `routes_left_in_place` may still list rows.
    pub complete: bool,
    pub recovered_routes: usize,
    pub routes_left_in_place: Vec<LeftRoute>,
    pub legacy_journal: bool,
    /// Why recovery did not finish. The persistent block is removed anyway.
    pub error: Option<String>,
    /// A journal whose content was refused, moved aside for inspection so a
    /// later connect can prepare a new one.
    pub journal_quarantined: Option<PathBuf>,
    pub quarantine_error: Option<String>,
}

impl From<Recovery> for RouteRelease {
    fn from(recovery: Recovery) -> Self {
        Self {
            complete: true,
            recovered_routes: recovery.recovered_routes(),
            routes_left_in_place: recovery.left_in_place,
            legacy_journal: recovery.legacy_schema,
            ..Self::default()
        }
    }
}

/// An explicit disconnect, uninstall or abandoned upgrade must not keep the
/// user offline. Route recovery runs first; a journal whose content was
/// refused (`InvalidData`) is quarantined; then `unblock` removes the
/// persistent block whatever recovery reported. A crash or a plain service
/// stop never calls this, so the kill switch still holds for them.
pub fn release_then_unblock<T>(
    recover: impl FnOnce() -> io::Result<Recovery>,
    quarantine: impl FnOnce() -> io::Result<PathBuf>,
    unblock: impl FnOnce() -> io::Result<T>,
) -> (RouteRelease, io::Result<T>) {
    let release = match recover() {
        Ok(recovery) => RouteRelease::from(recovery),
        Err(error) => {
            let mut release = RouteRelease {
                error: Some(error.to_string()),
                ..RouteRelease::default()
            };
            if error.kind() == io::ErrorKind::InvalidData {
                match quarantine() {
                    Ok(path) => release.journal_quarantined = Some(path),
                    Err(error) => release.quarantine_error = Some(error.to_string()),
                }
            }
            release
        }
    };
    (release, unblock())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const GENERATION: u64 = 0x00A1_6E15;

    fn test_owner() -> InstallOwner {
        InstallOwner {
            generation: GENERATION,
        }
    }

    fn route(address: &str) -> Route {
        Route {
            luid: 7,
            index: 7,
            prefix: Prefix::parse(&format!("{address}/32")).unwrap(),
            next_hop: "192.0.2.1".parse().unwrap(),
            scope_id: 0,
            metric: 0,
            owner_generation: 0,
        }
    }

    fn owned(address: &str) -> Route {
        Route {
            owner_generation: GENERATION,
            ..route(address)
        }
    }

    type Key = (u64, IpAddr, u8, IpAddr);

    fn key(route: &Route) -> Key {
        (
            route.luid,
            route.prefix.address,
            route.prefix.length,
            route.next_hop,
        )
    }

    /// In-memory IP Helper: rows by delete key, with injectable Windows
    /// behaviour and failures.
    #[derive(Default)]
    struct Table {
        rows: BTreeMap<Key, RouteObservation>,
        /// Windows stores this preferred lifetime instead of the stamp.
        normalize_preferred: Option<u32>,
        /// A row with the same key appears right after each delete.
        reappear: bool,
        fail_observe: bool,
        fail_delete: bool,
        deletes: usize,
    }

    impl Table {
        fn observation(route: &Route, preferred: u32) -> RouteObservation {
            RouteObservation {
                luid: route.luid,
                prefix_address: route.prefix.address,
                prefix_length: route.prefix.length,
                next_hop: route.next_hop,
                scope_id: route.scope_id,
                metric: route.metric,
                preferred_lifetime: preferred,
                valid_lifetime: u32::MAX,
                immortal: preferred != u32::MAX,
                protocol_netmgmt: true,
            }
        }

        /// A row as the schema 2 client created it.
        fn put_legacy(&mut self, route: &Route) {
            self.rows
                .insert(key(route), Self::observation(route, u32::MAX));
        }

        /// A row stamped by some install.
        fn put_stamped(&mut self, route: &Route, stamp: u32) {
            self.rows
                .insert(key(route), Self::observation(route, stamp));
        }

        fn has(&self, route: &Route) -> bool {
            self.rows.contains_key(&key(route))
        }
    }

    impl RouteRows for Table {
        fn observe(&mut self, route: &Route) -> io::Result<Option<RouteObservation>> {
            if self.fail_observe {
                return Err(io::Error::from_raw_os_error(5));
            }
            Ok(self.rows.get(&key(route)).copied())
        }

        fn create(&mut self, route: &Route) -> io::Result<()> {
            if self.has(route) {
                return Err(io::Error::from_raw_os_error(5010));
            }
            let stamp = route.owner().stamp().unwrap();
            let preferred = self.normalize_preferred.unwrap_or(stamp);
            self.rows
                .insert(key(route), Self::observation(route, preferred));
            Ok(())
        }

        fn delete(&mut self, route: &Route) -> io::Result<bool> {
            if self.fail_delete {
                return Err(io::Error::from_raw_os_error(5));
            }
            self.deletes += 1;
            let removed = self.rows.remove(&key(route)).is_some();
            if self.reappear {
                self.put_stamped(route, 0x00B0_B0B0);
            }
            Ok(removed)
        }
    }

    fn no_persist(_: &Journal) -> io::Result<()> {
        Ok(())
    }

    #[test]
    fn journal_records_only_confirmed_routes() {
        let mut journal = Journal::with_owner(test_owner());
        let begun = journal.begin(route("192.0.2.7")).unwrap();
        assert_eq!(begun.owner_generation, GENERATION);
        assert!(journal.routes.is_empty());
        assert_eq!(journal.pending.as_ref().unwrap(), &begun);
        assert!(journal.begin(route("192.0.2.8")).is_err());
        journal.commit().unwrap();
        assert_eq!(journal.routes, vec![begun]);
        assert!(journal.pending.is_none());
        assert!(journal.removing.is_none());
        assert!(journal.commit().is_err());
    }

    #[test]
    fn removal_transition_does_not_leave_a_route_committed() {
        let mut journal = Journal::with_owner(test_owner());
        journal.begin(route("192.0.2.7")).unwrap();
        journal.commit().unwrap();
        let removing = journal.begin_removal().unwrap().unwrap();
        journal.validate().unwrap();
        assert!(journal.routes.is_empty());
        assert!(journal.removing.is_some());
        assert_eq!(removing.owner_generation, GENERATION);
        assert!(journal.begin(route("192.0.2.7")).is_err());
        journal.finish_removal().unwrap();
        assert!(journal.finish_removal().is_err());
        journal.validate().unwrap();
    }

    #[test]
    fn malformed_journals_are_refused_as_invalid_data() {
        let mut journal = Journal::with_owner(test_owner());
        journal.schema = 1;
        assert!(journal.validate().is_err());
        journal.schema = LEGACY_JOURNAL_SCHEMA;
        // A schema 2 journal never had an owner.
        assert!(journal.validate().is_err());
        journal.schema = JOURNAL_SCHEMA;
        journal.owner = None;
        assert!(journal.validate().is_err());
        journal.owner = Some(InstallOwner { generation: 0 });
        assert!(journal.validate().is_err());
        journal.owner = Some(test_owner());
        journal.begin(route("192.0.2.7")).unwrap();
        journal.pending.as_mut().unwrap().luid = 0;
        assert!(journal.validate().is_err());
        journal.pending.as_mut().unwrap().luid = 7;
        journal.pending.as_mut().unwrap().owner_generation = 1;
        assert!(journal.validate().is_err());
        for bytes in [&b"{"[..], b"{}", br#"{"schema":3,"routes":[],"extra":1}"#] {
            assert_eq!(
                Journal::parse(bytes).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    /// Exact shapes written by beta `3ff3ac39` (schema 2, no owner fields).
    const LEGACY_EMPTY: &[u8] = br#"{"schema":2,"routes":[],"pending":null,"removing":null}"#;
    const LEGACY_FULL: &[u8] = br#"{"schema":2,"routes":[{"luid":7,"index":7,"prefix":{"address":"192.0.2.7","length":32},"next_hop":"192.0.2.1","scope_id":0,"metric":0},{"luid":7,"index":7,"prefix":{"address":"192.0.2.8","length":32},"next_hop":"192.0.2.1","scope_id":0,"metric":0}],"pending":{"luid":7,"index":7,"prefix":{"address":"192.0.2.9","length":32},"next_hop":"192.0.2.1","scope_id":0,"metric":0},"removing":null}"#;

    #[test]
    fn schema_two_journals_are_read_with_default_owner_fields() {
        let empty = Journal::parse(LEGACY_EMPTY).unwrap();
        assert!(empty.is_legacy());
        assert_eq!(empty.owner, None);
        let full = Journal::parse(LEGACY_FULL).unwrap();
        assert_eq!(full.routes.len(), 2);
        assert!(full.entries().all(|route| route.owner_generation == 0));
        // Written back in the old shape: an old binary can still read it.
        let text = String::from_utf8(full.to_bytes().unwrap()).unwrap();
        assert!(!text.contains("owner"));
        assert_eq!(Journal::parse(text.as_bytes()).unwrap(), full);
        // A schema 2 journal never starts new routes.
        let mut legacy = empty.clone();
        assert!(legacy.begin(route("192.0.2.10")).is_err());
        // A schema 3 journal keeps the owner fields on disk.
        let mut current = Journal::with_owner(test_owner());
        current.begin(route("192.0.2.7")).unwrap();
        current.commit().unwrap();
        let text = String::from_utf8(current.to_bytes().unwrap()).unwrap();
        assert!(text.contains(r#""owner":{"generation":10579477}"#));
        assert!(text.contains(r#""owner_generation":10579477"#));
        assert_eq!(Journal::parse(text.as_bytes()).unwrap(), current);
    }

    #[test]
    fn schema_two_recovery_removes_exact_old_rows_and_never_traps() {
        let mut journal = Journal::parse(LEGACY_FULL).unwrap();
        let mut table = Table::default();
        // Old client's committed row: removed.
        table.put_legacy(&route("192.0.2.7"));
        // A current install's stamped row on the same key: never deleted.
        table.put_stamped(&route("192.0.2.8"), 0x00B0_B0B0);
        // Unconfirmed old pending row: never deleted, only reported.
        table.put_legacy(&route("192.0.2.9"));
        let mut writes = 0;
        let report = recover(&mut journal, &mut table, |_| {
            writes += 1;
            Ok(())
        })
        .unwrap();
        assert!(report.legacy_schema);
        assert_eq!(report.removed, 1);
        assert_eq!(report.already_absent, 0);
        assert!(!table.has(&route("192.0.2.7")));
        assert!(table.has(&route("192.0.2.8")));
        assert!(table.has(&route("192.0.2.9")));
        let left: Vec<_> = report
            .left_in_place
            .iter()
            .map(|left| {
                (
                    left.route.prefix.address.to_string(),
                    left.entry,
                    left.reason,
                )
            })
            .collect();
        assert_eq!(
            left,
            vec![
                ("192.0.2.9".into(), "pending", "legacy_pending_unproven"),
                ("192.0.2.8".into(), "committed", "legacy_row_changed"),
            ]
        );
        assert!(writes >= 3);
        assert!(journal.routes.is_empty() && journal.pending.is_none());
        assert!(journal.removing.is_none());
        // An empty schema 2 journal also recovers.
        let mut empty = Journal::parse(LEGACY_EMPTY).unwrap();
        assert_eq!(
            recover(&mut empty, &mut Table::default(), no_persist).unwrap(),
            Recovery {
                legacy_schema: true,
                ..Recovery::default()
            }
        );
    }

    #[test]
    fn unproven_pending_row_is_reported_and_does_not_block_recovery() {
        let mut journal = Journal::with_owner(test_owner());
        journal.begin(route("192.0.2.7")).unwrap();
        let mut table = Table::default();
        // Windows kept a different preferred lifetime on the pending row.
        table.put_stamped(&owned("192.0.2.7"), u32::MAX);
        let report = recover(&mut journal, &mut table, no_persist).unwrap();
        assert_eq!(report.left_in_place.len(), 1);
        assert_eq!(report.left_in_place[0].entry, "pending");
        assert_eq!(report.left_in_place[0].reason, "owner_stamp_not_present");
        assert!(journal.pending.is_none());
        assert!(table.has(&owned("192.0.2.7")));
        assert_eq!(table.deletes, 0);
        // A second recovery finds nothing left to do.
        assert_eq!(
            recover(&mut journal, &mut table, no_persist).unwrap(),
            Recovery::default()
        );
    }

    #[test]
    fn stamp_lost_after_creation_is_reported_not_fatal() {
        let mut journal = Journal::with_owner(test_owner());
        let mut table = Table::default();
        for address in ["192.0.2.7", "192.0.2.8"] {
            let begun = journal.begin(route(address)).unwrap();
            install_owned(&mut table, &begun).unwrap();
            journal.commit().unwrap();
        }
        // Later, Windows reports another preferred lifetime for one row.
        table.put_stamped(&owned("192.0.2.8"), 600);
        let report = recover(&mut journal, &mut table, no_persist).unwrap();
        assert_eq!(report.removed, 1);
        assert_eq!(report.left_in_place.len(), 1);
        assert_eq!(report.left_in_place[0].reason, "owner_stamp_not_present");
        assert!(!table.has(&owned("192.0.2.7")));
        assert!(table.has(&owned("192.0.2.8")));
        assert!(journal.routes.is_empty());
    }

    #[test]
    fn install_removes_its_new_row_when_the_stamp_readback_differs() {
        let mut table = Table {
            normalize_preferred: Some(u32::MAX),
            ..Table::default()
        };
        let error = install_owned(&mut table, &owned("192.0.2.7")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("the new row was removed"));
        assert!(!table.has(&owned("192.0.2.7")));
        // The pending entry left by the failed start clears on recovery.
        let mut journal = Journal::with_owner(test_owner());
        journal.begin(route("192.0.2.7")).unwrap();
        let report = recover(&mut journal, &mut table, no_persist).unwrap();
        assert_eq!(report.already_absent, 1);
        assert!(report.left_in_place.is_empty());
        assert!(journal.pending.is_none());
    }

    #[test]
    fn install_keeps_only_a_verified_new_row_and_never_adopts() {
        let mut table = Table::default();
        install_owned(&mut table, &owned("192.0.2.7")).unwrap();
        assert!(table.has(&owned("192.0.2.7")));
        // An identical existing row is not adopted.
        let error = install_owned(&mut table, &owned("192.0.2.7")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(table.deletes, 0);
        // No owner, no creation.
        let error = install_owned(&mut table, &route("192.0.2.8")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(!table.has(&route("192.0.2.8")));
        // A failed rollback is reported with the original problem.
        let mut failing = Table {
            normalize_preferred: Some(u32::MAX),
            fail_delete: true,
            ..Table::default()
        };
        let error = install_owned(&mut failing, &owned("192.0.2.9")).unwrap_err();
        assert!(error
            .to_string()
            .contains("removing the new row also failed"));
    }

    #[test]
    fn release_reports_a_row_that_reappears_after_delete() {
        let mut table = Table::default();
        install_owned(&mut table, &owned("192.0.2.7")).unwrap();
        table.reappear = true;
        assert_eq!(
            release_owned(&mut table, &owned("192.0.2.7"), Proof::Stamp(test_owner())).unwrap(),
            Release::Reappeared
        );
        let mut journal = Journal::with_owner(test_owner());
        journal.begin(route("192.0.2.8")).unwrap();
        journal.commit().unwrap();
        table.reappear = false;
        install_owned(&mut table, &owned("192.0.2.8")).unwrap();
        table.reappear = true;
        let report = recover(&mut journal, &mut table, no_persist).unwrap();
        assert_eq!(
            report.left_in_place[0].reason,
            "row_reappeared_after_delete"
        );
        // A foreign stamp is never deleted.
        let mut table = Table::default();
        table.put_stamped(&owned("192.0.2.7"), 0x00B0_B0B0);
        assert_eq!(
            release_owned(&mut table, &owned("192.0.2.7"), Proof::Stamp(test_owner())).unwrap(),
            Release::NotOwned
        );
        assert_eq!(table.deletes, 0);
    }

    #[test]
    fn failed_step_keeps_remaining_entries_for_a_retry() {
        let mut journal = Journal::with_owner(test_owner());
        let mut table = Table::default();
        for address in ["192.0.2.7", "192.0.2.8", "192.0.2.9"] {
            let begun = journal.begin(route(address)).unwrap();
            install_owned(&mut table, &begun).unwrap();
            journal.commit().unwrap();
        }
        let mut saved = journal.clone();
        let mut writes = 0;
        let error = recover(&mut journal, &mut table, |current| {
            writes += 1;
            if writes == 3 {
                return Err(io::Error::other("disk full"));
            }
            saved = current.clone();
            Ok(())
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "disk full");
        // The durable copy still names every route whose removal is unconfirmed.
        assert!(saved.removing.is_some() || !saved.routes.is_empty());
        let report = recover(&mut saved, &mut table, no_persist).unwrap();
        assert_eq!(report.recovered_routes() + report.left_in_place.len(), 2);
        assert!(table.rows.is_empty());
        // An unreadable table fails the step and keeps the journal unchanged.
        let mut journal = Journal::with_owner(test_owner());
        journal.begin(route("192.0.2.7")).unwrap();
        journal.commit().unwrap();
        let before = journal.clone();
        let mut broken = Table {
            fail_observe: true,
            ..Table::default()
        };
        let mut persisted = None;
        assert!(recover(&mut journal, &mut broken, |current| {
            persisted = Some(current.clone());
            Ok(())
        })
        .is_err());
        // Announced, not completed: the retry repeats the readback.
        let persisted = persisted.unwrap();
        assert_eq!(persisted.removing, before.routes.first().cloned());
    }

    #[test]
    fn explicit_disconnect_unblocks_whatever_route_recovery_reports() {
        let calls = std::cell::RefCell::new(Vec::new());
        let unblock = || {
            calls.borrow_mut().push("unblock");
            Ok(true)
        };
        // Success.
        let (release, unblocked) = release_then_unblock(
            || {
                Ok(Recovery {
                    removed: 2,
                    ..Recovery::default()
                })
            },
            || unreachable!("valid journal is not quarantined"),
            unblock,
        );
        assert!(release.complete && unblocked.unwrap());
        assert_eq!(release.recovered_routes, 2);
        // OS failure (or the machine mutex timing out): no quarantine, still unblocked.
        for error in [
            io::Error::from_raw_os_error(5),
            io::Error::new(io::ErrorKind::AlreadyExists, "recovery already active"),
        ] {
            let (release, unblocked) = release_then_unblock(
                || Err(error),
                || unreachable!("only refused content is quarantined"),
                unblock,
            );
            assert!(!release.complete && release.error.is_some());
            assert!(release.journal_quarantined.is_none());
            assert!(unblocked.unwrap());
        }
        // Refused journal content: quarantined, then unblocked.
        let (release, unblocked) = release_then_unblock(
            || Journal::parse(b"{").map(|_| Recovery::default()),
            || {
                calls.borrow_mut().push("quarantine");
                Ok(PathBuf::from("journal.refused"))
            },
            unblock,
        );
        assert_eq!(
            release.journal_quarantined,
            Some(PathBuf::from("journal.refused"))
        );
        assert!(unblocked.unwrap());
        // A failed quarantine is reported; unblock still runs.
        let (release, unblocked) = release_then_unblock(
            || Err(invalid_journal()),
            || Err(io::Error::from_raw_os_error(5)),
            unblock,
        );
        assert!(release.quarantine_error.is_some() && unblocked.unwrap());
        // A failed unblock is returned to the caller.
        let (_, unblocked) = release_then_unblock(
            || Ok(Recovery::default()),
            || unreachable!(),
            || Err::<bool, _>(io::Error::from_raw_os_error(5)),
        );
        assert!(unblocked.is_err());
        assert_eq!(
            *calls.borrow(),
            [
                "unblock",
                "unblock",
                "unblock",
                "quarantine",
                "unblock",
                "unblock"
            ]
        );
    }
}
