//! Generation transitions. A caller cannot clear a stored deny or enable a service.
use super::evr;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Pre,
    Post,
    Preun,
    Postun,
}

impl Step {
    pub fn parse(text: &str) -> Result<Self> {
        Ok(match text {
            "pre" => Self::Pre,
            "post" => Self::Post,
            "preun" => Self::Preun,
            "postun" => Self::Postun,
            _ => return Err(Error::Format),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Pre,
    Sealed,
    Erasing,
    Erased,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Intent {
    Install,
    Upgrade,
    Reinstall,
    Downgrade,
    Erase,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseAt {
    Pre,
    Post,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageId {
    pub name: String,
    pub epoch: u32,
    pub version: String,
    pub release: String,
    pub arch: String,
}

impl PackageId {
    pub fn new(name: &str, epoch: u32, version: &str, release: &str, arch: &str) -> Result<Self> {
        if name != "aegis-client" || arch != "x86_64" || !token(version) || !token(release) {
            return Err(Error::Format);
        }
        Ok(Self {
            name: name.into(),
            epoch,
            version: version.into(),
            release: release.into(),
            arch: arch.into(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub schema: u32,
    pub generation: u64,
    pub phase: Phase,
    pub intent: Intent,
    pub count: u32,
    pub name: String,
    pub epoch: u32,
    pub version: String,
    pub release: String,
    pub arch: String,
    pub deny_generation: Option<u64>,
    pub services_enabled: bool,
    pub lease_at: LeaseAt,
    pub helper_sha256: String,
}

impl Record {
    pub fn check(&self) -> Result<()> {
        if self.schema != 1
            || self.generation == 0
            || self.services_enabled
            || !count_matches(self.intent, self.count)
            || self.name != "aegis-client"
            || self.arch != "x86_64"
            || !token(&self.version)
            || !token(&self.release)
            || !hex64(&self.helper_sha256)
            || self.deny_generation.is_some_and(|n| n == 0)
            || matches!(self.phase, Phase::Erasing | Phase::Erased) && self.intent != Intent::Erase
            || !matches!(self.phase, Phase::Erasing | Phase::Erased) && self.intent == Intent::Erase
        {
            return Err(Error::Ownership);
        }
        Ok(())
    }

    fn package(&self) -> PackageId {
        PackageId {
            name: self.name.clone(),
            epoch: self.epoch,
            version: self.version.clone(),
            release: self.release.clone(),
            arch: self.arch.clone(),
        }
    }
}

pub struct Request<'a> {
    pub step: Step,
    pub count: u32,
    pub package: &'a PackageId,
    pub prior_deny: Option<u64>,
    pub helper_sha256: &'a str,
    pub lock_held: bool,
}

#[derive(Debug)]
pub enum Outcome {
    Keep(Record),
    Store(Record),
}

pub fn transition(current: Option<&Record>, request: &Request<'_>) -> Result<Outcome> {
    if !request.lock_held {
        return Err(Error::Lock);
    }
    if !hex64(request.helper_sha256) || !step_count(request.step, request.count) {
        return Err(Error::Format);
    }
    if let Some(record) = current {
        record.check()?;
        carried_deny(record.deny_generation, request.prior_deny)?;
    } else if request.prior_deny.is_some() {
        return Err(Error::Ownership);
    }
    if let Some(record) = current {
        if let Some(outcome) = retry(record, request)? {
            return Ok(outcome);
        }
    }
    let next = match request.step {
        Step::Pre => open_pre(current, request)?,
        Step::Post => seal_post(current, request)?,
        Step::Preun => begin_erase(current, request)?,
        Step::Postun => finish_erase(current, request)?,
    };
    next.check()?;
    Ok(Outcome::Store(next))
}

fn retry(record: &Record, request: &Request<'_>) -> Result<Option<Outcome>> {
    let same = same_package(record, request.package);
    let done = match (request.step, request.count, record.phase) {
        (Step::Pre, count, Phase::Pre) => {
            same && record.count == count && record.intent != Intent::Erase
        }
        (Step::Post, count, Phase::Sealed) => same && record.count == count,
        (Step::Preun, 0, Phase::Erasing | Phase::Erased) => same,
        (Step::Postun, 0, Phase::Erased) => same,
        // Another instance stays installed. An erase of this one, in an upgrade or
        // after an interrupted one left two versions, never changes the ledger.
        (Step::Preun | Step::Postun, 1.., _) => true,
        _ => false,
    };
    if done {
        return Ok(Some(Outcome::Keep(record.clone())));
    }
    if record.phase == Phase::Pre && request.step == Step::Pre && request.count == 1 {
        return Err(Error::Ownership);
    }
    Ok(None)
}

fn open_pre(current: Option<&Record>, request: &Request<'_>) -> Result<Record> {
    if request.count == 1 {
        return match current.map(|r| r.phase) {
            None | Some(Phase::Erased | Phase::Erasing) => {
                fresh(current, request, Phase::Pre, LeaseAt::Pre)
            }
            Some(Phase::Sealed | Phase::Pre) => Err(Error::Ownership),
        };
    }
    // The package is in the database, but its first %post or its erase was cut
    // short: no generation was sealed, or it was already given up. The reinstall
    // starts a new one; the stored deny is carried by `write`.
    let installed = match current {
        None => return fresh(current, request, Phase::Pre, LeaseAt::Pre),
        Some(record) if matches!(record.phase, Phase::Erasing | Phase::Erased) => {
            return fresh(current, request, Phase::Pre, LeaseAt::Pre)
        }
        Some(record) => record,
    };
    let intent = match evr::cmp(
        installed.epoch,
        &installed.version,
        &installed.release,
        request.package.epoch,
        &request.package.version,
        &request.package.release,
    ) {
        // An open pre of the same package keeps the intent it was opened with.
        Ordering::Equal if installed.phase == Phase::Pre => installed.intent,
        Ordering::Equal => Intent::Reinstall,
        Ordering::Less => Intent::Upgrade,
        Ordering::Greater => Intent::Downgrade,
    };
    write(
        current,
        request,
        Phase::Pre,
        intent,
        LeaseAt::Pre,
        request.count,
    )
}

fn seal_post(current: Option<&Record>, request: &Request<'_>) -> Result<Record> {
    match current.map(|r| r.phase) {
        None if request.count == 1 => fresh(current, request, Phase::Sealed, LeaseAt::Post),
        // %pre of this reinstall had no helper left to run by the erase it repairs.
        Some(Phase::Erased | Phase::Erasing) => {
            fresh(current, request, Phase::Sealed, LeaseAt::Post)
        }
        Some(Phase::Pre) => {
            let open = current.ok_or(Error::Ownership)?;
            if open.count != request.count || !same_package(open, request.package) {
                return Err(Error::Ownership);
            }
            write(
                current,
                request,
                Phase::Sealed,
                open.intent,
                open.lease_at,
                open.count,
            )
        }
        _ => Err(Error::Ownership),
    }
}

fn begin_erase(current: Option<&Record>, request: &Request<'_>) -> Result<Record> {
    if request.count != 0 {
        return Err(Error::Ownership);
    }
    // A first install cut short before its seal has no record. Its erase opens one,
    // or the package could be neither removed nor installed again.
    let Some(record) = current else {
        return write(
            None,
            request,
            Phase::Erasing,
            Intent::Erase,
            LeaseAt::Post,
            0,
        );
    };
    match record.phase {
        Phase::Sealed if same_package(record, request.package) => {}
        // An open pre replaced the sealed identity. Erase must still proceed.
        Phase::Pre => {}
        _ => return Err(Error::Ownership),
    }
    write(
        current,
        request,
        Phase::Erasing,
        Intent::Erase,
        record.lease_at,
        0,
    )
}

fn finish_erase(current: Option<&Record>, request: &Request<'_>) -> Result<Record> {
    let record = current.ok_or(Error::Ownership)?;
    if request.count != 0
        || record.phase != Phase::Erasing
        || !same_package(record, request.package)
    {
        return Err(Error::Ownership);
    }
    write(
        current,
        request,
        Phase::Erased,
        Intent::Erase,
        record.lease_at,
        0,
    )
}

fn fresh(
    current: Option<&Record>,
    request: &Request<'_>,
    phase: Phase,
    lease: LeaseAt,
) -> Result<Record> {
    write(
        current,
        request,
        phase,
        Intent::Install,
        lease,
        request.count,
    )
}

fn write(
    current: Option<&Record>,
    request: &Request<'_>,
    phase: Phase,
    intent: Intent,
    lease: LeaseAt,
    count: u32,
) -> Result<Record> {
    let generation = current
        .map(|r| r.generation)
        .unwrap_or(0)
        .checked_add(1)
        .ok_or(Error::Limit)?;
    Ok(Record {
        schema: 1,
        generation,
        phase,
        intent,
        count,
        name: request.package.name.clone(),
        epoch: request.package.epoch,
        version: request.package.version.clone(),
        release: request.package.release.clone(),
        arch: request.package.arch.clone(),
        deny_generation: carried_deny(current.and_then(|r| r.deny_generation), request.prior_deny)?,
        services_enabled: false,
        lease_at: lease,
        helper_sha256: request.helper_sha256.into(),
    })
}

fn carried_deny(stored: Option<u64>, claimed: Option<u64>) -> Result<Option<u64>> {
    match (stored, claimed) {
        (Some(left), Some(right)) if left == right => Ok(Some(left)),
        (Some(left), None) => Ok(Some(left)),
        (None, None) => Ok(None),
        _ => Err(Error::Ownership),
    }
}

fn same_package(record: &Record, package: &PackageId) -> bool {
    record.package() == *package
}

fn step_count(step: Step, count: u32) -> bool {
    match step {
        Step::Pre | Step::Post => matches!(count, 1 | 2),
        // %preun of an earlier package passes the count with every remaining instance.
        Step::Preun | Step::Postun => matches!(count, 0..=3),
    }
}

fn count_matches(intent: Intent, count: u32) -> bool {
    match intent {
        Intent::Erase => count == 0,
        _ => matches!(count, 1 | 2),
    }
}

fn token(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 128
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+~^".contains(&b))
}

fn hex64(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
