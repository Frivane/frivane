//! Install or remove only the reviewed module, and only from a sealed generation.
use crate::carrier::Phase;
use crate::{Error, Result};

pub const MODULE: &str = "aegis_client";
pub const PRIORITY: u32 = 400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Install,
    Remove,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Install,
    Keep,
    Remove,
    Absent,
}

pub struct Facts<'a> {
    pub action: Action,
    pub count: u32,
    pub phase: Phase,
    pub same_package: bool,
    pub enforcing: bool,
    pub domain_running: bool,
    pub cil_matches: bool,
    pub modules: &'a [(u32, &'a str)],
}

pub fn decide(facts: &Facts<'_>) -> Result<Verdict> {
    // The old package of an upgrade is not the sealed one; its %preun keeps the
    // module the new package has just been sealed with.
    if !facts.same_package && !(facts.action == Action::Remove && facts.count > 0) {
        return Err(Error::Ownership);
    }
    if !facts.enforcing {
        return Err(Error::Selinux);
    }
    if !facts.cil_matches {
        return Err(Error::Digest);
    }
    if facts.modules.len() > 4096 {
        return Err(Error::Limit);
    }
    if facts
        .modules
        .iter()
        .any(|(priority, name)| *name == MODULE && *priority != PRIORITY)
    {
        return Err(Error::Ownership);
    }
    let loaded = facts
        .modules
        .iter()
        .any(|(priority, name)| *priority == PRIORITY && *name == MODULE);
    match facts.action {
        Action::Install => install(facts, loaded),
        Action::Remove => remove(facts, loaded),
    }
}

fn install(facts: &Facts<'_>, loaded: bool) -> Result<Verdict> {
    if !matches!(facts.count, 1 | 2) || facts.phase != Phase::Sealed {
        return Err(Error::Ownership);
    }
    if facts.domain_running {
        return if loaded {
            Ok(Verdict::Keep)
        } else {
            Err(Error::Selinux)
        };
    }
    // An upgrade may carry another module: with the domain stopped it is loaded again.
    if loaded && facts.count == 1 {
        return Ok(Verdict::Keep);
    }
    Ok(Verdict::Install)
}

fn remove(facts: &Facts<'_>, loaded: bool) -> Result<Verdict> {
    if facts.count > 0 {
        return Ok(Verdict::Keep);
    }
    if facts.count != 0 || !matches!(facts.phase, Phase::Erasing | Phase::Erased) {
        return Err(Error::Ownership);
    }
    if facts.domain_running {
        return Err(Error::Selinux);
    }
    if loaded {
        Ok(Verdict::Remove)
    } else {
        Ok(Verdict::Absent)
    }
}
