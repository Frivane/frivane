//! Opt-in local trial/retry/session custody. IDs are sink-local counters, never
//! addresses or fresh randomness. Task-local scopes are captured explicitly
//! before spawning workers; they do not propagate accidentally to other tasks.
use crate::research_export::{Event, Exporter, Outcome, ResearchWork, Trace};
use serde::{Deserialize, Serialize};
use std::{
    future::Future,
    io,
    sync::{Arc, Mutex},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Client,
    Server,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Send,
    Receive,
}

#[derive(Clone)]
struct TrialContext {
    export: Exporter,
    work: ResearchWork,
    profile: [u8; 32],
    role: Role,
    id: u64,
    retry: Arc<Mutex<u32>>,
}
#[derive(Clone)]
struct AttemptContext {
    trial: TrialContext,
    id: u64,
}
tokio::task_local! {
    static TRIAL: TrialContext;
    static ATTEMPT: AttemptContext;
}

pub fn current_export() -> Option<Exporter> {
    ATTEMPT.try_with(|a| a.trial.export.clone()).ok()
}
pub fn current_attempt() -> Option<u64> {
    ATTEMPT.try_with(|a| a.id).ok()
}
pub fn observe_settings<'a, T: 'a, E: From<io::Error> + 'a>(
    settings: Option<&'a crate::carrier_runtime::PrivacySettings>,
    role: Role,
    future: impl Future<Output = Result<T, E>> + 'a,
) -> impl Future<Output = Result<T, E>> + 'a {
    observe_settings_with_export(None, settings, role, future)
}
pub(crate) fn observe_settings_with_export<'a, T: 'a, E: From<io::Error> + 'a>(
    export: Option<Exporter>,
    settings: Option<&'a crate::carrier_runtime::PrivacySettings>,
    role: Role,
    future: impl Future<Output = Result<T, E>> + 'a,
) -> impl Future<Output = Result<T, E>> + 'a {
    // Keep mutually exclusive scope/disabled await states pointer-sized. Native
    // establishment futures are large; multiplying them can overflow a caller's
    // test/runtime stack even when observation is disabled.
    let future = Box::pin(future);
    async move {
        let export = export
            .or_else(current_export)
            .or_else(crate::research_export::process);
        if export.is_none() {
            return future.await;
        }
        let Some(settings) = settings else {
            return future.await;
        };
        let Some((work, descriptor)) = profile(settings)? else {
            return future.await;
        };
        observe_trial(export, work, descriptor, role, future).await
    }
}
pub fn profile(
    settings: &crate::carrier_runtime::PrivacySettings,
) -> io::Result<Option<(ResearchWork, [u8; 32])>> {
    if let Some(p) = &settings.net_shaper {
        return Ok(Some((
            ResearchWork::NetShaper,
            crate::traffic_privacy::netshaper::NetShaperProfile::try_from(p.clone())?
                .descriptor_sha256(),
        )));
    }
    settings
        .bit_traps
        .as_ref()
        .map(|p| {
            Ok((
                ResearchWork::BitTraps,
                crate::traffic_privacy::bittraps::BitTrapsConfig::try_from(p.clone())?
                    .descriptor_sha256(),
            ))
        })
        .transpose()
}

pub fn observe_trial<T, E: From<io::Error>>(
    export: Option<Exporter>,
    work: ResearchWork,
    profile: [u8; 32],
    role: Role,
    future: impl Future<Output = Result<T, E>>,
) -> impl Future<Output = Result<T, E>> {
    let future = Box::pin(future);
    async move {
        if let Ok(valid) = TRIAL.try_with(|t| {
            t.work == work
                && t.profile == profile
                && t.role == role
                && export.as_ref().is_none_or(|e| t.export.same_sink(e))
        }) {
            if !valid {
                // An unlinked aborted stream refuses offline custody without
                // poisoning healthy connection workers using the same sink.
                let result = future.await;
                if let Ok((active, active_work)) = TRIAL.try_with(|t| (t.export.clone(), t.work)) {
                    if let Ok(Some(mut trace)) = active.trace(active_work) {
                        let _ = trace.record(Event::Aborted);
                    }
                }
                if let Some(export) = export {
                    if let Ok(Some(mut trace)) = export.trace(work) {
                        let _ = trace.record(Event::Aborted);
                    }
                }
                return result;
            }
            return future.await;
        }
        let Some(export) = export else {
            return future.await;
        };
        let Some(mut trace) = export.trace(work)? else {
            return future.await;
        };
        trace.record(Event::Trial { profile, role })?;
        let context = TrialContext {
            export,
            work,
            profile,
            role,
            id: trace.id(),
            retry: Arc::new(Mutex::new(0)),
        };
        let result = TRIAL.scope(context, future).await;
        let recorded = trace.record(Event::LifecycleEnd {
            outcome: if result.is_ok() {
                Outcome::Complete
            } else {
                Outcome::Incomplete
            },
        });
        if result.is_ok() {
            recorded?;
        }
        result
    }
}

pub fn observe_attempt<T, E: From<io::Error>>(
    future: impl Future<Output = Result<T, E>>,
) -> impl Future<Output = Result<T, E>> {
    let future = Box::pin(future);
    async move {
        if ATTEMPT.try_with(|_| ()).is_ok() {
            return future.await;
        }
        let Ok(trial) = TRIAL.try_with(Clone::clone) else {
            return future.await;
        };
        let Some(mut trace) = trial.export.trace(trial.work)? else {
            return future.await;
        };
        let retry = {
            let mut next = trial
                .retry
                .lock()
                .map_err(|_| io::Error::other("research retry poisoned"))?;
            let retry = *next;
            *next = next
                .checked_add(1)
                .ok_or_else(|| io::Error::other("research retry capacity"))?;
            retry
        };
        trace.record(Event::Attempt {
            trial: trial.id,
            retry,
        })?;
        let context = AttemptContext {
            trial,
            id: trace.id(),
        };
        let result = ATTEMPT.scope(context, future).await;
        let recorded = trace.record(Event::LifecycleEnd {
            outcome: if result.is_ok() {
                Outcome::Complete
            } else {
                Outcome::Incomplete
            },
        });
        if result.is_ok() {
            recorded?;
        }
        result
    }
}

/// Called only after the existing contribution exchange, before attachment.
pub(crate) fn peer_session(descriptor: &[u8; 32], contributions: &[u8]) -> io::Result<()> {
    if let Ok(a) = ATTEMPT.try_with(Clone::clone) {
        let mut trace = a
            .trial
            .export
            .trace(a.trial.work)?
            .ok_or_else(|| io::Error::other("research work mismatch"))?;
        // Separate stream references the attempt; no key/contribution is exported.
        trace.record(Event::Session { attempt: a.id })?;
        let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(descriptor), contributions);
        let mut tag = [0u8; 32];
        hk.expand(b"aegis.research.peer-session.v2", &mut tag)
            .map_err(|_| io::Error::other("research session tag expansion failed"))?;
        trace.record(Event::PeerSession { tag })?;
        trace.record(Event::LifecycleEnd {
            outcome: Outcome::Complete,
        })?;
    }
    Ok(())
}

/// Worker lifecycle starts before admission checks, and is moved into the
/// worker future so cancellation retains a terminal prefix even before poll.
pub(crate) struct Session {
    trace: Trace,
    export: Exporter,
    work: ResearchWork,
}
impl Session {
    pub(crate) fn begin() -> io::Result<Option<Self>> {
        let Ok(a) = ATTEMPT.try_with(Clone::clone) else {
            return Ok(None);
        };
        let Some(mut trace) = a.trial.export.trace(a.trial.work)? else {
            return Ok(None);
        };
        trace.record(Event::Session { attempt: a.id })?;
        Ok(Some(Self {
            trace,
            export: a.trial.export,
            work: a.trial.work,
        }))
    }
    pub(crate) fn direction(
        &self,
        direction: Direction,
        reservation: Option<u64>,
    ) -> io::Result<Trace> {
        let mut trace = self
            .export
            .trace(self.work)?
            .ok_or_else(|| io::Error::other("research work mismatch"))?;
        trace.record(Event::Direction {
            session: self.trace.id(),
            direction,
            reservation,
        })?;
        Ok(trace)
    }
    pub(crate) fn finish(&mut self, success: bool) -> io::Result<()> {
        self.trace.record(Event::LifecycleEnd {
            outcome: if success {
                Outcome::Complete
            } else {
                Outcome::Incomplete
            },
        })
    }
}

#[cfg(test)]
#[path = "shaping_lifecycle_wire_tests.rs"]
mod wire_tests;
