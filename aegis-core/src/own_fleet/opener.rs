//! Shared server loop for CLI, held Network Extension inputs and Android.
//! The adapter owns carrier exhaustion, TLS, socket protection and persistence.
use super::{Error, Failure, Fleet, Server};
use std::{
    future::Future,
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Default)]
pub struct AttemptEvidence {
    authenticated: AtomicBool,
}

impl AttemptEvidence {
    /// Call immediately when the inner device TLS authenticates. This latch
    /// has no reset and overrides a later transport retry classification.
    pub fn mark_authenticated(&self) {
        self.authenticated.store(true, Ordering::Release);
    }

    pub fn authenticated(&self) -> bool {
        self.authenticated.load(Ordering::Acquire)
    }
}

pub struct AttemptFailure<E> {
    pub error: E,
    pub failure: Failure,
}

pub struct Opened<T> {
    pub value: T,
    pub server_id: String,
    /// Servers skipped in this cycle because a foreign server answered there.
    pub foreign: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum OpenError<E> {
    Fleet(Error),
    Attempt(E),
    Exhausted,
    /// A foreign server answered at every address of the cycle.
    AllForeign(Vec<String>),
}

pub trait ServerOpener: Send {
    type Output;
    type Error;

    /// Exhaust this server's admitted carriers. A trust failure skips this
    /// server for the cycle; configuration/authorization failures are terminal. Do not send application bytes before inner TLS and never
    /// replay an established stream. A held platform must not reopen paths.
    fn open(
        &mut self,
        server: &Server,
        evidence: &AttemptEvidence,
    ) -> impl Future<Output = Result<Self::Output, AttemptFailure<Self::Error>>> + Send;
}

pub async fn open<O: ServerOpener>(
    fleet: &Fleet,
    preferred: Option<&str>,
    opener: &mut O,
    mut clock: impl FnMut() -> u64,
) -> Result<Opened<O::Output>, OpenError<O::Error>> {
    let mut attempts = fleet
        .connection_attempts(clock(), preferred)
        .map_err(OpenError::Fleet)?;
    loop {
        let server = attempts
            .current(clock())
            .map_err(OpenError::Fleet)?
            .ok_or(OpenError::Exhausted)?;
        let evidence = AttemptEvidence::default();
        match opener.open(server, &evidence).await {
            Ok(value) => {
                let server_id = server.id.clone();
                return Ok(Opened {
                    value,
                    server_id,
                    foreign: attempts.foreign().to_vec(),
                });
            }
            Err(error) => {
                let failure = if evidence.authenticated() {
                    Failure::AfterAuthentication
                } else {
                    error.failure
                };
                if failure == Failure::Trust {
                    tracing::warn!(
                        server = %server.id,
                        "own fleet: a foreign server answers at this address; skipped for this cycle"
                    );
                }
                if attempts
                    .failed(failure, clock())
                    .map_err(OpenError::Fleet)?
                    .is_none()
                {
                    if attempts.all_foreign() {
                        return Err(OpenError::AllForeign(attempts.foreign().to_vec()));
                    }
                    return Err(OpenError::Attempt(error.error));
                }
            }
        }
    }
}
