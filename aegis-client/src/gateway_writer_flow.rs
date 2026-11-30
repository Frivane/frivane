//! The actual writer sequence with effects injected only at OS/store boundaries.
use anyhow::{ensure, Result};

pub(super) struct Issuance {
    pub(super) generation: Option<u64>,
    pub(super) snapshot: Option<String>,
    pub(super) device: String,
    pub(super) expected_device: String,
    pub(super) certificate: String,
    pub(super) not_before: u64,
    pub(super) not_after: u64,
    pub(super) now: u64,
}

#[async_trait::async_trait(?Send)]
pub(super) trait Effects: Send {
    type Context: Send + Sync;
    fn uid(&mut self) -> u32;
    async fn pid1(&mut self) -> Result<()>;
    fn upgrade_pending(&mut self) -> Result<bool>;
    fn admit(&mut self) -> Result<Self::Context>;
    fn replay(&mut self, context: &Self::Context) -> Result<()>;
    fn issuance(&mut self, context: &Self::Context) -> Result<Issuance>;
    fn attempt_due(&mut self, context: &Self::Context, facts: &Issuance) -> Result<bool>;
    async fn renew(&mut self, context: &Self::Context) -> Result<()>;
    fn failed(&mut self, context: &Self::Context, facts: &Issuance) -> Result<()>;
    fn ready(&mut self, context: &Self::Context) -> Result<()>;
    fn recheck(&mut self, context: &Self::Context) -> Result<()>;
    fn succeeded(&mut self, context: &Self::Context, facts: &Issuance) -> Result<()>;
}

pub(super) async fn run_with(io: &mut impl Effects) -> Result<()> {
    ensure!(io.uid() == 0, "gateway identity writer requires root");
    io.pid1().await?;
    ensure!(
        !io.upgrade_pending()?,
        "gateway upgrade handoff keeps writer stopped"
    );
    let context = io.admit()?;
    io.replay(&context)?;
    let facts = io.issuance(&context)?;
    ensure!(
        facts.generation.is_some() && facts.snapshot.is_some(),
        "gateway writer requires completed online issuance"
    );
    ensure!(
        facts.device == facts.expected_device,
        "gateway writer device differs"
    );
    io.recheck(&context)?;
    if !io.attempt_due(&context, &facts)? {
        return Ok(());
    }
    if let Err(error) = io.renew(&context).await {
        io.failed(&context, &facts)?;
        return Err(error);
    }
    io.ready(&context)?;
    io.recheck(&context)?;
    io.succeeded(&context, &facts)?;
    Ok(())
}

#[cfg(test)]
#[path = "gateway_writer_flow_tests.rs"]
mod tests;
