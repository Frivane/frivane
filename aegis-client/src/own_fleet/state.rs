use aegis_core::own_fleet::{Checkpoint, Fleet, Trust};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};

/// Supplied through the owner's trusted local handoff, never discovery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub version: u8,
    pub profile_sha256: String,
    pub fleet_id: String,
    pub signing_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_key: Option<String>,
    pub device_ca_sha256: String,
}

impl Binding {
    fn trust(&self) -> Result<Trust> {
        ensure!(
            matches!(
                (self.version, self.mldsa65_key.is_some()),
                (1, false) | (2, true)
            ) && digest(&self.profile_sha256),
            "fleet binding rejected"
        );
        let key =
            hex::decode(&self.signing_key).map_err(|_| anyhow::anyhow!("fleet key rejected"))?;
        let signing_key = key
            .try_into()
            .map_err(|_| anyhow::anyhow!("fleet key rejected"))?;
        ensure!(
            hex::encode(signing_key) == self.signing_key,
            "fleet key rejected"
        );
        Ok(Trust {
            fleet_id: self.fleet_id.clone(),
            signing_key,
            mldsa65_key: self
                .mldsa65_key
                .as_deref()
                .map(aegis_core::own_fleet::mldsa65_key_from_hex)
                .transpose()?,
            device_ca_sha256: self.device_ca_sha256.clone(),
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub binding: Binding,
    manifest: String,
    pub checkpoint: Checkpoint,
    pub preferred: Option<String>,
}

impl State {
    pub fn install(binding: Binding, bytes: &[u8], now: u64) -> Result<Self> {
        Self::install_with_checkpoint(binding, bytes, now, None)
    }

    pub(super) fn install_with_checkpoint(
        binding: Binding,
        bytes: &[u8],
        now: u64,
        previous: Option<&Checkpoint>,
    ) -> Result<Self> {
        let fleet = binding.trust()?.verify(bytes, now, previous)?;
        fleet.connection_plan(now)?;
        Ok(Self {
            binding,
            manifest: String::from_utf8(bytes.to_vec())?,
            checkpoint: fleet
                .checkpoint()
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("fleet checkpoint missing"))?,
            preferred: None,
        })
    }

    pub fn verify(&self, now: u64) -> Result<Fleet> {
        Ok(self
            .binding
            .trust()?
            .verify(self.manifest.as_bytes(), now, Some(&self.checkpoint))?)
    }

    pub fn update(&mut self, bytes: &[u8], now: u64) -> Result<()> {
        let fleet = self
            .binding
            .trust()?
            .verify(bytes, now, Some(&self.checkpoint))?;
        fleet.connection_plan(now)?;
        let checkpoint = fleet
            .checkpoint()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("fleet checkpoint missing"))?;
        let manifest = String::from_utf8(bytes.to_vec())?;
        self.manifest = manifest;
        self.checkpoint = checkpoint;
        Ok(())
    }

    /// Validate before changing any field. The store commits this whole record
    /// atomically before a caller can use the returned server for a fresh cycle.
    pub fn import_envelope(
        &mut self,
        text: &[u8],
        now: u64,
    ) -> Result<aegis_core::own_fleet::Server> {
        let next = aegis_core::own_fleet::envelope::prepare(
            text,
            &self.binding.trust()?,
            now,
            Some(&self.checkpoint),
        )?;
        let manifest = String::from_utf8(next.document().to_vec())?;
        let checkpoint = next
            .fleet()
            .checkpoint()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("fleet checkpoint missing"))?;
        let selected = next.selected().clone();
        self.manifest = manifest;
        self.checkpoint = checkpoint;
        self.preferred = None;
        Ok(selected)
    }

    pub fn succeeded(&mut self, id: &str, now: u64) -> Result<()> {
        let fleet = self.verify(now)?;
        ensure!(
            fleet.servers().iter().any(|server| server.id == id),
            "fleet server missing"
        );
        self.preferred = Some(id.to_owned());
        self.checkpoint = fleet
            .checkpoint()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("fleet checkpoint missing"))?;
        Ok(())
    }
}

fn digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
#[path = "state_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "v2_tests.rs"]
mod v2_tests;
