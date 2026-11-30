use super::*;

pub(super) fn advance(registry: &mut DeviceRegistry) -> Result<()> {
    registry.generation = registry
        .generation
        .checked_add(1)
        .context("device generation exhausted")?;
    Ok(())
}
