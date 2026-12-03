//! One persisted plan action at a time, including every reboot boundary.
use crate::{
    model::{State, Step},
    Result,
};

pub fn advance(
    state: &mut State,
    plan: &[super::Step],
    boot: &str,
    execute: impl FnOnce(&super::Step) -> Result<()>,
) -> Result<()> {
    if state.plan_hash != super::plan_hash(plan) {
        return Err("saved distribution plan differs; operator recovery required".into());
    }
    if state.step == Step::AwaitReboot {
        if state.step.after_boot(&state.boot_id, boot) == Step::Verify {
            state.step = Step::PrepareDistro;
        }
        return Ok(());
    }
    if state.step != Step::PrepareDistro {
        return Err("legacy boot-policy state requires operator recovery".into());
    }
    let Some(command) = plan.get(state.cursor) else {
        if state.cursor != plan.len() {
            return Err("invalid distribution cursor".into());
        }
        state.step = Step::Assess;
        return Ok(());
    };
    execute(command)?;
    state.cursor += 1;
    if command.needs_reboot_after {
        state.boot_id = boot.to_owned();
        state.step = Step::AwaitReboot;
    }
    Ok(())
}
