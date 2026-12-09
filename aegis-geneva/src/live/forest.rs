//! Выполнение всех деревьев live-программы.
use super::*;
use crate::live::explain::Prepared;

pub(in crate::live) fn execute_forest<R: Rng + ?Sized>(
    strategy: &Strategy,
    gas: &mut [Option<i32>],
    bombs: &[bool],
    fragments: &[crate::live::program::RulePlan],
    frame: &[u8],
    direction: Direction,
    rng: &mut R,
) -> Result<Prepared, Refusal> {
    // The stateless entrypoint owns the exact ARP validation contract.
    if frame.len() >= 14 && u16_at(frame, 12) == 0x0806 {
        return execute(&Strategy::identity(), frame, direction, rng)
            .map(|frames| Prepared {
                frames,
                matched: Vec::new(),
            })
            .map_err(Refusal::Input);
    }
    let image = Image::decode(frame, direction).map_err(Refusal::Input)?;
    let rules = strategy.rules_for(direction);
    if gas.len() != rules.len() || bombs.len() != rules.len() || fragments.len() != rules.len() {
        return Err(Refusal::Program(WireError::Unrepresentable));
    }
    let mut next = gas.to_vec();
    let mut output = Vec::new();
    let mut bytes = 0;
    let mut fired = false;
    let mut matched = Vec::new();
    for (index, (((rule, counter), bomb), specs)) in rules
        .iter()
        .zip(next.iter_mut())
        .zip(bombs)
        .zip(fragments)
        .enumerate()
    {
        let matches = match &specs.trigger {
            Some(spec) => image.matches_text(spec).map_err(Refusal::Input)?,
            None => rule.trigger.matches(&image.packet),
        };
        if !matches {
            continue;
        }
        let run = match counter {
            None => true,
            Some(n) if *n < 0 => {
                *n += 1;
                false
            }
            Some(0) => *bomb,
            Some(n) => {
                *n -= 1;
                true
            }
        };
        if !run {
            continue;
        }
        fired = true;
        if aegis_explain::enabled() {
            matched.push(index);
        }
        if rule.action == Action::Pass {
            bytes += frame.len();
            if output.len() >= MAX_OUTPUTS || bytes > MAX_BATCH_BYTES {
                return Err(Refusal::Program(WireError::Budget));
            }
            output.push(frame.to_vec());
        } else {
            let mut original = image.clone();
            let plan = PlanCursor::new(specs.clone());
            original.plan = Some(plan.clone());
            emit(&rule.action, original, rng, &mut output, &mut bytes, 0)
                .map_err(Refusal::Program)?;
            if !plan.complete() {
                return Err(Refusal::Program(WireError::Unrepresentable));
            }
        }
    }
    if !fired {
        output.push(frame.to_vec());
    }
    gas.clone_from_slice(&next);
    Ok(Prepared {
        frames: output,
        matched,
    })
}
