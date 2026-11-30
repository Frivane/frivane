//! Native insertion record/decode/count-ACK custody, not TLS packet bijection.
use super::law::{terminal, Plan, Samples, Trial};
use aegis_core::research_export::{Event, ExportRow, Outcome, PoissonPhase as Phase};

struct Projection {
    frames: Vec<(Phase, u64)>,
    arrivals: Vec<(u64, u64)>,
    original_bytes: u64,
}

fn project(
    rows: &[ExportRow],
    sender: bool,
    trial: &Trial,
    plan: &Plan,
) -> Result<Projection, &'static str> {
    terminal(rows, trial.outcome)?;
    if !matches!(rows.first().map(|r| &r.event), Some(Event::PoissonNativeStarted {sender: role}) if *role == sender)
    {
        return Err("poisson_insertion_native_role_missing");
    }
    let mut result = Projection {
        frames: Vec::new(),
        arrivals: Vec::new(),
        original_bytes: 0,
    };
    let mut profile = false;
    let mut eof = false;
    let mut terminal_seen = false;
    let mut ack = false;
    let mut originals = 0;
    let mut inserted = 0;
    for row in &rows[1..] {
        match row.event {
            Event::PoissonProfile { descriptor_sha256 }
                if !profile && result.frames.is_empty() && result.arrivals.is_empty() =>
            {
                let digest: String = descriptor_sha256
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                if digest != plan.native_profile_sha256 {
                    return Err("poisson_native_peer_profile_mismatch");
                }
                profile = true;
            }
            Event::Poisson {
                phase,
                index,
                bytes,
                records,
                lateness_ns,
            } if profile => {
                if lateness_ns > plan.max_lateness_ns {
                    return Err("poisson_insertion_lateness");
                }
                match phase {
                    Phase::SourceArrival
                        if sender
                            && !eof
                            && !terminal_seen
                            && index == originals
                            && records == originals
                            && bytes > 0
                            && result.arrivals.len() == originals as usize =>
                    {
                        if result
                            .arrivals
                            .last()
                            .is_some_and(|&(at, _)| at >= row.monotonic_ns)
                        {
                            return Err("poisson_source_sequence_or_clock");
                        }
                        result.arrivals.push((row.monotonic_ns, bytes));
                    }
                    Phase::SourceEof
                        if sender
                            && !eof
                            && !terminal_seen
                            && index == originals
                            && records == originals
                            && bytes == 0 =>
                    {
                        eof = true
                    }
                    Phase::OriginalDeparture | Phase::Inserted | Phase::ControlDecoded
                        if !terminal_seen =>
                    {
                        if index != result.frames.len() as u64 || records != index + 1 || bytes == 0
                        {
                            return Err("poisson_insertion_frame_sequence");
                        }
                        if phase == Phase::OriginalDeparture {
                            if sender
                                && result.arrivals.get(originals as usize).map(|&(_, n)| n)
                                    != Some(bytes)
                            {
                                return Err("poisson_insertion_source_departure_mismatch");
                            }
                            originals += 1;
                            result.original_bytes = result
                                .original_bytes
                                .checked_add(bytes)
                                .ok_or("poisson_insertion_byte_overflow")?;
                        } else {
                            if phase
                                != if sender {
                                    Phase::Inserted
                                } else {
                                    Phase::ControlDecoded
                                }
                                || bytes != plan.control_bytes_per_h1_trial
                            {
                                return Err("poisson_insertion_control_decode_mismatch");
                            }
                            inserted += 1;
                        }
                        result.frames.push((
                            if phase == Phase::ControlDecoded {
                                Phase::Inserted
                            } else {
                                phase
                            },
                            bytes,
                        ));
                    }
                    Phase::Terminal
                        if !terminal_seen
                            && (!sender || eof)
                            && index == result.frames.len() as u64
                            && records == index + 1
                            && bytes == result.original_bytes =>
                    {
                        result.frames.push((Phase::Terminal, bytes));
                        terminal_seen = true;
                    }
                    Phase::CountAck
                        if terminal_seen
                            && !ack
                            && index == 0
                            && records == result.frames.len() as u64
                            && bytes == result.original_bytes
                            && lateness_ns == 0 =>
                    {
                        ack = true
                    }
                    _ => return Err("poisson_insertion_terminal_or_count_ack_custody"),
                }
            }
            Event::End { source_eof, .. } if trial.outcome != Outcome::Complete || source_eof => {}
            Event::Aborted if trial.outcome != Outcome::Complete => {}
            _ => return Err("poisson_insertion_foreign_or_post_terminal_event"),
        }
    }
    if trial.outcome == Outcome::Complete
        && (!profile
            || !terminal_seen
            || !ack
            || inserted == 0
            || originals != plan.originals_per_h1_trial as u64
            || (sender && result.arrivals.len() != originals as usize))
    {
        return Err("poisson_insertion_incomplete_original_decode_ack_population");
    }
    Ok(result)
}

pub(super) fn series(
    source: &[ExportRow],
    peer: &[ExportRow],
    trial: &Trial,
    plan: &Plan,
    samples: &mut Samples,
) -> Result<(), &'static str> {
    let local = project(source, true, trial, plan)?;
    let remote = project(peer, false, trial, plan)?;
    if trial.outcome == Outcome::Complete
        && (local.frames != remote.frames || local.original_bytes != remote.original_bytes)
    {
        return Err("poisson_insertion_peer_full_record_population_mismatch");
    }
    samples
        .intervals
        .extend(local.arrivals.windows(2).map(|w| w[1].0 - w[0].0));
    Ok(())
}
