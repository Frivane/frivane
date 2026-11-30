//! Poisson-specific finite diagnostics. No self-reported plan/capture is custody.
use aegis_core::research_export::{Event, ResearchWork};
#[cfg(test)]
use serde_json::json;
use serde_json::Value;

#[path = "poisson_packet_channels_insertion.rs"]
mod insertion;
#[path = "poisson_packet_channels_law.rs"]
mod law;
#[path = "poisson_packet_channels_pcap.rs"]
mod pcap;
#[cfg(test)]
#[path = "poisson_packet_channels_tests.rs"]
pub(super) mod tests;

pub(super) use law::Diagnostic;

pub(super) fn check(data: &Value) -> Result<(), &'static str> {
    diagnose(data)?;
    // A successful finite check is deliberately NOT installed acceptance. The
    // common gate must independently bind both raw files, captures and the plan
    // before capture; a hash supplied beside its own data cannot do that.
    Err("poisson_finite_law_checked_but_external_custody_and_preregistration_unverified")
}

pub(super) fn diagnose(data: &Value) -> Result<Diagnostic, &'static str> {
    let raw = super::export_input::raw_with_metadata(data, "experiment")
        .map_err(|_| "poisson_raw_export_required_not_terminal_json")?;
    let experiment: Option<law::Experiment> =
        super::decode(data.get("experiment").unwrap_or(&Value::Null))?;
    let streams = super::raw_export::streams(&raw, ResearchWork::PoissonPacketChannels)?;
    for rows in streams.values() {
        for row in rows {
            if !matches!(
                row.event,
                Event::Poisson { .. }
                    | Event::TimingService { .. }
                    | Event::TimingReceived { .. }
                    | Event::TimingSource { .. }
                    | Event::PoissonLink { .. }
                    | Event::PoissonNativeStarted { .. }
                    | Event::PoissonProfile { .. }
                    | Event::PoissonOwnerLink { .. }
                    | Event::TimingCollectorStarted
                    | Event::TimingCollectorReadFailed { .. }
                    | Event::End { .. }
                    | Event::Aborted
            ) {
                return Err("poisson_foreign_event");
            }
        }
    }
    let experiment = experiment.ok_or("poisson_paired_population_and_frozen_law_plan_missing")?;
    law::check(&streams, &experiment)
}
