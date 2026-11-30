//! Decode the producer's JSON Lines verbatim, not normalized journal rows.
use aegis_core::research_export::{ExportRow, ResearchWork, SCHEMA, VERSION};
use serde_json::Value;
use std::collections::BTreeMap;

pub(super) fn streams(
    data: &Value,
    work: ResearchWork,
) -> Result<BTreeMap<u64, Vec<ExportRow>>, &'static str> {
    let mut streams: BTreeMap<u64, Vec<ExportRow>> = BTreeMap::new();
    let mut count = 0;
    super::export_input::for_each_line(data, "export_jsonl", "export_file", |line| {
        count += 1;
        if count > super::MAX_SAMPLES {
            return Err("raw_export_event_cap");
        }
        let row: ExportRow = serde_json::from_str(line).map_err(|_| "raw_export_schema")?;
        if row.schema != SCHEMA || row.version != VERSION {
            return Err("raw_export_schema_version");
        }
        if row.work != work {
            return Err("raw_export_foreign_work");
        }
        let rows = streams.entry(row.stream).or_default();
        if row.sequence != rows.len() as u64
            || rows.last().is_some_and(|r| {
                r.monotonic_ns > row.monotonic_ns
                    || matches!(
                        r.event,
                        aegis_core::research_export::Event::End { .. }
                            | aegis_core::research_export::Event::LifecycleEnd { .. }
                            | aegis_core::research_export::Event::Aborted
                    )
            })
        {
            return Err("raw_export_sequence_clock_or_post_terminal");
        }
        rows.push(row);
        Ok(())
    })?;
    Ok(streams)
}

pub(super) fn rational(s: &str) -> Result<u128, &'static str> {
    if s.is_empty()
        || s.len() > 39
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return Err("raw_export_rational");
    }
    s.parse().map_err(|_| "raw_export_rational")
}
