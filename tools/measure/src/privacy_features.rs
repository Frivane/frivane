//! Frozen, bounded joint bins. No fitting on evaluation data or address output.
use crate::privacy_study::packet_rows::TrialStats;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FrozenFeatureSpec {
    pub version: u8,
    pub burst_gap_us: u64,
    pub axes: Vec<Axis>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Axis {
    pub metric: Metric,
    pub upper_exclusive_edges: Vec<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Metric {
    TotalBytes,
    OutgoingPermille,
    DurationUs,
    MaxIatUs,
    Bursts,
    /// First four directions, encoded as a binary trie (root 1); 0 = empty.
    DirectionPrefix,
    /// 0 = unknown (legacy/UDP/empty), 1 = neither, 2 = FIN, 3 = RST.
    Termination,
    /// Operator declaration: 0 unknown, 1 completed, 2 failed, 3 timed out.
    Outcome,
}

impl FrozenFeatureSpec {
    /// Ordinary C-06 alphabet: version 1 and at most 256 joint bins.
    pub fn bins(&self) -> Result<usize, &'static str> {
        self.bounded_bins(1, 256)
    }

    /// Chrome-baseline alphabet only. Version 2 may use four bins on each of
    /// six axes, which is 4096 joint bins and does not fit version 1.
    // `aegis-research-measure` compiles this module without the baseline
    // gate, so only `aegis-measure` calls this method.
    #[allow(dead_code)]
    pub fn bins_for_baseline(&self) -> Result<usize, &'static str> {
        self.bounded_bins(2, 4096)
    }

    fn bounded_bins(&self, version: u8, budget: usize) -> Result<usize, &'static str> {
        if self.version != version || self.burst_gap_us == 0 || !(1..=8).contains(&self.axes.len())
        {
            return Err("invalid frozen feature version, burst gap or axis budget");
        }
        let mut bins = 1usize;
        for (index, axis) in self.axes.iter().enumerate() {
            let edges = &axis.upper_exclusive_edges;
            if edges.is_empty()
                || edges.len() > 255
                || edges[0] == 0
                || edges.windows(2).any(|p| p[0] >= p[1])
                || self.axes[..index].iter().any(|a| a.metric == axis.metric)
            {
                return Err("invalid frozen feature edges or duplicate metric");
            }
            bins = bins
                .checked_mul(edges.len() + 1)
                .filter(|n| *n <= budget)
                .ok_or("joint feature alphabet exceeds versioned bin budget")?;
        }
        Ok(bins)
    }

    pub fn feature(&self, stats: &TrialStats, outcome: u64) -> usize {
        self.axes.iter().fold(0, |joint, axis| {
            let value = match axis.metric {
                Metric::TotalBytes => stats.selected_wire_frame_bytes,
                Metric::OutgoingPermille => stats
                    .outgoing_wire_frame_bytes
                    .saturating_mul(1000)
                    .checked_div(stats.selected_wire_frame_bytes)
                    .unwrap_or(0),
                Metric::DurationUs => stats.duration_us,
                Metric::MaxIatUs => stats.max_iat_us,
                Metric::Bursts => stats.bursts,
                Metric::DirectionPrefix => stats.direction_prefix,
                Metric::Termination => stats.termination,
                Metric::Outcome => outcome,
            };
            joint * (axis.upper_exclusive_edges.len() + 1)
                + axis
                    .upper_exclusive_edges
                    .partition_point(|edge| value >= *edge)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn version_two_supports_four_bins_on_all_six_baseline_axes() {
        let mut spec = FrozenFeatureSpec {
            version: 2,
            burst_gap_us: 1000,
            axes: [
                Metric::Bursts,
                Metric::DirectionPrefix,
                Metric::DurationUs,
                Metric::MaxIatUs,
                Metric::TotalBytes,
                Metric::Termination,
            ]
            .into_iter()
            .map(|metric| Axis {
                metric,
                upper_exclusive_edges: vec![1, 2, 3],
            })
            .collect(),
        };
        assert_eq!(spec.bins_for_baseline().unwrap(), 4096);
        assert!(spec.bins().is_err());
        spec.version = 1;
        assert!(spec.bins().is_err());
        assert!(spec.bins_for_baseline().is_err());
    }

    #[test]
    fn joint_axes_are_bounded_versioned_and_sensitive_to_each_observable() {
        let spec: FrozenFeatureSpec = serde_json::from_value(json!({"version":1,"burst_gap_us":10,
            "axes":[
                {"metric":"outgoing_permille","upper_exclusive_edges":[500]},
                {"metric":"duration_us","upper_exclusive_edges":[10]},
                {"metric":"max_iat_us","upper_exclusive_edges":[5]},
                {"metric":"bursts","upper_exclusive_edges":[2]},
                {"metric":"direction_prefix","upper_exclusive_edges":[4]},
                {"metric":"termination","upper_exclusive_edges":[1,2,3]},
                {"metric":"outcome","upper_exclusive_edges":[2]}]}))
        .unwrap();
        assert_eq!(spec.bins().unwrap(), 256);
        let base = TrialStats::default();
        let initial = spec.feature(&base, 0);
        for stats in [
            TrialStats {
                selected_wire_frame_bytes: 100,
                outgoing_wire_frame_bytes: 60,
                ..base
            },
            TrialStats {
                duration_us: 10,
                ..base
            },
            TrialStats {
                max_iat_us: 5,
                ..base
            },
            TrialStats { bursts: 2, ..base },
            TrialStats {
                direction_prefix: 4,
                ..base
            },
            TrialStats {
                termination: 3,
                ..base
            },
        ] {
            assert_ne!(spec.feature(&stats, 0), initial);
        }
        assert_ne!(spec.feature(&base, 2), initial);
        let mut bad = spec.clone();
        bad.axes.push(Axis {
            metric: Metric::TotalBytes,
            upper_exclusive_edges: vec![1],
        });
        assert!(bad.bins().is_err());
        bad = spec.clone();
        bad.axes[0] = bad.axes[1].clone();
        assert!(bad.bins().is_err());
        for edges in [vec![], vec![0], vec![2, 1], vec![1, 1], vec![1; 256]] {
            bad = spec.clone();
            bad.axes[0].upper_exclusive_edges = edges;
            assert!(bad.bins().is_err());
        }
        bad = spec;
        bad.version = 3;
        assert!(bad.bins().is_err());
    }

    #[test]
    fn ordinary_bins_reject_a_version_two_spec() {
        let spec = FrozenFeatureSpec {
            version: 2,
            burst_gap_us: 1000,
            axes: vec![Axis {
                metric: Metric::Bursts,
                upper_exclusive_edges: vec![1, 2, 3],
            }],
        };
        assert!(
            spec.bins().is_err(),
            "version 2 is the baseline alphabet, not an ordinary C-06 spec"
        );
    }
}
