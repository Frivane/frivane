use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FrozenBins {
    pub schema_version: u8,
    pub statistic: String,
    pub units: String,
    pub frozen_unix_ms: u64,
    pub training_units_sha256: String,
    #[serde(default)]
    pub upper_exclusive_edges: Vec<u64>,
    #[serde(default)]
    pub feature_spec: Option<crate::privacy_features::FrozenFeatureSpec>,
}

impl FrozenBins {
    pub fn validate(&self, training_units_sha256: &str) -> Result<(), &'static str> {
        if self.frozen_unix_ms == 0 || self.training_units_sha256 != training_units_sha256 {
            return Err("invalid frozen scalar bins or training declaration binding");
        }
        match (&self.feature_spec, self.schema_version) {
            (None, 1)
                if self.statistic == "selected_captured_wire_frame_bytes"
                    && self.units == "bytes"
                    && (1..=255).contains(&self.upper_exclusive_edges.len())
                    && self.upper_exclusive_edges[0] != 0
                    && self.upper_exclusive_edges.windows(2).all(|p| p[0] < p[1]) => {}
            (Some(spec), 2) if self.statistic == "packet_joint_v1" && self.units == "joint_bin" => {
                spec.bins()?;
            }
            _ => return Err("invalid versioned frozen feature specification"),
        }
        Ok(())
    }

    pub fn bin_count(&self) -> Result<usize, &'static str> {
        self.feature_spec
            .as_ref()
            .map_or(Ok(self.upper_exclusive_edges.len() + 1), |s| s.bins())
    }

    pub fn feature(&self, selected_wire_frame_bytes: u64) -> usize {
        self.upper_exclusive_edges
            .partition_point(|edge| selected_wire_frame_bytes >= *edge)
    }
}
