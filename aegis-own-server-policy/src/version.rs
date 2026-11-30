use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageVersionStatus {
    #[serde(default)]
    pub arch: Option<String>,
    pub version: Option<String>,
    pub build_number: Option<u64>,
    pub floor_build_number: Option<u64>,
    pub pending: bool,
}

impl PackageVersionStatus {
    pub fn valid(&self) -> bool {
        self.arch
            .as_deref()
            .is_none_or(|v| matches!(v, "x86_64" | "aarch64"))
            && self
                .version
                .as_deref()
                .is_none_or(|v| !v.is_empty() && v.len() <= 64 && !v.chars().any(char::is_control))
            && self.version.is_some() == self.build_number.is_some()
            && self.build_number.is_none_or(|v| v > 0)
            && self.floor_build_number.is_none_or(|v| v > 0)
            && self
                .build_number
                .is_none_or(|v| self.floor_build_number.is_some_and(|floor| floor >= v))
    }
}
