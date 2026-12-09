//! Measured HTTP identity of a browser entry.

use serde::Deserialize;

use crate::family::ClientOs;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityProfile {
    /// Product major (Edge 157, Opera 140), not the Chromium brand version.
    pub major: u32,
    /// Only measured or derived OS strings; Android Chrome is a family rule.
    pub user_agents: Vec<UserAgent>,
    /// `sec-ch-ua` in wire order; empty = header not sent (Firefox, Safari).
    pub brands: Vec<Brand>,
    /// v1.1b: measured values; `None` = the carrier policy decides.
    pub accept_language: Option<String>,
    pub accept_encoding: Option<String>,
}

/// v1.1b: a user agent carries the window form it was measured in, so a
/// headless capture is never shown as the agent of a normal window.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserAgent {
    pub os: ClientOs,
    pub form: UaForm,
    pub value: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UaForm {
    Headed,
    Headless,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Brand {
    pub name: String,
    pub version: String,
}

impl IdentityProfile {
    /// The headed user agent for `os`, if one was measured or derived.
    pub fn headed_user_agent(&self, os: ClientOs) -> Option<&str> {
        self.user_agents
            .iter()
            .find(|ua| ua.os == os && ua.form == UaForm::Headed)
            .map(|ua| ua.value.as_str())
    }

    /// `sec-ch-ua` value in wire order, e.g. `"Chromium";v="157"`.
    pub fn sec_ch_ua(&self) -> Option<String> {
        if self.brands.is_empty() {
            return None;
        }
        Some(
            self.brands
                .iter()
                .map(|brand| format!("\"{}\";v=\"{}\"", brand.name, brand.version))
                .collect::<Vec<_>>()
                .join(", "),
        )
    }
}
