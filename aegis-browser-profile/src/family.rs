//! Browser families, client OS, request kinds and the per-family rules trait
//! (interface v1, v1.1, v1.1a and v1.1b of the browsers line).

use serde::Deserialize;

use crate::plan::{H2Plan, HttpIdentity, QuicPlan, TlsPlan};
use crate::schema::BrowserProfile;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    Chrome,
    Edge,
    Opera,
    Firefox,
    Safari,
}

impl Family {
    pub const ALL: [Family; 5] = [
        Family::Chrome,
        Family::Edge,
        Family::Opera,
        Family::Firefox,
        Family::Safari,
    ];

    pub const fn id_prefix(self) -> &'static str {
        match self {
            Family::Chrome => "chrome",
            Family::Edge => "edge",
            Family::Opera => "opera",
            Family::Firefox => "firefox",
            Family::Safari => "safari",
        }
    }

    pub fn from_id_prefix(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|family| family.id_prefix() == s)
    }

    pub const fn engine(self) -> Engine {
        match self {
            Family::Chrome | Family::Edge | Family::Opera => Engine::Chromium,
            Family::Firefox => Engine::Gecko,
            Family::Safari => Engine::WebKit,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Engine {
    Chromium,
    Gecko,
    WebKit,
}

/// Client OS. "Not supported" is `ClientOs::host() == None`, not a variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientOs {
    Windows,
    Macos,
    Linux,
    Android,
    Ios,
}

impl ClientOs {
    pub fn host() -> Option<Self> {
        if cfg!(target_os = "windows") {
            Some(ClientOs::Windows)
        } else if cfg!(target_os = "macos") {
            Some(ClientOs::Macos)
        } else if cfg!(target_os = "android") {
            Some(ClientOs::Android)
        } else if cfg!(target_os = "ios") {
            Some(ClientOs::Ios)
        } else if cfg!(target_os = "linux") {
            Some(ClientOs::Linux)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transport {
    Tcp,
    Quic,
}

/// Family admission on an OS. `Pending` is allowed but not qualified (as
/// Chrome on Android today); `Refused` fails before any handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OsAdmission {
    Admitted,
    Pending,
    Refused,
}

/// The request kind selects the header order and the H2 priority.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestKind {
    Navigation,
    FetchPost,
    Connect,
    /// v1.1b (Edge and Opera capture): GET, `sec-fetch-dest: image`.
    Image,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileError(pub String);

impl std::fmt::Display for ProfileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProfileError {}

/// Why an identity cannot be shown for this OS and request kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityError {
    Incoherent(&'static str),
    NotCaptured { os: ClientOs, field: &'static str },
}

/// Family rules on top of the shared schema checks. Plans are pure: they are
/// built from an already validated profile and do not fail; everything that
/// can refuse refuses in `validate` while the catalog is parsed.
pub trait FamilyRules {
    const FAMILY: Family;
    fn validate(p: &BrowserProfile) -> Result<(), ProfileError>;
    fn tls_plan(p: &BrowserProfile, t: Transport) -> TlsPlan;
    fn quic_plan(p: &BrowserProfile) -> QuicPlan;
    fn h2_plan(p: &BrowserProfile, kind: RequestKind) -> H2Plan;
    fn identity(
        p: &BrowserProfile,
        os: ClientOs,
        kind: RequestKind,
    ) -> Result<HttpIdentity, IdentityError>;
    fn allowed_on(os: ClientOs) -> OsAdmission;
}
