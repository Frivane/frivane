//! Own-server screen for the Android shell.
//!
//! Kotlin only draws [`view_json`]. Field checks, the five stage names and the
//! error sentences come from `aegis-provision`. A password, a private key and a
//! passphrase live in `SecretString` and are wiped on cancel, failure, success
//! and drop. Nothing here writes them to a log or to the status JSON.

use std::fs;
use std::io::Write;
use std::path::Path;

#[cfg(test)]
use aegis_provision::{decide, Decision};
use aegis_provision::{
    normalize_fingerprint, sentence as provision_sentence, stage_title, verify_release_package,
    ErrorCode, Lang, ProvisionError, SecretString, Stage,
};
use serde_json::{json, Value};

pub fn wipe(bytes: &mut [u8]) {
    if bytes.is_empty() {
        return;
    }
    // The C entry point is the one the shell is required to use.
    unsafe {
        aegis_provision::ffi::aegis_provision_secret_wipe(bytes.as_mut_ptr(), bytes.len());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Auth {
    Password,
    Key,
}

impl Auth {
    pub fn parse(value: &str) -> Self {
        if value == "key" {
            Self::Key
        } else {
            Self::Password
        }
    }

    #[cfg(test)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Key => "key",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Intent {
    Install,
    Update,
    Invite,
    Remove,
}

impl Intent {
    pub fn parse(value: &str) -> Self {
        match value {
            "update" => Self::Update,
            "invite" => Self::Invite,
            "remove" => Self::Remove,
            _ => Self::Install,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Update => "update",
            Self::Invite => "invite",
            Self::Remove => "remove",
        }
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostAction {
    Ask,
    Trusted,
    Mismatch,
    Certificate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Form,
    Confirm,
    Progress,
    Failed,
    Done,
}

impl Phase {
    fn as_str(self) -> &'static str {
        match self {
            Self::Form => "form",
            Self::Confirm => "confirm",
            Self::Progress => "progress",
            Self::Failed => "failed",
            Self::Done => "done",
        }
    }
}

pub struct Form {
    pub host: String,
    pub port_text: String,
    pub user: String,
    pub auth: Auth,
    pub password: SecretString,
    pub key_pem: SecretString,
    pub passphrase: SecretString,
}

impl Drop for Form {
    fn drop(&mut self) {
        self.password.wipe();
        self.key_pem.wipe();
        self.passphrase.wipe();
    }
}

pub struct Parsed {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: Option<SecretString>,
    pub key_pem: Option<SecretString>,
    pub passphrase: Option<SecretString>,
}

impl Drop for Parsed {
    fn drop(&mut self) {
        if let Some(secret) = &mut self.password {
            secret.wipe();
        }
        if let Some(secret) = &mut self.key_pem {
            secret.wipe();
        }
        if let Some(secret) = &mut self.passphrase {
            secret.wipe();
        }
    }
}

impl std::fmt::Debug for Parsed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Parsed")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("has_password", &self.password.is_some())
            .field("has_key", &self.key_pem.is_some())
            .finish()
    }
}

pub struct Screen {
    lang: Lang,
    phase: Phase,
    code: String,
    text: String,
    fingerprint_shown: String,
    saved_fingerprint: Option<String>,
    stage: Stage,
    installed: bool,
    device_id: String,
    remove_armed: bool,
    ask_existing: bool,
    busy: bool,
    holds: bool,
    intent: Intent,
}

impl Screen {
    pub fn new(lang: Lang) -> Self {
        Self {
            lang,
            phase: Phase::Form,
            code: String::new(),
            text: String::new(),
            fingerprint_shown: String::new(),
            saved_fingerprint: None,
            stage: Stage::Connecting,
            installed: false,
            device_id: String::new(),
            remove_armed: false,
            ask_existing: false,
            busy: false,
            holds: false,
            intent: Intent::Install,
        }
    }

    #[cfg(test)]
    pub fn holds_secret(&self) -> bool {
        self.holds
    }

    #[cfg(test)]
    pub fn installed(&self) -> bool {
        self.installed
    }

    pub fn set_lang(&mut self, lang: Lang) {
        self.lang = lang;
        if self.phase == Phase::Failed {
            if let Some(code) = ErrorCode::parse(&self.code) {
                self.text = provision_sentence(code, lang, "");
            }
        }
        if self.phase == Phase::Progress {
            self.text = stage_title(self.stage, lang).to_owned();
        }
    }

    /// Checks the form. On success the screen remembers that a secret was
    /// accepted, but the secret itself stays in the returned `Parsed`.
    pub fn accept(&mut self, form: Form) -> Result<Parsed, ProvisionError> {
        self.ask_existing = false;
        let parsed = parse_form(form, self.lang)?;
        self.holds = true;
        self.code.clear();
        self.text.clear();
        self.phase = Phase::Form;
        Ok(parsed)
    }

    #[cfg(test)]
    pub fn classify(&self, offered: &str, certificate: bool) -> HostAction {
        if certificate {
            return HostAction::Certificate;
        }
        let saved = self
            .saved_fingerprint
            .as_deref()
            .and_then(normalize_fingerprint);
        let Some(offered) = normalize_fingerprint(offered) else {
            return HostAction::Mismatch;
        };
        match decide(saved.as_deref(), &offered, false) {
            Decision::Accept => HostAction::Trusted,
            Decision::NeedsConfirm => HostAction::Ask,
            Decision::Certificate => HostAction::Certificate,
            Decision::Mismatch | Decision::Rejected => HostAction::Mismatch,
        }
    }

    pub fn show_fingerprint(&mut self, fingerprint: &str) {
        self.fingerprint_shown = fingerprint.to_owned();
        self.phase = Phase::Confirm;
        self.stage = Stage::Connecting;
        self.text = stage_title(Stage::Connecting, self.lang).to_owned();
    }

    pub fn accept_fingerprint(&mut self, fingerprint: &str) {
        if let Some(saved) = normalize_fingerprint(fingerprint) {
            self.saved_fingerprint = Some(saved);
        }
        self.phase = Phase::Progress;
        self.stage = Stage::Connecting;
        self.text = stage_title(self.stage, self.lang).to_owned();
    }

    pub fn set_stage(&mut self, stage: Stage) {
        self.stage = stage;
        self.phase = Phase::Progress;
        self.text = stage_title(stage, self.lang).to_owned();
        self.code = stage.code().to_owned();
    }

    pub fn fail(&mut self, code: ErrorCode) {
        self.text = provision_sentence(code, self.lang, "");
        self.code = code.as_str().to_owned();
        self.phase = Phase::Failed;
        self.holds = false;
        self.ask_existing = false;
        self.remove_armed = false;
        self.busy = false;
    }

    pub fn succeed(&mut self, device_id: &str, fingerprint: &str) {
        if let Some(saved) = normalize_fingerprint(fingerprint) {
            self.saved_fingerprint = Some(saved.clone());
            self.fingerprint_shown = saved;
        } else if !fingerprint.is_empty() {
            self.fingerprint_shown = fingerprint.to_owned();
        }
        self.device_id = device_id.to_owned();
        self.installed = true;
        self.holds = false;
        self.busy = false;
        self.remove_armed = false;
        self.ask_existing = false;
        self.phase = Phase::Done;
        self.code.clear();
        self.text.clear();
    }

    #[cfg(test)]
    pub fn cancel(&mut self) {
        self.holds = false;
        self.busy = false;
        self.ask_existing = false;
        self.remove_armed = false;
        self.phase = Phase::Form;
        self.code.clear();
        self.text.clear();
    }

    pub fn arm_remove(&mut self) {
        if self.installed {
            self.remove_armed = true;
        }
    }

    pub fn disarm_remove(&mut self) {
        self.remove_armed = false;
    }

    /// The second step only. The first call merely arms the dialog.
    pub fn confirm_remove(&mut self) -> bool {
        if !self.installed || !self.remove_armed {
            self.remove_armed = false;
            return false;
        }
        self.remove_armed = false;
        self.installed = false;
        self.saved_fingerprint = None;
        self.device_id.clear();
        self.holds = false;
        self.phase = Phase::Form;
        true
    }

    pub fn prepare(&mut self, intent: Intent) {
        self.intent = intent;
        self.phase = Phase::Form;
        self.holds = false;
        self.code.clear();
        self.text.clear();
        if intent != Intent::Remove {
            self.remove_armed = false;
        }
    }

    pub fn ask_existing(&mut self, ask: bool) {
        self.ask_existing = ask;
    }

    pub fn set_busy(&mut self, busy: bool) {
        self.busy = busy;
        if busy && self.phase == Phase::Form {
            self.phase = Phase::Progress;
            self.stage = Stage::Connecting;
            self.text = stage_title(self.stage, self.lang).to_owned();
        }
    }

    pub fn view_json(&self) -> String {
        let current = self.stage as i32;
        let steps: Vec<Value> = Stage::all()
            .iter()
            .enumerate()
            .map(|(index, stage)| {
                let n = index as i32;
                let mark = if self.phase == Phase::Failed && n == current {
                    "fail"
                } else if self.phase == Phase::Progress && n < current {
                    "done"
                } else if self.phase == Phase::Progress && n == current {
                    "active"
                } else if self.phase == Phase::Done {
                    "done"
                } else {
                    "wait"
                };
                json!({
                    "code": stage.code(),
                    "text": stage_title(*stage, self.lang),
                    "mark": mark,
                })
            })
            .collect();
        json!({
            "phase": self.phase.as_str(),
            "code": self.code,
            "text": self.text,
            "fingerprint": self.fingerprint_shown,
            "stage": current,
            "stage_code": self.stage.code(),
            "stage_text": stage_title(self.stage, self.lang),
            "steps": steps,
            "installed": self.installed,
            "remove_armed": self.remove_armed,
            "ask_existing": self.ask_existing,
            "ask_text": if self.ask_existing {
                provision_sentence(ErrorCode::ExistingChoiceRequired, self.lang, "")
            } else {
                String::new()
            },
            "busy": self.busy,
            "intent": self.intent.as_str(),
        })
        .to_string()
    }
}

trait AllStages {
    fn all() -> [Stage; 5];
}

impl AllStages for Stage {
    fn all() -> [Stage; 5] {
        [
            Stage::Connecting,
            Stage::Checking,
            Stage::Installing,
            Stage::Configuring,
            Stage::Enrolling,
        ]
    }
}

pub fn parse_form(mut form: Form, lang: Lang) -> Result<Parsed, ProvisionError> {
    let host = form.host.trim().to_owned();
    if host.is_empty()
        || host.len() > 253
        || !host
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-'))
    {
        return Err(ProvisionError::new(ErrorCode::EmptyHost, "", lang));
    }
    let port = if form.port_text.trim().is_empty() {
        22
    } else {
        form.port_text
            .trim()
            .parse::<u16>()
            .map_err(|_| ProvisionError::new(ErrorCode::BadPort, "ssh", lang))?
    };
    if port == 0 {
        return Err(ProvisionError::new(ErrorCode::BadPort, "ssh", lang));
    }
    let user = form.user.trim().to_owned();
    if user.is_empty()
        || user.len() > 32
        || !user
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
    {
        return Err(ProvisionError::new(ErrorCode::EmptyUser, "", lang));
    }
    let password = take_nonempty(&mut form.password);
    let key = take_nonempty(&mut form.key_pem);
    let passphrase = take_nonempty(&mut form.passphrase);
    match form.auth {
        Auth::Password => {
            if key.is_some() {
                return Err(ProvisionError::new(ErrorCode::AuthAmbiguous, "", lang));
            }
            let Some(password) = password else {
                return Err(ProvisionError::new(ErrorCode::AuthMissing, "", lang));
            };
            if !aegis_provision::password_allowed(password.expose()) {
                return Err(ProvisionError::new(ErrorCode::PasswordInvalid, "", lang));
            }
            Ok(Parsed {
                host,
                port,
                user,
                password: Some(password),
                key_pem: None,
                passphrase: None,
            })
        }
        Auth::Key => {
            if password.is_some() {
                return Err(ProvisionError::new(ErrorCode::AuthAmbiguous, "", lang));
            }
            let Some(key) = key else {
                return Err(ProvisionError::new(ErrorCode::AuthMissing, "", lang));
            };
            if let Some(passphrase) = &passphrase {
                if !aegis_provision::password_allowed(passphrase.expose()) {
                    return Err(ProvisionError::new(ErrorCode::KeyPassphrase, "", lang));
                }
            }
            aegis_provision::accept_identity(
                key.expose(),
                passphrase.as_ref().map(|value| value.expose()),
                lang,
            )?;
            Ok(Parsed {
                host,
                port,
                user,
                password: None,
                key_pem: Some(key),
                passphrase,
            })
        }
    }
}

#[cfg(test)]
pub fn key_text(bytes: &[u8], lang: Lang) -> Result<SecretString, ProvisionError> {
    if bytes.is_empty() || bytes.len() > 256 * 1024 || bytes.contains(&0) {
        return Err(ProvisionError::new(ErrorCode::KeyInvalid, "", lang));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| ProvisionError::new(ErrorCode::KeyInvalid, "", lang))?;
    if text.trim().is_empty() {
        return Err(ProvisionError::new(ErrorCode::KeyInvalid, "", lang));
    }
    Ok(SecretString::new(text.to_owned()))
}

pub fn package_gate(
    x86_64: &[u8],
    aarch64: &[u8],
    key: &[u8],
    lang: Lang,
) -> Result<(), ProvisionError> {
    if key.len() != 32 {
        return Err(ProvisionError::new(ErrorCode::PackageSignature, "", lang));
    }
    if x86_64.is_empty() || aarch64.is_empty() {
        return Err(ProvisionError::new(ErrorCode::PackageInvalid, "", lang));
    }
    let mut verify = [0u8; 32];
    verify.copy_from_slice(key);
    let opened_x86 = verify_release_package(x86_64, &verify)
        .map_err(|error| ProvisionError::new(error.code, "", lang))?;
    let opened_arm = verify_release_package(aarch64, &verify)
        .map_err(|error| ProvisionError::new(error.code, "", lang))?;
    if opened_x86.manifest.arch != "x86_64"
        || opened_arm.manifest.arch != "aarch64"
        || opened_x86.manifest.installer_sha256 != opened_arm.manifest.installer_sha256
    {
        return Err(ProvisionError::new(ErrorCode::PackageInvalid, "", lang));
    }
    Ok(())
}

fn take_nonempty(secret: &mut SecretString) -> Option<SecretString> {
    let value = secret.take();
    if value.is_empty() {
        None
    } else {
        Some(SecretString::new(value))
    }
}

pub fn write_marker(root: &Path, installed: bool, fingerprint: &str, device_id: &str) -> bool {
    let body = json!({
        "installed": installed,
        "fingerprint": fingerprint,
        "device_id": device_id,
    });
    let Ok(text) = serde_json::to_vec(&body) else {
        return false;
    };
    let path = root.join("own-server.json");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let Ok(mut file) = options.open(&path) else {
        return false;
    };
    file.write_all(&text).is_ok()
}

pub fn read_marker(root: &Path) -> Option<(bool, String, String)> {
    let text = fs::read_to_string(root.join("own-server.json")).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    let fingerprint = value
        .get("fingerprint")
        .and_then(|item| item.as_str())
        .unwrap_or("")
        .to_owned();
    let device_id = value
        .get("device_id")
        .and_then(|item| item.as_str())
        .unwrap_or("")
        .to_owned();
    let installed = value
        .get("installed")
        .and_then(|item| item.as_bool())
        .unwrap_or(false);
    Some((installed, fingerprint, device_id))
}

#[cfg(target_os = "android")]
mod controller;

#[cfg(target_os = "android")]
pub use controller::{
    accept_host, arm_remove, cancel, choose_existing, disarm_remove, prepare, preview, submit,
    view_json,
};

pub fn sentence(code: &str, lang: Lang) -> String {
    let Some(parsed) = ErrorCode::parse(code) else {
        return provision_sentence(ErrorCode::Internal, lang, "");
    };
    provision_sentence(parsed, lang, "")
}

include!("own_tests.rs");
