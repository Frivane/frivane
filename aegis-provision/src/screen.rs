//! Own-server screen model. The macOS window, and the later phone screens,
//! follow this: one form, a host-key confirmation, five progress stages,
//! and a Server section once this device is on its own server.
//!
//! Password, private key and passphrase live in `SecretString` and are wiped
//! on cancel, failure, success and drop. Nothing here writes them to a log.

use crate::error::{ErrorCode, ProvisionError};
use crate::hostkey::{self, Decision};
use crate::identity::decode_identity;
use crate::secret::{self, SecretString};
use crate::text::{self, Lang, Stage};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMode {
    Password,
    Key,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostKeyAction {
    Ask,
    Trusted,
    Mismatch,
    Certificate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsAction {
    Update,
    Invite,
    Remove,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsFollowup {
    /// Ask for SSH again. `existing` is `update` or `reuse`.
    NeedSsh {
        existing: &'static str,
        invite_only: bool,
    },
    ConfirmRemove,
}

#[derive(Clone, Debug)]
pub struct Draft {
    pub host: String,
    pub port_text: String,
    pub user: String,
    pub auth: AuthMode,
    pub password: SecretString,
    pub key_pem: SecretString,
    pub passphrase: SecretString,
}

impl Default for Draft {
    fn default() -> Self {
        Self {
            host: String::new(),
            port_text: "22".into(),
            user: String::new(),
            auth: AuthMode::Password,
            password: SecretString::new(String::new()),
            key_pem: SecretString::new(String::new()),
            passphrase: SecretString::new(String::new()),
        }
    }
}

impl Drop for Draft {
    fn drop(&mut self) {
        self.password.wipe();
        self.key_pem.wipe();
        self.passphrase.wipe();
    }
}

#[derive(Debug)]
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Phase {
    Form,
    Confirm {
        fingerprint: String,
    },
    Progress {
        stage: Stage,
    },
    Failed {
        code: String,
        text: String,
    },
    Done {
        device_id: String,
        fingerprint: String,
    },
}

impl std::fmt::Debug for Model {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Model")
            .field("phase", &self.phase)
            .field("installed", &self.installed)
            .field("holds_secret", &self.secrets.is_some())
            .finish()
    }
}

pub struct Model {
    pub phase: Phase,
    pub lang: Lang,
    pub installed: bool,
    pub saved_fingerprint: Option<String>,
    pub remove_armed: bool,
    secrets: Option<Parsed>,
}

impl Model {
    pub fn new(lang: Lang) -> Self {
        Self {
            phase: Phase::Form,
            lang,
            installed: false,
            saved_fingerprint: None,
            remove_armed: false,
            secrets: None,
        }
    }

    pub fn stages() -> [Stage; 5] {
        [
            Stage::Connecting,
            Stage::Checking,
            Stage::Installing,
            Stage::Configuring,
            Stage::Enrolling,
        ]
    }

    pub fn submit(&mut self, draft: Draft) -> Result<(), ProvisionError> {
        self.remove_armed = false;
        let parsed = parse_draft(draft, self.lang)?;
        self.secrets = Some(parsed);
        self.phase = Phase::Form;
        Ok(())
    }

    pub fn holds_secret(&self) -> bool {
        self.secrets.is_some()
    }

    /// What to do with the key the server just presented. A saved fingerprint
    /// that differs is a mismatch: the old value stays, and the screen does
    /// not ask again.
    pub fn classify_host_key(&self, offered: &str, certificate: bool) -> HostKeyAction {
        if certificate {
            return HostKeyAction::Certificate;
        }
        let saved = self
            .saved_fingerprint
            .as_deref()
            .and_then(hostkey::normalize_fingerprint);
        let Some(offered) = hostkey::normalize_fingerprint(offered) else {
            return HostKeyAction::Mismatch;
        };
        match hostkey::decide(saved.as_deref(), &offered, false) {
            Decision::Accept => HostKeyAction::Trusted,
            Decision::Mismatch => HostKeyAction::Mismatch,
            Decision::NeedsConfirm => HostKeyAction::Ask,
            Decision::Certificate => HostKeyAction::Certificate,
            Decision::Rejected => HostKeyAction::Mismatch,
        }
    }

    pub fn show_fingerprint(&mut self, fingerprint: &str) {
        self.phase = Phase::Confirm {
            fingerprint: fingerprint.to_owned(),
        };
    }

    pub fn accept_fingerprint(&mut self, fingerprint: &str) {
        if let Some(saved) = hostkey::normalize_fingerprint(fingerprint) {
            self.saved_fingerprint = Some(saved);
        }
        self.phase = Phase::Progress {
            stage: Stage::Connecting,
        };
    }

    pub fn set_stage(&mut self, stage: Stage) {
        self.phase = Phase::Progress { stage };
    }

    pub fn fail(&mut self, code: ErrorCode) {
        let text = text::sentence(code, self.lang, "");
        self.secrets = None;
        self.remove_armed = false;
        self.phase = Phase::Failed {
            code: code.as_str().to_owned(),
            text,
        };
    }

    pub fn succeed(&mut self, device_id: &str, fingerprint: &str) {
        if let Some(saved) = hostkey::normalize_fingerprint(fingerprint) {
            self.saved_fingerprint = Some(saved.clone());
            self.phase = Phase::Done {
                device_id: device_id.to_owned(),
                fingerprint: saved,
            };
        } else {
            self.phase = Phase::Done {
                device_id: device_id.to_owned(),
                fingerprint: fingerprint.to_owned(),
            };
        }
        self.secrets = None;
        self.installed = true;
        self.remove_armed = false;
    }

    pub fn cancel(&mut self) {
        self.secrets = None;
        self.remove_armed = false;
        self.phase = Phase::Form;
    }

    pub fn settings_visible(&self) -> bool {
        self.installed
    }

    pub fn begin_settings(&mut self, action: SettingsAction) -> SettingsFollowup {
        self.secrets = None;
        self.phase = Phase::Form;
        match action {
            SettingsAction::Update => SettingsFollowup::NeedSsh {
                existing: "update",
                invite_only: false,
            },
            SettingsAction::Invite => SettingsFollowup::NeedSsh {
                existing: "reuse",
                invite_only: true,
            },
            SettingsAction::Remove => {
                self.remove_armed = true;
                SettingsFollowup::ConfirmRemove
            }
        }
    }

    /// The second step of removal. The first call only arms the confirmation.
    pub fn confirm_remove(&mut self) -> bool {
        if !self.installed || !self.remove_armed {
            self.remove_armed = false;
            return false;
        }
        self.remove_armed = false;
        self.installed = false;
        self.saved_fingerprint = None;
        self.secrets = None;
        self.phase = Phase::Form;
        true
    }
}

impl Drop for Model {
    fn drop(&mut self) {
        self.secrets = None;
    }
}

pub fn parse_draft(mut draft: Draft, lang: Lang) -> Result<Parsed, ProvisionError> {
    let host = draft.host.trim().to_owned();
    if host.is_empty()
        || host.len() > 253
        || !host
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-'))
    {
        return Err(ProvisionError::new(ErrorCode::EmptyHost, "", lang));
    }
    let port = if draft.port_text.trim().is_empty() {
        22
    } else {
        draft
            .port_text
            .trim()
            .parse::<u16>()
            .map_err(|_| ProvisionError::new(ErrorCode::BadPort, "ssh", lang))?
    };
    if port == 0 {
        return Err(ProvisionError::new(ErrorCode::BadPort, "ssh", lang));
    }
    let user = draft.user.trim().to_owned();
    if user.is_empty()
        || user.len() > 32
        || !user
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
    {
        return Err(ProvisionError::new(ErrorCode::EmptyUser, "", lang));
    }
    let password = take_nonempty(&mut draft.password);
    let key = take_nonempty(&mut draft.key_pem);
    let passphrase = take_nonempty(&mut draft.passphrase);
    match draft.auth {
        AuthMode::Password => {
            if key.is_some() {
                return Err(ProvisionError::new(ErrorCode::AuthAmbiguous, "", lang));
            }
            let Some(password) = password else {
                return Err(ProvisionError::new(ErrorCode::AuthMissing, "", lang));
            };
            if !secret::password_allowed(password.expose()) {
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
        AuthMode::Key => {
            if password.is_some() {
                return Err(ProvisionError::new(ErrorCode::AuthAmbiguous, "", lang));
            }
            let Some(key) = key else {
                return Err(ProvisionError::new(ErrorCode::AuthMissing, "", lang));
            };
            if let Some(passphrase) = &passphrase {
                if !secret::password_allowed(passphrase.expose()) {
                    return Err(ProvisionError::new(ErrorCode::KeyPassphrase, "", lang));
                }
            }
            decode_identity(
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

pub fn key_from_bytes(bytes: &[u8], lang: Lang) -> Result<SecretString, ProvisionError> {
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

fn take_nonempty(secret: &mut SecretString) -> Option<SecretString> {
    let value = secret.expose().to_owned();
    secret.wipe();
    if value.is_empty() {
        None
    } else {
        Some(SecretString::new(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KNOWN: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const OTHER: &str = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

    fn password_draft(password: &str) -> Draft {
        Draft {
            host: "203.0.113.10".into(),
            port_text: "22".into(),
            user: "root".into(),
            auth: AuthMode::Password,
            password: SecretString::new(password.to_owned()),
            key_pem: SecretString::new(String::new()),
            passphrase: SecretString::new(String::new()),
        }
    }

    #[test]
    fn form_rejects_empty_fields_bad_ports_and_ambiguous_auth() {
        let missing = parse_draft(Draft::default(), Lang::Ru).unwrap_err();
        assert_eq!(missing.code, ErrorCode::EmptyHost);
        assert_eq!(
            text::sentence(missing.code, Lang::Ru, ""),
            "Укажите адрес сервера."
        );
        let mut bad_host = password_draft("pw");
        bad_host.host = "2001:db8::1".into();
        assert_eq!(
            parse_draft(bad_host, Lang::En).unwrap_err().code,
            ErrorCode::EmptyHost
        );
        let mut bad_port = password_draft("pw");
        bad_port.port_text = "0".into();
        assert_eq!(
            parse_draft(bad_port, Lang::En).unwrap_err().code,
            ErrorCode::BadPort
        );
        let mut huge = password_draft("pw");
        huge.port_text = "65536".into();
        assert_eq!(
            parse_draft(huge, Lang::En).unwrap_err().code,
            ErrorCode::BadPort
        );
        let mut blank_port = password_draft("pw");
        blank_port.port_text.clear();
        assert_eq!(parse_draft(blank_port, Lang::En).unwrap().port, 22);
        let mut no_user = password_draft("pw");
        no_user.user.clear();
        assert_eq!(
            parse_draft(no_user, Lang::En).unwrap_err().code,
            ErrorCode::EmptyUser
        );
        assert_eq!(
            parse_draft(password_draft(""), Lang::En).unwrap_err().code,
            ErrorCode::AuthMissing
        );
        let error = parse_draft(password_draft("bad\nsecret"), Lang::En).unwrap_err();
        assert_eq!(error.code, ErrorCode::PasswordInvalid);
        assert!(!error.to_string().contains("bad"));
        let mut both = password_draft("pw");
        both.key_pem = SecretString::new("-----BEGIN OPENSSH PRIVATE KEY-----\n".into());
        assert_eq!(
            parse_draft(both, Lang::En).unwrap_err().code,
            ErrorCode::AuthAmbiguous
        );
    }

    #[test]
    fn secrets_do_not_appear_in_debug_and_leave_on_every_exit() {
        let planted = "s3cret-value";
        let parsed = parse_draft(password_draft(planted), Lang::En).unwrap();
        assert!(!format!("{parsed:?}").contains(planted));
        let mut model = Model::new(Lang::En);
        model.submit(password_draft(planted)).unwrap();
        assert!(model.holds_secret());
        assert!(!format!("{model:?}").contains(planted));
        model.cancel();
        assert!(!model.holds_secret());
        model.submit(password_draft(planted)).unwrap();
        model.fail(ErrorCode::AuthFailed);
        assert!(!model.holds_secret());
        match &model.phase {
            Phase::Failed { code, text } => {
                assert_eq!(code, "auth_failed");
                assert!(!text.contains(planted));
            }
            other => panic!("expected failure, got {other:?}"),
        }
        model.submit(password_draft(planted)).unwrap();
        model.succeed("own-device", KNOWN);
        assert!(!model.holds_secret());
        assert!(model.installed);
    }

    #[test]
    fn host_key_mismatch_does_not_ask_or_replace_the_saved_one() {
        let mut model = Model::new(Lang::Ru);
        assert_eq!(model.classify_host_key(KNOWN, false), HostKeyAction::Ask);
        model.show_fingerprint(KNOWN);
        model.accept_fingerprint(KNOWN);
        assert_eq!(model.saved_fingerprint.as_deref(), Some(KNOWN));
        assert_eq!(
            model.classify_host_key(KNOWN, false),
            HostKeyAction::Trusted
        );
        assert_eq!(
            model.classify_host_key(OTHER, false),
            HostKeyAction::Mismatch
        );
        assert_eq!(model.saved_fingerprint.as_deref(), Some(KNOWN));
        assert_eq!(
            model.classify_host_key(OTHER, true),
            HostKeyAction::Certificate
        );
        assert_eq!(model.saved_fingerprint.as_deref(), Some(KNOWN));
    }

    #[test]
    fn progress_is_five_stages_and_settings_need_a_second_confirmation() {
        assert_eq!(Model::stages().len(), 5);
        assert_eq!(Model::stages()[0], Stage::Connecting);
        assert_eq!(Model::stages()[4], Stage::Enrolling);
        assert_eq!(
            text::stage_title(Stage::Installing, Lang::Ru),
            "Устанавливаем"
        );
        assert_eq!(
            text::stage_title(Stage::Enrolling, Lang::En),
            "Connecting this device"
        );
        let mut model = Model::new(Lang::En);
        assert!(!model.settings_visible());
        assert!(!model.confirm_remove());
        model.succeed("device-1", KNOWN);
        assert!(model.settings_visible());
        assert_eq!(
            model.begin_settings(SettingsAction::Update),
            SettingsFollowup::NeedSsh {
                existing: "update",
                invite_only: false
            }
        );
        assert_eq!(
            model.begin_settings(SettingsAction::Invite),
            SettingsFollowup::NeedSsh {
                existing: "reuse",
                invite_only: true
            }
        );
        assert_eq!(
            model.begin_settings(SettingsAction::Remove),
            SettingsFollowup::ConfirmRemove
        );
        assert!(model.installed);
        assert!(model.confirm_remove());
        assert!(!model.installed);
        assert!(model.saved_fingerprint.is_none());
    }

    #[test]
    fn key_bytes_and_a_real_openssh_key_roundtrip() {
        assert_eq!(
            key_from_bytes(b"", Lang::En).unwrap_err().code,
            ErrorCode::KeyInvalid
        );
        assert_eq!(
            key_from_bytes(b"a\0b", Lang::En).unwrap_err().code,
            ErrorCode::KeyInvalid
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ed");
        let status = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&path)
            .status();
        let Ok(status) = status else {
            return;
        };
        if !status.success() {
            return;
        }
        let bytes = std::fs::read(&path).unwrap();
        let secret = key_from_bytes(&bytes, Lang::En).unwrap();
        assert!(!format!("{secret:?}").contains("OPENSSH"));
        let draft = Draft {
            host: "vps.example".into(),
            port_text: "2222".into(),
            user: "admin".into(),
            auth: AuthMode::Key,
            password: SecretString::new(String::new()),
            key_pem: secret,
            passphrase: SecretString::new(String::new()),
        };
        let parsed = parse_draft(draft, Lang::Ru).unwrap();
        assert_eq!(parsed.port, 2222);
        assert!(parsed.key_pem.is_some());
        assert!(parsed.password.is_none());

        let locked = dir.path().join("locked");
        assert!(std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "phrase-1", "-f"])
            .arg(&locked)
            .status()
            .unwrap()
            .success());
        let pem = SecretString::new(std::fs::read_to_string(&locked).unwrap());
        let encrypted = Draft {
            host: "vps.example".into(),
            port_text: "22".into(),
            user: "admin".into(),
            auth: AuthMode::Key,
            password: SecretString::new(String::new()),
            key_pem: pem,
            passphrase: SecretString::new(String::new()),
        };
        assert_eq!(
            parse_draft(encrypted, Lang::En).unwrap_err().code,
            ErrorCode::KeyEncrypted
        );
    }
}
