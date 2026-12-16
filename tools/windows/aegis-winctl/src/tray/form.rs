//! The own-server form: address, SSH port, login, Password or Key, and
//! «Только TCP» for a server without enrolled QUIC. The
//! checks are the CLI's (`own_server::form_fields`, i.e. the macOS
//! `parse_draft` rules) and run before any secret leaves its field; the
//! arguments are the ones `aegis-winctl own-server install` takes, so the
//! window and the command share one implementation.

use std::ffi::OsString;
use std::path::PathBuf;

use aegis_provision::{parse_draft, AuthMode, Draft, ErrorCode, ProvisionError, SecretString};
use zeroize::Zeroize;

use super::l10n::{self, Lang};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Auth {
    Password,
    Key,
}

/// What the form holds, without the secrets themselves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FormInput {
    pub(crate) host: String,
    pub(crate) port: String,
    pub(crate) user: String,
    pub(crate) auth: Auth,
    pub(crate) key_path: Option<PathBuf>,
    /// The password field is not empty (Password mode).
    pub(crate) has_password: bool,
    /// «Только TCP»: the install asks for a server without enrolled QUIC
    /// (`--carriers tcp-only`). Off sends no choice.
    pub(crate) tcp_only: bool,
}

impl Default for FormInput {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: "22".into(),
            user: "root".into(),
            auth: Auth::Password,
            key_path: None,
            has_password: false,
            tcp_only: false,
        }
    }
}

/// Address, port and login by the macOS rules, then the chosen sign-in.
/// Nothing is read from a secret field before this passes.
pub(crate) fn validate(input: &FormInput, lang: Lang) -> Result<(), ProvisionError> {
    let lang = l10n::provision(lang);
    // The same probe as `own_server::form_fields`: a placeholder password,
    // never sent anywhere.
    let probe = Draft {
        host: input.host.clone(),
        port_text: input.port.clone(),
        user: input.user.clone(),
        auth: AuthMode::Password,
        password: SecretString::new("-".into()),
        key_pem: SecretString::new(String::new()),
        passphrase: SecretString::new(String::new()),
    };
    parse_draft(probe, lang)?;
    match input.auth {
        Auth::Password if !input.has_password => {
            Err(ProvisionError::new(ErrorCode::AuthMissing, "", lang))
        }
        Auth::Key if input.key_path.is_none() => {
            Err(ProvisionError::new(ErrorCode::AuthMissing, "", lang))
        }
        _ => Ok(()),
    }
}

/// `aegis-winctl own-server install …` for this form, as the CLI parses it.
/// No secret is ever an argument: the password and passphrase reach the
/// command through the window's console.
pub(crate) fn install_argv(input: &FormInput, lang: Lang) -> Vec<OsString> {
    let mut argv: Vec<OsString> = [
        "aegis-tray",
        "own-server",
        "install",
        "--host",
        input.host.trim(),
        "--port",
        input.port.trim(),
        "--user",
        input.user.trim(),
        "--lang",
        l10n::code(lang),
        "--existing",
        "ask",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    if let (Auth::Key, Some(path)) = (input.auth, &input.key_path) {
        argv.push("--key".into());
        argv.push(path.clone().into_os_string());
    }
    if input.tcp_only {
        argv.push("--carriers".into());
        argv.push("tcp-only".into());
    }
    argv
}

/// Invitation issuance never changes carriers and never redeems on this PC.
pub(crate) fn invitation_argv(input: &FormInput, lang: Lang, name: &str) -> Vec<OsString> {
    let mut input = input.clone();
    input.tcp_only = false;
    let mut argv = install_argv(&input, lang);
    if let Some(index) = argv.iter().position(|v| v == "--existing") {
        argv[index + 1] = "reuse".into();
    }
    argv.push("--no-enroll".into());
    if !name.is_empty() {
        argv.extend(["--device-name".into(), name.into()]);
    }
    argv
}

/// The shared core puts the new name into one shell word and refuses what
/// would end it; its size limit is 128 bytes.
pub(crate) fn new_name_ok(name: &str) -> bool {
    let breaks = |ch: char| ch.is_whitespace() || ch.is_control() || ch == '\'';
    !name.is_empty() && name.len() <= 128 && !name.contains(breaks)
}

/// The secrets taken from the form for one run. Wiped when dropped.
#[derive(Default)]
pub(crate) struct Secrets {
    pub(crate) password: Option<SecretString>,
    pub(crate) passphrase: Option<SecretString>,
}

impl Secrets {
    pub(crate) fn wipe(&mut self) {
        for secret in [&mut self.password, &mut self.passphrase]
            .into_iter()
            .flatten()
        {
            secret.wipe();
        }
        self.password = None;
        self.passphrase = None;
    }

    #[cfg(test)]
    pub(crate) fn holds_any(&self) -> bool {
        self.password.is_some() || self.passphrase.is_some()
    }
}

impl Drop for Secrets {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Secrets")
            .field("password", &self.password.as_ref().map(|_| "[redacted]"))
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

/// Longest secret a field may hold, in UTF-16 units (the CLI's line limit).
pub(crate) const FIELD_LIMIT: usize = 4096;

/// The UTF-16 text of a secret field (`GetWindowTextW`) as a secret. The
/// buffer is overwritten in every outcome; empty, too long, NUL-containing
/// or unpaired-surrogate text gives `None`.
pub(crate) fn secret_from_utf16(units: &mut [u16]) -> Option<SecretString> {
    let end = units
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(units.len());
    let result = if end == 0 || end > FIELD_LIMIT {
        None
    } else {
        String::from_utf16(&units[..end])
            .ok()
            .map(SecretString::new)
    };
    units.zeroize();
    result
}
