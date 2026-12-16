//! `aegis-winctl own-server`: install AEGIS on a VPS the person already has,
//! over SSH, with the same `aegis-provision` core as the macOS «Свой сервер…»
//! window. Phase 1 of `docs/platforms/windows/own-server.md`.
//!
//! Password, private key, passphrase and invitation never come from argv and
//! never reach stdout, stderr, `result.json` or a panic message. They live in
//! `SecretString`, move into the library request (which wipes them), and every
//! local copy is wiped on success, failure and retry. The host key is pinned:
//! a saved or given fingerprint must match exactly, a first sight needs an
//! explicit «да» at the console, and nothing else accepts a key.

// `console` and `store` are crate-visible for aegis-tray (src/tray), which
// answers the same questions from its window and stages invitations with
// the same private files.
pub(crate) mod console;
#[cfg(test)]
mod invitation_tests;
mod lifecycle;
#[cfg(test)]
mod tests;

use std::fs;
use std::io::{self, Read};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};

use aegis_provision::{
    key_from_bytes, parse_draft, stage_title, AuthMode, Carriers, Choice, Draft, ErrorCode,
    ExistingIntent, ExistingKind, InstallRequest, Lang, OfferedPackages, Outcome, Parsed,
    ProductMode, ProvisionError, SecretString, Stage,
};
use clap::{Args, Subcommand};
use serde_json::{json, Value};
use zeroize::Zeroize;

use self::console::{Console, SecretKind};
use super::WinctlError;

/// Exit status of every own-server failure. Same as `aegis-provision`: exit 2
/// and one JSON line `{"code","detail","text"}` on stderr. The code strings
/// and texts come from `aegis-provision/src/error.rs` and `text.rs`, the same
/// ones the macOS window shows.
pub(crate) const EXIT_PROVISION: i32 = 2;
/// Exit status of an enrollment the server refused for its invitation:
/// expired, already used or unknown. The server does not say which. An
/// elevated run hands its stderr to nobody, so the window learns this case
/// from the status alone.
pub(crate) const EXIT_INVITATION_REFUSED: i32 = 3;
/// `detail` of that refusal.
const INVITATION_REFUSED: &str = "invitation-refused";

/// Packages and the verifying key next to `aegis-winctl.exe`, the names the
/// macOS app seals in its bundle.
pub(crate) const PACKAGE_NAMES: [&str; 2] = ["own-server-x86_64.aegis", "own-server-aarch64.aegis"];
pub(crate) const PUBKEY_NAME: &str = "own-server.pub";
const MAX_PACKAGE: u64 = 130 * 1024 * 1024;
const MAX_KEY_FILE: u64 = 256 * 1024;

#[derive(Args)]
pub(super) struct OwnServerArgs {
    #[command(subcommand)]
    command: OwnServerCommand,
}

#[derive(Subcommand)]
enum OwnServerCommand {
    /// List devices/status, name or permanently revoke a device through pinned SSH.
    Manage(Box<lifecycle::ManageArgs>),
    /// Установить AEGIS на свой VPS по SSH / Install AEGIS on your own VPS over SSH.
    Install(Box<InstallArgs>),
    /// Подключить это устройство по сохранённому приглашению / Enroll this device from a saved invitation.
    Enroll(EnrollArgs),
}

#[derive(Args, Debug)]
struct InstallArgs {
    #[arg(long)]
    adopt_legacy_package_state: bool,
    /// Name the device receiving this invitation before exporting it.
    #[arg(long)]
    device_name: Option<String>,
    /// Адрес сервера: имя или IPv4 / Server address: name or IPv4.
    #[arg(long)]
    host: String,
    /// Порт SSH / SSH port.
    #[arg(long, default_value = "22")]
    port: String,
    /// Логин SSH / SSH login.
    #[arg(long)]
    user: String,
    /// Приватный ключ OpenSSH; парольную фразу спросим без эха /
    /// OpenSSH private key file; the passphrase is asked without echo.
    #[arg(long, value_name = "PATH")]
    key: Option<PathBuf>,
    /// Прочитать пароль SSH из stdin (для скриптов) / Read the SSH password from stdin (scripts).
    #[arg(long)]
    password_stdin: bool,
    /// Ожидаемый отпечаток ключа сервера, SHA256:… / Expected server key fingerprint, SHA256:….
    #[arg(long)]
    fingerprint: Option<String>,
    /// Подписанный пакет сервера; до двух (x86_64, aarch64) / Signed server package; up to two.
    #[arg(long = "package", value_name = "PATH")]
    packages: Vec<PathBuf>,
    /// Открытый ключ подписи пакетов (hex) / Package signing public key (hex).
    #[arg(long, value_name = "PATH")]
    pubkey: Option<PathBuf>,
    /// Каталог состояния: отпечатки и результаты / State directory: pins and results.
    #[arg(long, value_name = "DIR")]
    state_dir: Option<PathBuf>,
    /// ask | update | reuse
    #[arg(long, default_value = "ask")]
    existing: String,
    /// full-wide-tun | socks-only
    #[arg(long, default_value = "full-wide-tun")]
    product_mode: String,
    /// quic | tcp-only. Без флага новый сервер получает QUIC, а обновление
    /// сохраняет то, что стоит; tcp-only — сервер без QUIC (UDP 443 не нужен) /
    /// Without it a new server offers QUIC and an update keeps what is installed;
    /// tcp-only: a server without QUIC (no UDP 443).
    #[arg(long, value_name = "quic|tcp-only")]
    carriers: Option<String>,
    #[arg(long, default_value_t = 443)]
    relay_port: u16,
    #[arg(long, default_value_t = 9445)]
    enroll_port: u16,
    /// IPv4, по которому устройства будут звать сервер / IPv4 devices dial.
    #[arg(long)]
    advertise: Option<String>,
    /// ru | en
    #[arg(long, default_value = "ru")]
    lang: String,
    /// aegis-client для подключения этого устройства / aegis-client used to enroll this device.
    #[arg(long, value_name = "PATH")]
    client: Option<PathBuf>,
    /// Только сервер, без подключения этого устройства / Install the server only.
    #[arg(long)]
    no_enroll: bool,
}

#[derive(Args, Debug)]
struct EnrollArgs {
    /// Каталог результата установки (с bundle и invitation) / Result directory of an install.
    #[arg(long, value_name = "DIR")]
    dir: PathBuf,
    #[arg(long, value_name = "PATH")]
    client: Option<PathBuf>,
    /// ru | en
    #[arg(long, default_value = "ru")]
    lang: String,
}

impl OwnServerArgs {
    fn lang(&self) -> Lang {
        let text = match &self.command {
            OwnServerCommand::Manage(args) => args.lang(),
            OwnServerCommand::Install(args) => &args.lang,
            OwnServerCommand::Enroll(args) => &args.lang,
        };
        Lang::parse(text).unwrap_or(Lang::En)
    }
}

pub(crate) type SharedConsole = Arc<Mutex<Box<dyn Console>>>;
pub(crate) type Installer = Box<dyn Fn(&mut InstallRequest) -> Result<Outcome, ProvisionError>>;

/// Everything outside this module that a command touches; tests replace it.
pub(crate) struct Env {
    pub(crate) console: SharedConsole,
    pub(crate) stdin: Box<dyn Read>,
    pub(crate) installer: Installer,
    pub(crate) exe_dir: Option<PathBuf>,
    pub(crate) elevated: bool,
}

impl Env {
    fn real() -> Self {
        Self {
            console: Arc::new(Mutex::new(console::terminal())),
            stdin: Box::new(io::stdin()),
            installer: Box::new(network_install),
            exe_dir: std::env::current_exe()
                .ok()
                .and_then(|path| path.parent().map(Path::to_path_buf)),
            elevated: super::is_elevated(),
        }
    }
}

pub(crate) fn network_install(request: &mut InstallRequest) -> Result<Outcome, ProvisionError> {
    let lang = request.lang;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| failed(ErrorCode::Internal, "runtime", lang))?;
    runtime.block_on(aegis_provision::install(request))
}

pub(super) fn run(args: OwnServerArgs) -> Result<Value, WinctlError> {
    let lang = args.lang();
    // A panic message could quote anything held at that moment. Report the
    // code `internal` instead and print nothing else.
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut env = Env::real();
        execute(args, &mut env)
    }));
    std::panic::set_hook(previous);
    let result = outcome.unwrap_or_else(|_| Err(failed(ErrorCode::Internal, "panic", lang)));
    match result {
        Ok(value) => Ok(value),
        Err(error) => {
            eprintln!("{}", failure_line(&error));
            eprintln!("{}", failure_body(&error));
            std::process::exit(exit_status(&error));
        }
    }
}

pub(crate) fn exit_status(error: &ProvisionError) -> i32 {
    if error.code == ErrorCode::EnrollFailed && error.detail == INVITATION_REFUSED {
        EXIT_INVITATION_REFUSED
    } else {
        EXIT_PROVISION
    }
}

/// `aegis-client device redeem` names the authority's refusal
/// `enrollment_rejected`; its plain-text form starts with this sentence.
fn invitation_refused(stderr: &[u8]) -> bool {
    let text = String::from_utf8_lossy(stderr);
    text.contains("enrollment_rejected") || text.contains("enrollment authority rejected")
}

pub(crate) fn execute(args: OwnServerArgs, env: &mut Env) -> Result<Value, ProvisionError> {
    match args.command {
        OwnServerCommand::Manage(args) => lifecycle::execute(*args, env),
        OwnServerCommand::Install(args) => install_command(*args, env),
        OwnServerCommand::Enroll(args) => enroll_command(args, env),
    }
}

pub(crate) fn failure_body(error: &ProvisionError) -> Value {
    json!({
        "ok": false,
        "code": error.code.as_str(),
        "detail": error.detail,
        "text": error.to_string(),
    })
}

fn failure_line(error: &ProvisionError) -> String {
    match error.lang {
        Lang::Ru => format!("Ошибка ({}): {error}", error.code.as_str()),
        Lang::En | Lang::Es => format!("Error ({}): {error}", error.code.as_str()),
    }
}

fn failed(code: ErrorCode, detail: &str, lang: Lang) -> ProvisionError {
    ProvisionError::new(code, detail, lang)
}

fn tr(lang: Lang, ru: &str, en: &str) -> String {
    match lang {
        Lang::Ru => ru.to_owned(),
        Lang::En | Lang::Es => en.to_owned(),
    }
}

fn lock(console: &SharedConsole) -> MutexGuard<'_, Box<dyn Console>> {
    console
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn parse_lang(value: &str) -> Result<Lang, ProvisionError> {
    Lang::parse(value).ok_or_else(|| failed(ErrorCode::Internal, "lang", Lang::En))
}

/// Password, key and passphrase between reading and the library request.
/// Wiped by `wipe` and on drop.
#[derive(Default)]
pub(crate) struct Credentials {
    pub(crate) password: Option<SecretString>,
    pub(crate) key_pem: Option<SecretString>,
    pub(crate) passphrase: Option<SecretString>,
}

impl Credentials {
    pub(crate) fn wipe(&mut self) {
        for secret in [&mut self.password, &mut self.key_pem, &mut self.passphrase]
            .into_iter()
            .flatten()
        {
            secret.wipe();
        }
        self.password = None;
        self.key_pem = None;
        self.passphrase = None;
    }

    fn auth(&self) -> AuthMode {
        if self.key_pem.is_some() {
            AuthMode::Key
        } else {
            AuthMode::Password
        }
    }
}

impl Drop for Credentials {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Credentials")
            .field("password", &self.password.as_ref().map(|_| "[redacted]"))
            .field("key_pem", &self.key_pem.as_ref().map(|_| "[redacted]"))
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

fn empty_secret() -> SecretString {
    SecretString::new(String::new())
}

fn copy_secret(secret: &Option<SecretString>) -> SecretString {
    secret.clone().unwrap_or_else(empty_secret)
}

/// Host, port and login checked by the same rules as the macOS form, before
/// any secret is asked for. The placeholder password never leaves here.
fn form_fields(args: &InstallArgs, lang: Lang) -> Result<(String, u16, String), ProvisionError> {
    let probe = Draft {
        host: args.host.clone(),
        port_text: args.port.clone(),
        user: args.user.clone(),
        auth: AuthMode::Password,
        password: SecretString::new("-".into()),
        key_pem: empty_secret(),
        passphrase: empty_secret(),
    };
    let parsed = parse_draft(probe, lang)?;
    Ok((parsed.host.clone(), parsed.port, parsed.user.clone()))
}

fn parse_existing(value: &str, lang: Lang) -> Result<(ExistingIntent, bool), ProvisionError> {
    match value {
        "ask" => Ok((ExistingIntent::Ask, false)),
        "update" => Ok((ExistingIntent::Update, false)),
        // «Использовать как есть»: only a new invitation, as the macOS
        // «Пригласить устройство»; a server without AEGIS is refused.
        "reuse" => Ok((ExistingIntent::Reuse, true)),
        _ => Err(failed(ErrorCode::Internal, "existing", lang)),
    }
}

/// `--carriers`: absent leaves the choice to the library (a new server
/// offers enrolled QUIC, an update keeps what the server offers).
fn parse_carriers(value: Option<&str>, lang: Lang) -> Result<Option<Carriers>, ProvisionError> {
    value
        .map(|text| {
            Carriers::parse(text).ok_or_else(|| failed(ErrorCode::Internal, "carriers", lang))
        })
        .transpose()
}

fn parse_advertise(value: Option<&str>, lang: Lang) -> Result<Option<Ipv4Addr>, ProvisionError> {
    match value {
        None => Ok(None),
        Some(text) => text
            .parse()
            .map(Some)
            .map_err(|_| failed(ErrorCode::BadPort, "advertise", lang)),
    }
}

fn read_bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut file = fs::File::open(path)?;
    if file.metadata()?.len() > limit {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "size"));
    }
    let mut bytes = Vec::with_capacity(file.metadata()?.len() as usize + 1);
    (&mut file).take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        bytes.zeroize();
        return Err(io::Error::new(io::ErrorKind::InvalidData, "size"));
    }
    Ok(bytes)
}

pub(crate) fn load_packages(
    given: &[PathBuf],
    exe_dir: Option<&Path>,
    lang: Lang,
) -> Result<OfferedPackages, ProvisionError> {
    let paths: Vec<PathBuf> = if given.is_empty() {
        exe_dir
            .map(|dir| {
                PACKAGE_NAMES
                    .iter()
                    .map(|name| dir.join(name))
                    .filter(|path| path.is_file())
                    .collect()
            })
            .unwrap_or_default()
    } else {
        given.to_vec()
    };
    if paths.is_empty() || paths.len() > 2 {
        return Err(failed(ErrorCode::PackageInvalid, "count", lang));
    }
    let mut blobs = Vec::with_capacity(paths.len());
    for path in &paths {
        blobs.push(
            read_bounded(path, MAX_PACKAGE)
                .map_err(|_| failed(ErrorCode::PackageInvalid, "read", lang))?,
        );
    }
    Ok(if blobs.len() == 1 {
        OfferedPackages::One(blobs.remove(0))
    } else {
        OfferedPackages::Set(blobs)
    })
}

pub(crate) fn load_pubkey(
    given: Option<&Path>,
    exe_dir: Option<&Path>,
    lang: Lang,
) -> Result<[u8; 32], ProvisionError> {
    let refused = || failed(ErrorCode::PackageSignature, "pubkey", lang);
    let path = match given {
        Some(path) => path.to_path_buf(),
        None => exe_dir
            .map(|dir| dir.join(PUBKEY_NAME))
            .ok_or_else(refused)?,
    };
    let bytes = read_bounded(&path, 4096).map_err(|_| refused())?;
    let decoded = if bytes.len() == 32 {
        bytes
    } else {
        let text = String::from_utf8_lossy(&bytes);
        hex_decode(text.trim()).ok_or_else(refused)?
    };
    decoded.try_into().map_err(|_| refused())
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).ok())
        .collect()
}

pub(crate) fn read_key_file(path: &Path, lang: Lang) -> Result<SecretString, ProvisionError> {
    let mut bytes =
        read_bounded(path, MAX_KEY_FILE).map_err(|_| failed(ErrorCode::KeyInvalid, "", lang))?;
    let key = key_from_bytes(&bytes, lang);
    bytes.zeroize();
    key
}

pub(crate) fn read_stdin_secret(
    stdin: &mut dyn Read,
    lang: Lang,
) -> Result<SecretString, ProvisionError> {
    let limit = console::LINE_LIMIT + 2;
    let mut bytes = Vec::with_capacity(limit);
    if (&mut *stdin)
        .take(limit as u64)
        .read_to_end(&mut bytes)
        .is_err()
    {
        bytes.zeroize();
        return Err(failed(ErrorCode::PasswordInvalid, "stdin", lang));
    }
    console::secret_from_line(bytes).map_err(|_| failed(ErrorCode::PasswordInvalid, "", lang))
}

/// Same algorithm as `aegis-provision`'s hostkey module: `SHA256:` plus 43
/// base64 characters, padding dropped.
pub(crate) fn normalize_fingerprint(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let body = match trimmed.get(..7) {
        Some(prefix) if prefix.eq_ignore_ascii_case("SHA256:") => trimmed[7..].trim(),
        _ => trimmed,
    };
    let body = body.trim_end_matches('=');
    let alphabet = body
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'));
    (body.len() == 43 && alphabet).then(|| format!("SHA256:{body}"))
}

/// The fingerprint this run must see. A given value and a saved one that
/// differ stop the run: the saved pin is never replaced silently.
pub(crate) fn choose_pin(
    given: Option<&str>,
    saved: Option<&str>,
    lang: Lang,
) -> Result<Option<String>, ProvisionError> {
    match (given, saved) {
        (Some(given), Some(saved)) => {
            let given_norm = normalize_fingerprint(given)
                .ok_or_else(|| failed(ErrorCode::HostKeyRejected, "fingerprint", lang))?;
            match normalize_fingerprint(saved) {
                Some(saved_norm) if saved_norm == given_norm => Ok(Some(given_norm)),
                _ => Err(failed(ErrorCode::HostKeyMismatch, "", lang)),
            }
        }
        (Some(value), None) | (None, Some(value)) => Ok(Some(value.to_owned())),
        (None, None) => Ok(None),
    }
}

fn pin_key(host: &str, port: u16) -> String {
    format!("{host}:{port}")
}

/// A missing file is no pin. A file or entry that is present but damaged is
/// refused: a damaged pin must not fall through to a fresh confirmation.
pub(crate) fn load_pin(
    state: &Path,
    host: &str,
    port: u16,
    lang: Lang,
) -> Result<Option<String>, ProvisionError> {
    let path = state.join("fingerprints.json");
    let bytes = match read_bounded(&path, 1024 * 1024) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(failed(ErrorCode::HostKeyRejected, "fingerprints", lang)),
    };
    let map: serde_json::Map<String, Value> = serde_json::from_slice(&bytes)
        .map_err(|_| failed(ErrorCode::HostKeyRejected, "fingerprints", lang))?;
    match map.get(&pin_key(host, port)) {
        None => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(failed(ErrorCode::HostKeyRejected, "fingerprints", lang)),
    }
}

fn save_pin(
    state: &Path,
    host: &str,
    port: u16,
    fingerprint: &str,
    machine: bool,
    lang: Lang,
) -> Result<(), ProvisionError> {
    let fingerprint = normalize_fingerprint(fingerprint)
        .ok_or_else(|| failed(ErrorCode::HostKeyRejected, "fingerprint", lang))?;
    store::ensure_private_dir(state, machine)
        .map_err(|_| failed(ErrorCode::Internal, "state-dir", lang))?;
    let path = state.join("fingerprints.json");
    let mut map: serde_json::Map<String, Value> = match read_bounded(&path, 1024 * 1024) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|_| failed(ErrorCode::HostKeyRejected, "fingerprints", lang))?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => serde_json::Map::new(),
        Err(_) => return Err(failed(ErrorCode::HostKeyRejected, "fingerprints", lang)),
    };
    map.insert(pin_key(host, port), Value::String(fingerprint));
    let bytes =
        serde_json::to_vec_pretty(&map).map_err(|_| failed(ErrorCode::Internal, "state", lang))?;
    store::replace_private(&path, &bytes, machine)
        .map_err(|_| failed(ErrorCode::Internal, "state", lang))
}

fn default_state_dir(elevated: bool) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let base = if elevated {
            std::env::var_os("ProgramData")
        } else {
            std::env::var_os("LOCALAPPDATA")
        };
        base.map(|base| PathBuf::from(base).join("AEGIS-OwnServer"))
    }
    #[cfg(not(windows))]
    {
        let _ = elevated;
        std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state"))
            })
            .map(|base| base.join("aegis-own-server"))
    }
}

fn state_dir(given: Option<&Path>, elevated: bool, lang: Lang) -> Result<PathBuf, ProvisionError> {
    let path = match given {
        Some(path) => path.to_path_buf(),
        None => default_state_dir(elevated)
            .ok_or_else(|| failed(ErrorCode::Internal, "state-dir", lang))?,
    };
    if !path.is_absolute() {
        return Err(failed(ErrorCode::Internal, "state-dir", lang));
    }
    Ok(path)
}

/// A device id from the server becomes a directory name: letters, digits,
/// `-` and `_` only.
pub(crate) fn device_id_ok(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn is_yes(answer: &str) -> bool {
    matches!(
        answer.trim().to_lowercase().as_str(),
        "да" | "д" | "yes" | "y"
    )
}

/// The first-sight question. The full fingerprint is shown; only an explicit
/// «да»/«yes» accepts it. No console means no.
pub(crate) fn confirm_host_key(console: &SharedConsole, fingerprint: &str, lang: Lang) -> bool {
    let mut console = lock(console);
    if !console.interactive() {
        return false;
    }
    // A window shows the whole fingerprint with its own two buttons.
    if let Some(decision) = console.host_key_decision(fingerprint) {
        return decision;
    }
    console.say(&tr(
        lang,
        &format!(
            "Ключ сервера / Server key:\n  {fingerprint}\nСверьте его с консолью VPS: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
        ),
        &format!(
            "Server key:\n  {fingerprint}\nCompare it with the VPS console: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
        ),
    ));
    let question = tr(
        lang,
        "Это мой сервер? Введите «да» или «нет»: ",
        "Is this my server? Type yes or no: ",
    );
    matches!(console.answer(&question), Ok(Some(answer)) if is_yes(&answer))
}

pub(crate) fn choose_existing(console: &SharedConsole, lang: Lang) -> Choice {
    let mut console = lock(console);
    if !console.interactive() {
        return Choice::Cancel;
    }
    if let Some(choice) = console.existing_decision() {
        return choice;
    }
    console.say(&tr(
        lang,
        "На сервере уже стоит AEGIS.\n  1 — Обновить: новая программа, УЦ и устройства остаются\n  2 — Использовать как есть: только новое приглашение\n  3 — Отмена",
        "AEGIS is already installed.\n  1 — Update: new program, the authority and devices stay\n  2 — Use as is: only a new invitation\n  3 — Cancel",
    ));
    let question = tr(lang, "Выбор [1/2/3]: ", "Choice [1/2/3]: ");
    match console.answer(&question) {
        Ok(Some(answer)) => match answer.trim().to_lowercase().as_str() {
            "1" | "обновить" | "update" => Choice::Update,
            "2" | "использовать" | "reuse" => Choice::Reuse,
            _ => Choice::Cancel,
        },
        _ => Choice::Cancel,
    }
}

pub(crate) fn progress_line(stage: Stage, lang: Lang) -> String {
    format!("[{}/5] {}", stage as i32 + 1, stage_title(stage, lang))
}

/// Read the credentials named by the arguments. A key file and stdin are
/// exclusive; with neither, the password is asked at the console.
fn read_credentials(
    args: &InstallArgs,
    host: &str,
    user: &str,
    env: &mut Env,
    lang: Lang,
) -> Result<Credentials, ProvisionError> {
    let mut credentials = Credentials::default();
    match (&args.key, args.password_stdin) {
        (Some(_), true) => return Err(failed(ErrorCode::AuthAmbiguous, "", lang)),
        (Some(path), false) => credentials.key_pem = Some(read_key_file(path, lang)?),
        (None, true) => credentials.password = Some(read_stdin_secret(&mut *env.stdin, lang)?),
        (None, false) => {
            let prompt = tr(
                lang,
                &format!("Пароль SSH для {user}@{host}: "),
                &format!("SSH password for {user}@{host}: "),
            );
            match lock(&env.console).secret_for(SecretKind::Login, &prompt) {
                Ok(Some(password)) => credentials.password = Some(password),
                Ok(None) => return Err(failed(ErrorCode::AuthMissing, "", lang)),
                Err(_) => return Err(failed(ErrorCode::PasswordInvalid, "", lang)),
            }
        }
    }
    Ok(credentials)
}

/// The macOS form rules on the real credentials. An encrypted key asks for
/// its passphrase once, without echo.
fn parse_form(
    args: &InstallArgs,
    credentials: &mut Credentials,
    console: &SharedConsole,
    lang: Lang,
) -> Result<Parsed, ProvisionError> {
    loop {
        let draft = Draft {
            host: args.host.clone(),
            port_text: args.port.clone(),
            user: args.user.clone(),
            auth: credentials.auth(),
            password: copy_secret(&credentials.password),
            key_pem: copy_secret(&credentials.key_pem),
            passphrase: copy_secret(&credentials.passphrase),
        };
        match parse_draft(draft, lang) {
            Err(error)
                if error.code == ErrorCode::KeyEncrypted && credentials.passphrase.is_none() =>
            {
                let prompt = tr(lang, "Парольная фраза ключа: ", "Key passphrase: ");
                match lock(console).secret_for(SecretKind::Passphrase, &prompt) {
                    Ok(Some(passphrase)) if !passphrase.expose().is_empty() => {
                        credentials.passphrase = Some(passphrase);
                    }
                    Ok(_) => return Err(error),
                    Err(_) => return Err(failed(ErrorCode::KeyPassphrase, "", lang)),
                }
            }
            other => {
                credentials.wipe();
                return other;
            }
        }
    }
}

struct Plan {
    adopt_legacy_package_state: bool,
    device_name: Option<String>,
    host: String,
    port: u16,
    user: String,
    packages: OfferedPackages,
    verify_key: [u8; 32],
    product_mode: ProductMode,
    relay_port: u16,
    enroll_port: u16,
    advertise: Option<Ipv4Addr>,
    existing: ExistingIntent,
    invite_only: bool,
    /// `--carriers`; None leaves the choice to the library.
    carriers: Option<Carriers>,
    lang: Lang,
}

fn build_request(
    plan: &Plan,
    parsed: &mut Parsed,
    fingerprint: Option<String>,
    console: &SharedConsole,
    accepted: &Arc<Mutex<Option<String>>>,
) -> InstallRequest {
    let lang = plan.lang;
    let confirm = {
        let console = Arc::clone(console);
        let accepted = Arc::clone(accepted);
        Arc::new(move |fingerprint: &str| -> bool {
            let yes = confirm_host_key(&console, fingerprint, lang);
            if yes {
                *accepted
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                    Some(fingerprint.to_owned());
            }
            yes
        })
    };
    let progress = {
        let console = Arc::clone(console);
        Arc::new(move |stage: Stage, _title: &str| {
            lock(&console).stage(stage, lang);
        })
    };
    let interactive = lock(console).interactive();
    let choose = (plan.existing == ExistingIntent::Ask && interactive).then(|| {
        let console = Arc::clone(console);
        Arc::new(move |_kind: &ExistingKind| choose_existing(&console, lang))
            as Arc<dyn Fn(&ExistingKind) -> Choice + Send + Sync>
    });
    InstallRequest {
        adopt_legacy_package_state: plan.adopt_legacy_package_state,
        device_name: plan.device_name.clone(),
        host: plan.host.clone(),
        port: plan.port,
        user: plan.user.clone(),
        password: parsed.password.take(),
        identity_pem: parsed.key_pem.take(),
        passphrase: parsed.passphrase.take(),
        fingerprint,
        confirm_host_key: Some(confirm),
        packages: plan.packages.clone(),
        verify_key: plan.verify_key,
        device_id: String::new(),
        product_mode: plan.product_mode,
        relay_port: plan.relay_port,
        enroll_port: plan.enroll_port,
        advertise: plan.advertise,
        lang,
        existing: plan.existing,
        choose_existing: choose,
        on_progress: Some(progress),
        lab_fault: None,
        invite_only: plan.invite_only,
        carriers: plan.carriers,
        cancel: None,
    }
}

/// The library wipes what it took. Whatever is still in the request after the
/// call (a stub, an early return) is wiped here.
pub(crate) fn wipe_request(request: &mut InstallRequest) {
    for mut secret in [
        request.password.take(),
        request.identity_pem.take(),
        request.passphrase.take(),
    ]
    .into_iter()
    .flatten()
    {
        secret.wipe();
    }
}

fn install_command(args: InstallArgs, env: &mut Env) -> Result<Value, ProvisionError> {
    let lang = parse_lang(&args.lang)?;
    let (host, port, user) = form_fields(&args, lang)?;
    let product_mode = ProductMode::parse(&args.product_mode)
        .ok_or_else(|| failed(ErrorCode::Internal, "product-mode", lang))?;
    let (existing, invite_only) = parse_existing(&args.existing, lang)?;
    let carriers = parse_carriers(args.carriers.as_deref(), lang)?;
    let advertise = parse_advertise(args.advertise.as_deref(), lang)?;
    let packages = load_packages(&args.packages, env.exe_dir.as_deref(), lang)?;
    let verify_key = load_pubkey(args.pubkey.as_deref(), env.exe_dir.as_deref(), lang)?;
    let state = state_dir(args.state_dir.as_deref(), env.elevated, lang)?;
    let saved = load_pin(&state, &host, port, lang)?;
    let pin = choose_pin(args.fingerprint.as_deref(), saved.as_deref(), lang)?;
    let mut credentials = read_credentials(&args, &host, &user, env, lang)?;
    let used_key = credentials.key_pem.is_some();
    let mut parsed = parse_form(&args, &mut credentials, &env.console, lang)?;
    drop(credentials);
    let plan = Plan {
        adopt_legacy_package_state: args.adopt_legacy_package_state,
        device_name: args.device_name.clone(),
        host: host.clone(),
        port,
        user: user.clone(),
        packages,
        verify_key,
        product_mode,
        relay_port: args.relay_port,
        enroll_port: args.enroll_port,
        advertise,
        existing,
        invite_only,
        carriers,
        lang,
    };
    let accepted = Arc::new(Mutex::new(None::<String>));
    let mut request = build_request(&plan, &mut parsed, pin.clone(), &env.console, &accepted);
    drop(parsed);
    let mut result = (env.installer)(&mut request);
    wipe_request(&mut request);
    drop(request);
    if matches!(&result, Err(error) if error.code == ErrorCode::SudoPasswordRequired) && used_key {
        if let Some(retry) = sudo_retry(&args, &plan, &pin, &accepted, env)? {
            result = retry;
        }
    }
    let trusted = accepted
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
        .or(pin);
    let outcome = match result {
        Ok(outcome) => outcome,
        Err(error) => {
            if error.code == ErrorCode::CommitApplied {
                // The server changed. Keep the key that was accepted for it,
                // as the macOS window does, and name the next step.
                if let Some(fingerprint) = &trusted {
                    let _ = save_pin(&state, &host, port, fingerprint, env.elevated, lang);
                }
                lock(&env.console).say(&tr(
                    lang,
                    "Сервер установлен, но приглашение получить не удалось. Повторите с --existing reuse; переустанавливать не нужно.",
                    "The server is installed, but the invitation could not be returned. Run again with --existing reuse; do not reinstall.",
                ));
            }
            return Err(error);
        }
    };
    finish_install(&args, &plan, outcome, &state, env)
}

/// Key login worked but sudo wants a password. The library uses one password
/// for login and sudo, so ask for this user's password and log in with it.
/// The pinned or just-accepted host key stays the pin: no second question.
fn sudo_retry(
    args: &InstallArgs,
    plan: &Plan,
    pin: &Option<String>,
    accepted: &Arc<Mutex<Option<String>>>,
    env: &mut Env,
) -> Result<Option<Result<Outcome, ProvisionError>>, ProvisionError> {
    let lang = plan.lang;
    let password = {
        let mut console = lock(&env.console);
        if !console.interactive() {
            return Ok(None);
        }
        console.say(&tr(
            lang,
            "Ключ принят, но sudo на сервере спрашивает пароль. Можно войти по паролю этого пользователя: тот же пароль получит sudo.",
            "The key was accepted, but sudo on the server asks for a password. You can sign in with this user's password; sudo gets the same password.",
        ));
        let prompt = tr(
            lang,
            &format!("Пароль {} для входа и sudo (пусто — отмена): ", plan.user),
            &format!(
                "Password of {} for login and sudo (empty cancels): ",
                plan.user
            ),
        );
        match console.secret_for(SecretKind::Sudo, &prompt) {
            Ok(Some(password)) if !password.expose().is_empty() => password,
            Ok(_) => return Ok(None),
            Err(_) => return Err(failed(ErrorCode::PasswordInvalid, "", lang)),
        }
    };
    let mut credentials = Credentials::default();
    credentials.password = Some(password);
    let password_args = InstallArgs {
        key: None,
        password_stdin: false,
        ..clone_args(args)
    };
    let mut parsed = parse_form(&password_args, &mut credentials, &env.console, lang)?;
    let fingerprint = accepted
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
        .or_else(|| pin.clone());
    let mut request = build_request(plan, &mut parsed, fingerprint, &env.console, accepted);
    drop(parsed);
    let result = (env.installer)(&mut request);
    wipe_request(&mut request);
    Ok(Some(result))
}

fn clone_args(args: &InstallArgs) -> InstallArgs {
    InstallArgs {
        adopt_legacy_package_state: args.adopt_legacy_package_state,
        device_name: args.device_name.clone(),
        host: args.host.clone(),
        port: args.port.clone(),
        user: args.user.clone(),
        key: args.key.clone(),
        password_stdin: args.password_stdin,
        fingerprint: args.fingerprint.clone(),
        packages: args.packages.clone(),
        pubkey: args.pubkey.clone(),
        state_dir: args.state_dir.clone(),
        existing: args.existing.clone(),
        product_mode: args.product_mode.clone(),
        carriers: args.carriers.clone(),
        relay_port: args.relay_port,
        enroll_port: args.enroll_port,
        advertise: args.advertise.clone(),
        lang: args.lang.clone(),
        client: args.client.clone(),
        no_enroll: args.no_enroll,
    }
}

fn finish_install(
    args: &InstallArgs,
    plan: &Plan,
    mut outcome: Outcome,
    state: &Path,
    env: &mut Env,
) -> Result<Value, ProvisionError> {
    let lang = plan.lang;
    let result = persist_outcome(&outcome, plan, state, env.elevated);
    outcome.invitation.wipe();
    let dir = result?;
    {
        let mut console = lock(&env.console);
        console.say(&tr(lang, "Сервер установлен.", "The server is installed."));
        console.say(&outcome.device_id);
    }
    let mut body = json!({
        "ok": true,
        "action": "own-server-install",
        "decision": outcome.decision,
        "device_id": outcome.device_id,
        "fingerprint": outcome.fingerprint,
        "advertise": outcome.advertise,
        "relay_port": outcome.relay_port,
        "enroll_port": outcome.enroll_port,
        "product_mode": outcome.product_mode,
        "carriers": outcome.carriers,
        "macos_packet": outcome.macos_packet,
        "dir": dir,
        "bundle": dir.join("bundle"),
        "enrolled": false,
    });
    if args.no_enroll {
        body["next"] = json!(enroll_hint(&dir));
        return Ok(body);
    }
    let Some(client) = client_path(args.client.as_deref(), env.exe_dir.as_deref()) else {
        lock(&env.console).say(&tr(
            lang,
            "aegis-client не найден рядом с aegis-winctl: устройство не подключено. Приглашение сохранено.",
            "aegis-client was not found next to aegis-winctl; this device is not enrolled. The invitation is saved.",
        ));
        body["next"] = json!(enroll_hint(&dir));
        return Ok(body);
    };
    if cfg!(windows) && !env.elevated {
        lock(&env.console).say(&tr(
            lang,
            "Для ключа устройства службы нужен PowerShell от администратора. Приглашение сохранено; выполните команду из next.",
            "The service device key needs an elevated PowerShell. The invitation is saved; run the command in next.",
        ));
        body["next"] = json!(enroll_hint(&dir));
        return Ok(body);
    }
    let enrolled = enroll_device(
        &client,
        &dir,
        &outcome.device_id,
        &outcome.product_mode,
        env,
        lang,
    )?;
    merge_enrolled(&mut body, &enrolled, &dir);
    Ok(body)
}

/// Pin the accepted key, then write the result directory named by the device.
fn persist_outcome(
    outcome: &Outcome,
    plan: &Plan,
    state: &Path,
    machine: bool,
) -> Result<PathBuf, ProvisionError> {
    let lang = plan.lang;
    if !device_id_ok(&outcome.device_id) {
        return Err(failed(ErrorCode::Internal, "device-id", lang));
    }
    save_pin(
        state,
        &plan.host,
        plan.port,
        &outcome.fingerprint,
        machine,
        lang,
    )?;
    let dir = state.join(&outcome.device_id);
    save_outcome(&dir, outcome, plan, machine)?;
    Ok(dir)
}

fn enroll_hint(dir: &Path) -> Vec<String> {
    vec![format!(
        "aegis-winctl own-server enroll --dir \"{}\"",
        dir.display()
    )]
}

fn client_path(given: Option<&Path>, exe_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = given {
        return path.is_file().then(|| path.to_path_buf());
    }
    let name = if cfg!(windows) {
        "aegis-client.exe"
    } else {
        "aegis-client"
    };
    exe_dir
        .map(|dir| dir.join(name))
        .filter(|path| path.is_file())
}

fn save_outcome(
    dir: &Path,
    outcome: &Outcome,
    plan: &Plan,
    machine: bool,
) -> Result<(), ProvisionError> {
    let lang = plan.lang;
    let write_failed = |_| failed(ErrorCode::Internal, "write", lang);
    if dir.exists() {
        return Err(failed(ErrorCode::Internal, "outdir", lang));
    }
    store::ensure_private_dir(dir, machine).map_err(write_failed)?;
    let bundle = dir.join("bundle");
    store::ensure_private_dir(&bundle, machine).map_err(write_failed)?;
    // The same four public files as `aegis_provision::write_outcome`; the
    // Windows client reads them as `--device-online-bundle`.
    store::write_new(&bundle.join("bundle.json"), &outcome.profile, machine)
        .map_err(write_failed)?;
    for name in ["outer-ca.pem", "inner-ca.pem", "device-ca.pem"] {
        store::write_new(&bundle.join(name), &outcome.ca_pem, machine).map_err(write_failed)?;
    }
    store::write_new(
        &dir.join("invitation"),
        outcome.invitation.expose().as_bytes(),
        machine,
    )
    .map_err(write_failed)?;
    let public = json!({
        "host": plan.host,
        "port": plan.port,
        "user": plan.user,
        "advertise": outcome.advertise,
        "decision": outcome.decision,
        "device_id": outcome.device_id,
        "digest": outcome.digest,
        "enroll_port": outcome.enroll_port,
        "fingerprint": outcome.fingerprint,
        "product_mode": outcome.product_mode,
        "carriers": outcome.carriers,
        "macos_packet": outcome.macos_packet,
        "relay_port": outcome.relay_port,
    });
    let bytes = serde_json::to_vec_pretty(&public)
        .map_err(|_| failed(ErrorCode::Internal, "result", lang))?;
    store::write_new(&dir.join("result.json"), &bytes, machine).map_err(write_failed)
}

pub(crate) struct Enrolled {
    pub(crate) identity: PathBuf,
    pub(crate) config: PathBuf,
    pub(crate) windows_profile: Option<PathBuf>,
}

fn merge_enrolled(body: &mut Value, enrolled: &Enrolled, dir: &Path) {
    body["enrolled"] = json!(true);
    body["identity"] = json!(enrolled.identity);
    body["config"] = json!(enrolled.config);
    if let Some(profile) = &enrolled.windows_profile {
        body["windows_profile"] = json!(profile);
        body["next"] = json!([format!(
            "aegis-winctl client install --package <kit> --manifest-sha256 <sha256> --config \"{}\" --device-online-bundle \"{}\" --root C:\\ProgramData\\AEGIS-v1 --service --start",
            profile.display(),
            dir.join("bundle").display()
        )]);
    }
}

fn identity_dir(dir: &Path, device_id: &str) -> Option<PathBuf> {
    if cfg!(windows) {
        // Outside every installation version, owned by SYSTEM/Administrators,
        // created by `device prepare-system` (windows-system-tunnel.md).
        std::env::var_os("ProgramData")
            .map(|base| PathBuf::from(base).join("AEGIS-Identity").join(device_id))
    } else {
        Some(dir.join("identity"))
    }
}

fn run_client(
    client: &Path,
    args: &[&std::ffi::OsStr],
    lang: Lang,
) -> Result<Output, ProvisionError> {
    Command::new(client)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|_| failed(ErrorCode::EnrollFailed, "spawn", lang))
}

fn client_step(
    client: &Path,
    args: &[&std::ffi::OsStr],
    step: &str,
    lang: Lang,
) -> Result<(), ProvisionError> {
    let output = run_client(client, args, lang)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(failed(ErrorCode::EnrollFailed, step, lang))
    }
}

/// `aegis-client device prepare[-system] / bundle-inspect / redeem /
/// bundle-render`, the sequence of `aegis_provision::enroll_local` and of the
/// Windows online enrollment runbook. The invitation goes by file, never by
/// argv, and is overwritten and removed after a successful redeem.
pub(crate) fn enroll_device(
    client: &Path,
    dir: &Path,
    device_id: &str,
    product_mode: &str,
    env: &mut Env,
    lang: Lang,
) -> Result<Enrolled, ProvisionError> {
    use std::ffi::OsStr;
    if !device_id_ok(device_id) {
        return Err(failed(ErrorCode::EnrollFailed, "device-id", lang));
    }
    let bundle = dir.join("bundle");
    let invitation = dir.join("invitation");
    let config = dir.join("config");
    let identity = identity_dir(dir, device_id)
        .ok_or_else(|| failed(ErrorCode::EnrollFailed, "identity", lang))?;
    if !invitation.is_file() {
        return Err(failed(ErrorCode::EnrollFailed, "invitation", lang));
    }
    lock(&env.console).say(&tr(
        lang,
        "Подключаем это устройство к новому серверу…",
        "Enrolling this device with the new server…",
    ));
    let machine = env.elevated;
    if !cfg!(windows) {
        store::ensure_private_dir(&identity, machine)
            .map_err(|_| failed(ErrorCode::EnrollFailed, "identity", lang))?;
    }
    let prepare = if cfg!(windows) {
        "prepare-system"
    } else {
        "prepare"
    };
    let device_ca = bundle.join("device-ca.pem");
    client_step(
        client,
        &[
            OsStr::new("device"),
            OsStr::new(prepare),
            OsStr::new("--device-id"),
            OsStr::new(device_id),
            OsStr::new("--identity-dir"),
            identity.as_os_str(),
            OsStr::new("--device-ca"),
            device_ca.as_os_str(),
        ],
        "prepare",
        lang,
    )?;
    client_step(
        client,
        &[
            OsStr::new("device"),
            OsStr::new("bundle-inspect"),
            OsStr::new("--bundle-dir"),
            bundle.as_os_str(),
            OsStr::new("--identity-dir"),
            identity.as_os_str(),
            OsStr::new("--json"),
        ],
        "bundle-inspect",
        lang,
    )?;
    let mut redeemed = false;
    let mut refused = false;
    for attempt in 0..3 {
        let output = run_client(
            client,
            &[
                OsStr::new("device"),
                OsStr::new("redeem"),
                OsStr::new("--identity-dir"),
                identity.as_os_str(),
                OsStr::new("--bundle-dir"),
                bundle.as_os_str(),
                OsStr::new("--invitation-file"),
                invitation.as_os_str(),
            ],
            lang,
        )?;
        if output.status.success() {
            redeemed = true;
            break;
        }
        refused = invitation_refused(&output.stderr);
        let resumable = String::from_utf8_lossy(&output.stderr).contains("rerun to resume");
        if !resumable || attempt == 2 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    if refused {
        return Err(failed(ErrorCode::EnrollFailed, INVITATION_REFUSED, lang));
    }
    if !redeemed {
        return Err(failed(ErrorCode::EnrollFailed, "redeem", lang));
    }
    store::ensure_private_dir(&config, machine)
        .map_err(|_| failed(ErrorCode::EnrollFailed, "config", lang))?;
    let client_toml = config.join("client.toml");
    client_step(
        client,
        &[
            OsStr::new("device"),
            OsStr::new("bundle-render"),
            OsStr::new("--bundle-dir"),
            bundle.as_os_str(),
            OsStr::new("--identity-dir"),
            identity.as_os_str(),
            OsStr::new("--config-dir"),
            config.as_os_str(),
            OsStr::new("--output"),
            client_toml.as_os_str(),
        ],
        "bundle-render",
        lang,
    )?;
    for (source, dest) in [("outer-ca.pem", "ca.pem"), ("inner-ca.pem", "inner-ca.pem")] {
        let bytes = read_bounded(&bundle.join(source), 1024 * 1024)
            .map_err(|_| failed(ErrorCode::EnrollFailed, source, lang))?;
        store::write_new(&config.join(dest), &bytes, machine)
            .map_err(|_| failed(ErrorCode::EnrollFailed, dest, lang))?;
    }
    let windows_profile = if cfg!(windows) && product_mode == "full-wide-tun" {
        let rendered = read_bounded(&client_toml, 4 * 1024 * 1024)
            .map_err(|_| failed(ErrorCode::EnrollFailed, "client.toml", lang))?;
        let profile = windows_online_profile(&rendered, lang)?;
        let path = config.join("aegis-online.toml");
        store::write_new(&path, &profile, machine)
            .map_err(|_| failed(ErrorCode::EnrollFailed, "aegis-online.toml", lang))?;
        Some(path)
    } else {
        None
    };
    store::shred(&invitation);
    lock(&env.console).say(&tr(
        lang,
        "Устройство подключено к серверу.",
        "This device is enrolled.",
    ));
    Ok(Enrolled {
        identity,
        config: client_toml,
        windows_profile,
    })
}

/// The rendered relay profile turned into the canonical Windows online
/// profile of `windows-system-tunnel.md`: full system tunnel, SOCKS primary
/// without fallback, Linux wide capture off. `client install` validates and
/// relocates it; identity paths stay where `prepare-system` made them.
pub(crate) fn windows_online_profile(
    rendered: &[u8],
    lang: Lang,
) -> Result<Vec<u8>, ProvisionError> {
    let refused = || failed(ErrorCode::EnrollFailed, "profile", lang);
    let text = std::str::from_utf8(rendered).map_err(|_| refused())?;
    let mut cfg: aegis_core::Settings = toml::from_str(text).map_err(|_| refused())?;
    if !matches!(cfg.mode, aegis_core::Mode::Relay) {
        return Err(refused());
    }
    cfg.ingress.primary = aegis_core::IngressPrimary::Socks5;
    cfg.ingress.allow_fallback = false;
    cfg.windows_tunnel = Some(aegis_core::tunnel_policy::WindowsTunnelSettings {
        dns_upstream: cfg.ingress.wide.dns_relay_upstream,
        ..Default::default()
    });
    cfg.ingress.wide.enabled = false;
    toml::to_string_pretty(&cfg)
        .map(String::into_bytes)
        .map_err(|_| refused())
}

fn enroll_command(args: EnrollArgs, env: &mut Env) -> Result<Value, ProvisionError> {
    let lang = parse_lang(&args.lang)?;
    let result: Value = read_bounded(&args.dir.join("result.json"), 64 * 1024)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or_else(|| failed(ErrorCode::EnrollFailed, "result", lang))?;
    let device_id = result
        .get("device_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let product_mode = result
        .get("product_mode")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let client = client_path(args.client.as_deref(), env.exe_dir.as_deref())
        .ok_or_else(|| failed(ErrorCode::EnrollFailed, "client", lang))?;
    if cfg!(windows) && !env.elevated {
        return Err(failed(ErrorCode::EnrollFailed, "elevation", lang));
    }
    // An install without administrator rights (aegis-tray, or PowerShell
    // without elevation) leaves its result under %LOCALAPPDATA%. The elevated
    // enroll writes machine-private files, and `trusted_system_directory`
    // refuses a parent owned by the user, so the inputs move first.
    let adopted = if cfg!(windows) && env.elevated && !store::machine_trusted(&args.dir) {
        let base = default_state_dir(true)
            .ok_or_else(|| failed(ErrorCode::EnrollFailed, "state-dir", lang))?;
        Some(adopt_result_dir(&args.dir, &base, &device_id, true, lang)?)
    } else {
        None
    };
    let dir = adopted.clone().unwrap_or_else(|| args.dir.clone());
    let enrolled = enroll_device(&client, &dir, &device_id, &product_mode, env, lang);
    if adopted.is_some() {
        // One copy of the invitation stays: the source until it is spent,
        // none after a successful redeem.
        match &enrolled {
            Ok(_) => store::shred(&args.dir.join("invitation")),
            Err(_) => store::shred(&dir.join("invitation")),
        }
    }
    let enrolled = enrolled?;
    let mut body = json!({
        "ok": true,
        "action": "own-server-enroll",
        "device_id": device_id,
        "dir": dir,
    });
    if adopted.is_some() {
        body["source_dir"] = json!(args.dir);
    }
    merge_enrolled(&mut body, &enrolled, &dir);
    Ok(body)
}

/// The public inputs of an enrollment: the four bundle files and the result.
const ADOPTED_FILES: [&str; 5] = [
    "bundle/bundle.json",
    "bundle/outer-ca.pem",
    "bundle/inner-ca.pem",
    "bundle/device-ca.pem",
    "result.json",
];

/// Copy a result directory into `<base>\<device_id>`, machine-private. The
/// target is fixed by the device id, so a rerun and aegis-tray find it again:
/// an earlier copy of the same device is reused (its public files replaced),
/// anything else there refuses. The invitation is copied only while the
/// target has none.
pub(crate) fn adopt_result_dir(
    source: &Path,
    base: &Path,
    device_id: &str,
    machine: bool,
    lang: Lang,
) -> Result<PathBuf, ProvisionError> {
    let refused = |detail: &str| failed(ErrorCode::EnrollFailed, detail, lang);
    if !device_id_ok(device_id) {
        return Err(refused("device-id"));
    }
    let target = base.join(device_id);
    if source == target {
        return Ok(target);
    }
    store::ensure_private_dir(base, machine).map_err(|_| refused("adopt"))?;
    if target.exists() {
        let earlier: Option<Value> = read_bounded(&target.join("result.json"), 64 * 1024)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        let same = earlier
            .as_ref()
            .and_then(|value| value.get("device_id"))
            .and_then(Value::as_str)
            == Some(device_id);
        if !same {
            return Err(refused("adopt-exists"));
        }
    }
    store::ensure_private_dir(&target, machine).map_err(|_| refused("adopt"))?;
    store::ensure_private_dir(&target.join("bundle"), machine).map_err(|_| refused("adopt"))?;
    // The public inputs follow the source on every run (a new invitation
    // for the same device may carry a new bundle).
    for name in ADOPTED_FILES {
        let bytes = read_bounded(&source.join(name), 1024 * 1024).map_err(|_| refused(name))?;
        let path = target.join(name);
        if path.exists() {
            fs::remove_file(&path).map_err(|_| refused(name))?;
        }
        store::write_new(&path, &bytes, machine).map_err(|_| refused(name))?;
    }
    let invitation = target.join("invitation");
    if !invitation.exists() {
        let mut bytes = read_bounded(&source.join("invitation"), 64 * 1024)
            .map_err(|_| refused("invitation"))?;
        let written = store::write_new(&invitation, &bytes, machine);
        bytes.zeroize();
        written.map_err(|_| refused("invitation"))?;
    }
    Ok(target)
}

/// Private directories and files. Unix: 0700/0600, owned by this user.
/// Windows: the protected ACLs `aegis_core::windows_file` already gives the
/// installer (machine-private when elevated), written before any byte.
pub(crate) mod store {
    use std::io;
    use std::path::Path;

    #[cfg(unix)]
    pub(crate) fn ensure_private_dir(path: &Path, _machine: bool) -> io::Result<()> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        if !path.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)?;
        }
        let meta = std::fs::symlink_metadata(path)?;
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        if !meta.is_dir() || meta.uid() != me || meta.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "directory"));
        }
        Ok(())
    }

    #[cfg(unix)]
    pub(crate) fn write_new(path: &Path, bytes: &[u8], _machine: bool) -> io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(bytes)?;
        file.sync_all()
    }

    #[cfg(unix)]
    pub(crate) fn replace_private(path: &Path, bytes: &[u8], machine: bool) -> io::Result<()> {
        let parent = path.parent().ok_or_else(|| io::Error::other("parent"))?;
        let mut name = [0u8; 8];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut name)
            .map_err(|_| io::Error::other("random"))?;
        let suffix: String = name.iter().map(|byte| format!("{byte:02x}")).collect();
        let staging = parent.join(format!(".aegis-{suffix}.tmp"));
        let result =
            write_new(&staging, bytes, machine).and_then(|()| std::fs::rename(&staging, path));
        if result.is_err() {
            let _ = std::fs::remove_file(&staging);
        }
        result
    }

    #[cfg(windows)]
    pub(crate) fn ensure_private_dir(path: &Path, machine: bool) -> io::Result<()> {
        use aegis_core::windows_file;
        if !path.exists() {
            if machine {
                windows_file::create_machine_private_directory(path)?;
            } else {
                windows_file::create_private_directory(path, false, false)?;
            }
        }
        if machine {
            windows_file::trusted_system_directory(path)
        } else {
            windows_file::trusted_directory(path)
        }
    }

    #[cfg(windows)]
    pub(crate) fn write_new(path: &Path, bytes: &[u8], machine: bool) -> io::Result<()> {
        use aegis_core::windows_file;
        use std::io::Write;
        if machine {
            let mut file = windows_file::create_machine_private_file(path)?;
            file.write_all(bytes)?;
            file.sync_all()
        } else {
            windows_file::write_private_new(path, bytes, false)
        }
    }

    #[cfg(windows)]
    pub(crate) fn replace_private(path: &Path, bytes: &[u8], machine: bool) -> io::Result<()> {
        use aegis_core::windows_file;
        if machine {
            windows_file::atomic_write_machine_private(path, bytes, true)
        } else {
            windows_file::atomic_write_private(path, bytes, true, false)
        }
    }

    /// A directory an elevated enroll may write into as it is: every
    /// ancestor owned by SYSTEM or Administrators.
    #[cfg(windows)]
    pub(crate) fn machine_trusted(path: &Path) -> bool {
        aegis_core::windows_file::trusted_system_directory(path).is_ok()
    }

    #[cfg(unix)]
    pub(crate) fn machine_trusted(_path: &Path) -> bool {
        true
    }

    /// Overwrite with zeros, flush, remove. Same as `aegis-provision`'s enroll.
    pub(crate) fn shred(path: &Path) {
        if let Ok(metadata) = std::fs::metadata(path) {
            if let Ok(mut file) = std::fs::OpenOptions::new().write(true).open(path) {
                use std::io::Write;
                let zeros = vec![0u8; metadata.len().min(1024 * 1024) as usize];
                let _ = file.write_all(&zeros);
                let _ = file.sync_all();
            }
        }
        let _ = std::fs::remove_file(path);
    }
}
