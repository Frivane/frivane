//! The existing control path, as the app starts it: the installed
//! `aegis-winctl.exe` with one verb, through UAC (`ShellExecuteExW`, `runas`).
//! These functions only build the command line, find the installation root
//! from the service's own SCM command line and read the exit code; the
//! commands themselves are unchanged CLI verbs.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::l10n::{self, tr, Lang};

/// One elevated aegis-winctl run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Verb {
    /// `client connect --root R`
    Connect { root: PathBuf },
    /// `client disconnect --root R`
    Disconnect { root: PathBuf },
    /// `own-server enroll --dir D --lang L`
    Enroll { dir: PathBuf, lang: Lang },
    /// `client install --package KIT --manifest-sha256 H --config C
    /// --device-online-bundle B --root R --service --start`
    InstallService {
        kit: PathBuf,
        manifest_sha256: String,
        config: PathBuf,
        bundle: PathBuf,
        root: PathBuf,
    },
    /// `client upgrade --root R --new-root N --package KIT
    /// (--manifest-sha256 H | --manifest-signature S)`
    Upgrade {
        root: PathBuf,
        new_root: PathBuf,
        kit: PathBuf,
        trust: Trust,
    },
    /// `client uninstall --root R [--remove-driver-certificate]`
    Uninstall {
        root: PathBuf,
        remove_certificate: bool,
    },
}

/// What vouches for a kit: never the kit alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Trust {
    /// The SHA-256 the person got together with the kit.
    Sha256(String),
    /// The publisher's signature; the installed winctl holds the key.
    Signature(PathBuf),
}

impl Verb {
    /// The arguments after the program name.
    pub(crate) fn args(&self) -> Vec<OsString> {
        let mut out: Vec<OsString> = Vec::new();
        let mut push = |value: &dyn AsRef<std::ffi::OsStr>| out.push(value.as_ref().to_owned());
        match self {
            Self::Connect { root } => {
                push(&"client");
                push(&"connect");
                push(&"--root");
                push(root);
            }
            Self::Disconnect { root } => {
                push(&"client");
                push(&"disconnect");
                push(&"--root");
                push(root);
            }
            Self::Enroll { dir, lang } => {
                push(&"own-server");
                push(&"enroll");
                push(&"--dir");
                push(dir);
                push(&"--lang");
                push(&l10n::code(*lang));
            }
            Self::InstallService {
                kit,
                manifest_sha256,
                config,
                bundle,
                root,
            } => {
                push(&"client");
                push(&"install");
                push(&"--package");
                push(kit);
                push(&"--manifest-sha256");
                push(manifest_sha256);
                push(&"--config");
                push(config);
                push(&"--device-online-bundle");
                push(bundle);
                push(&"--root");
                push(root);
                push(&"--service");
                push(&"--start");
            }
            Self::Upgrade {
                root,
                new_root,
                kit,
                trust,
            } => {
                push(&"client");
                push(&"upgrade");
                push(&"--root");
                push(root);
                push(&"--new-root");
                push(new_root);
                push(&"--package");
                push(kit);
                match trust {
                    Trust::Sha256(hash) => {
                        push(&"--manifest-sha256");
                        push(hash);
                    }
                    Trust::Signature(path) => {
                        push(&"--manifest-signature");
                        push(path);
                    }
                }
            }
            Self::Uninstall {
                root,
                remove_certificate,
            } => {
                push(&"client");
                push(&"uninstall");
                push(&"--root");
                push(root);
                if *remove_certificate {
                    push(&"--remove-driver-certificate");
                }
            }
        }
        out
    }

    /// Stable code for the menu's last action and the shared report.
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Connect { .. } => "connect",
            Self::Disconnect { .. } => "disconnect",
            Self::Enroll { .. } => "enroll",
            Self::InstallService { .. } => "install_service",
            Self::Upgrade { .. } => "update",
            Self::Uninstall { .. } => "uninstall",
        }
    }

    /// How long the app waits for the elevated command.
    pub(crate) fn timeout_ms(&self) -> u32 {
        match self {
            // SCM waits are 45 s each; route release adds a little.
            Self::Connect { .. } | Self::Disconnect { .. } => 3 * 60 * 1000,
            // Redeem retries and bundle rendering.
            Self::Enroll { .. } => 10 * 60 * 1000,
            Self::InstallService { .. } | Self::Upgrade { .. } | Self::Uninstall { .. } => {
                10 * 60 * 1000
            }
        }
    }
}

/// Quote one argument for `CommandLineToArgvW` (the rules the Rust and C
/// runtimes parse with): backslashes before a quote or the closing quote are
/// doubled, quotes are escaped. A NUL can never be passed and refuses.
pub(crate) fn quote_arg(arg: &str) -> Option<String> {
    if arg.contains('\0') {
        return None;
    }
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\x0b', '"']) {
        return Some(arg.to_owned());
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(ch);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    Some(out)
}

/// The `lpParameters` string for `ShellExecuteExW`. Paths that are not valid
/// Unicode refuse instead of being changed.
pub(crate) fn parameters(args: &[OsString]) -> Option<String> {
    let mut parts = Vec::with_capacity(args.len());
    for arg in args {
        parts.push(quote_arg(arg.to_str()?)?);
    }
    Some(parts.join(" "))
}

/// The installation root from the service's SCM command line,
/// `"<root>\bin\aegis-client.exe" --config ... --windows-service`, the form
/// `aegis-winctl service install` requires. Anything else is not ours.
pub(crate) fn root_from_service_command(command: &str) -> Option<PathBuf> {
    let rest = command.strip_prefix('"')?;
    let (binary, arguments) = rest.split_once('"')?;
    if !arguments.starts_with(" --config ") || !arguments.ends_with(" --windows-service") {
        return None;
    }
    let normalized = binary.replace('/', "\\");
    let lower = normalized.to_ascii_lowercase();
    let suffix = "\\bin\\aegis-client.exe";
    if !lower.ends_with(suffix) {
        return None;
    }
    let root = &normalized[..normalized.len() - suffix.len()];
    // Absolute drive path (C:\...) or UNC/extended (\\...); never relative.
    let absolute = root.len() >= 3 && root.as_bytes()[1] == b':' && root.as_bytes()[2] == b'\\'
        || root.starts_with("\\\\");
    absolute.then(|| PathBuf::from(root))
}

/// The aegis-winctl the app starts: the installed copy (its files are
/// checked by the receipt), else the one next to aegis-tray.exe.
pub(crate) fn winctl_path(
    root: Option<&Path>,
    exe_dir: Option<&Path>,
    exists: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    let installed = root.map(|root| root.join("bin").join("aegis-winctl.exe"));
    let beside = exe_dir.map(|dir| dir.join("aegis-winctl.exe"));
    installed
        .into_iter()
        .chain(beside)
        .find(|path| exists(path))
}

/// What became of one elevated run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Done,
    /// The person declined the UAC prompt.
    Declined,
    /// aegis-winctl exited with this code (1: command error, 2: own-server
    /// error with its code on stderr).
    Failed(u32),
    /// Still running after the timeout; the app stops waiting, not the
    /// command.
    TimedOut,
    /// ShellExecuteExW failed with this Win32 error.
    StartFailed(u32),
    /// No aegis-winctl.exe to start.
    Missing,
}

/// `ERROR_CANCELLED`: the UAC prompt was declined.
pub(crate) const ERROR_CANCELLED: u32 = 1223;

/// aegis-winctl's exit code when the kit's own driver needs Windows test mode.
pub(crate) const TEST_MODE_EXIT: u32 = 4;

pub(crate) fn outcome_from_start_error(error: u32) -> Outcome {
    if error == ERROR_CANCELLED {
        Outcome::Declined
    } else {
        Outcome::StartFailed(error)
    }
}

pub(crate) fn outcome_from_exit(code: u32) -> Outcome {
    if code == 0 {
        Outcome::Done
    } else {
        Outcome::Failed(code)
    }
}

impl Outcome {
    /// Stable code for the report: no paths, no output.
    pub(crate) fn code(&self) -> String {
        match self {
            Self::Done => "ok".into(),
            Self::Declined => "uac_declined".into(),
            Self::Failed(code) => format!("exit_{code}"),
            Self::TimedOut => "timed_out".into(),
            Self::StartFailed(error) => format!("start_failed_{error}"),
            Self::Missing => "winctl_missing".into(),
        }
    }

    /// One sentence for a message box.
    pub(crate) fn text(&self, verb: &str) -> String {
        match self {
            Self::Done => tr("Done.", "Готово.").into(),
            Self::Declined => tr(
                "Windows did not get administrator approval. Nothing was changed.",
                "Windows не получила разрешение администратора. Ничего не изменено.",
            )
            .into(),
            Self::Failed(TEST_MODE_EXIT) => tr(
                "This kit uses Frivane's own driver, and it works only in Windows test mode, which is off on this PC. Nothing was changed. Use the standard kit, or read the guide section \"Own driver (test mode)\".",
                "В этом комплекте свой драйвер Frivane, а он работает только в тестовом режиме Windows. На этом компьютере режим выключен. Ничего не изменено. Возьмите обычный комплект или прочитайте раздел руководства «Свой драйвер (тестовый режим)».",
            )
            .into(),
            Self::Failed(code) => format!(
                "{} ({verb}, {} {code}). {}",
                tr("The command stopped with an error", "Команда остановилась с ошибкой"),
                tr("exit code", "код выхода"),
                tr(
                    "Run aegis-winctl client doctor as administrator or copy the support details.",
                    "Выполните aegis-winctl client doctor от администратора или скопируйте сведения для поддержки.",
                )
            ),
            Self::TimedOut => tr(
                "The command is taking too long. Frivane keeps checking the service.",
                "Команда идёт слишком долго. Frivane продолжит следить за службой.",
            )
            .into(),
            // Windows has shown its own "blocked by your administrator" window.
            Self::StartFailed(0) => tr(
                "Windows did not let the command run with administrator rights. Nothing was changed. Ask the administrator of this PC.",
                "Windows не дала запустить команду с правами администратора. Ничего не изменено. Обратитесь к администратору этого компьютера.",
            )
            .into(),
            Self::StartFailed(error) => format!(
                "{} (Win32 {error}).",
                tr("The command could not start", "Команду не удалось запустить")
            ),
            Self::Missing => tr(
                "aegis-winctl.exe was not found in the installation or next to the app.",
                "aegis-winctl.exe не найден ни в установке, ни рядом с приложением.",
            )
            .into(),
        }
    }
}

/// A SHA-256 typed or pasted from the invitation letter: 64 hex digits,
/// spaces and case ignored.
pub(crate) fn normalize_sha256(text: &str) -> Option<String> {
    let compact: String = text.chars().filter(|ch| !ch.is_whitespace()).collect();
    (compact.len() == 64 && compact.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| compact.to_ascii_lowercase())
}

/// The first `C:\ProgramData\AEGIS-vN` that does not exist; installs never
/// reuse a root.
pub(crate) fn free_root(program_data: &Path, exists: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    (1..=99)
        .map(|n| program_data.join(format!("AEGIS-v{n}")))
        .find(|path| !exists(path))
}
