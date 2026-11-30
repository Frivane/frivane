//! The own-server window as the console of `own_server::execute`.
//!
//! The install runs on a worker thread exactly as `aegis-winctl own-server
//! install` runs it: same argument parsing, pin rules, sudo retry, result
//! files and error codes. Where the CLI would type a question, this console
//! sends one `Event::Ask` to the window and waits for its button. The
//! password and passphrase come from the form, move into the run once and
//! are wiped with it.

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};

use aegis_provision::{
    Choice, ErrorCode, Lang as ProvisionLang, ProvisionError, SecretString, Stage,
};
use clap::Parser;
use serde_json::Value;

use super::form::Secrets;
use crate::own_server::console::{Console, SecretKind};
use crate::own_server::{self, Env, Installer, OwnServerArgs, SharedConsole};

/// A question the window answers with its own controls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Question {
    /// First sight of the server key; the whole fingerprint is shown.
    HostKey { fingerprint: String },
    /// AEGIS is already on the server: Update, Use as is, or Cancel.
    Existing,
    /// Key login worked; sudo wants this user's password.
    SudoPassword,
}

/// The window's answer.
pub(crate) enum Reply {
    Accept,
    Reject,
    Update,
    Reuse,
    Secret(SecretString),
}

impl std::fmt::Debug for Reply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Accept => "Accept",
            Self::Reject => "Reject",
            Self::Update => "Update",
            Self::Reuse => "Reuse",
            Self::Secret(_) => "Secret([redacted])",
        })
    }
}

/// What the worker tells the window.
#[derive(Debug)]
pub(crate) enum Event {
    Stage(Stage),
    Ask(Question, mpsc::Sender<Reply>),
}

/// Wakes the window's thread after an event is queued (PostMessageW).
pub(crate) type Wake = Arc<dyn Fn() + Send + Sync>;

pub(crate) struct GuiConsole {
    events: mpsc::Sender<Event>,
    wake: Wake,
    secrets: Secrets,
}

impl GuiConsole {
    pub(crate) fn new(events: mpsc::Sender<Event>, wake: Wake, secrets: Secrets) -> Self {
        Self {
            events,
            wake,
            secrets,
        }
    }

    fn post(&self, event: Event) -> bool {
        let sent = self.events.send(event).is_ok();
        (self.wake)();
        sent
    }

    /// Ask and wait. A closed window (dropped sender) is "no".
    fn ask(&mut self, question: Question) -> Option<Reply> {
        let (reply, answer) = mpsc::channel();
        if !self.post(Event::Ask(question, reply)) {
            return None;
        }
        answer.recv().ok()
    }
}

impl Console for GuiConsole {
    fn interactive(&self) -> bool {
        true
    }

    /// The window shows its own words for every step; CLI lines (which name
    /// PowerShell and flags) are not shown.
    fn say(&mut self, _text: &str) {}

    /// Free-form secret questions do not exist in the window.
    fn secret(&mut self, _prompt: &str) -> io::Result<Option<SecretString>> {
        Ok(None)
    }

    fn answer(&mut self, _prompt: &str) -> io::Result<Option<String>> {
        Ok(None)
    }

    fn secret_for(&mut self, kind: SecretKind, _prompt: &str) -> io::Result<Option<SecretString>> {
        Ok(match kind {
            // Each form secret is handed over once.
            SecretKind::Login => self.secrets.password.take(),
            SecretKind::Passphrase => self.secrets.passphrase.take(),
            SecretKind::Sudo => match self.ask(Question::SudoPassword) {
                Some(Reply::Secret(secret)) => Some(secret),
                _ => None,
            },
        })
    }

    fn host_key_decision(&mut self, fingerprint: &str) -> Option<bool> {
        let reply = self.ask(Question::HostKey {
            fingerprint: fingerprint.to_owned(),
        });
        Some(matches!(reply, Some(Reply::Accept)))
    }

    fn existing_decision(&mut self) -> Option<Choice> {
        Some(match self.ask(Question::Existing) {
            Some(Reply::Update) => Choice::Update,
            Some(Reply::Reuse) => Choice::Reuse,
            _ => Choice::Cancel,
        })
    }

    fn stage(&mut self, stage: Stage, _lang: ProvisionLang) {
        self.post(Event::Stage(stage));
    }
}

/// argv exactly as aegis-winctl parses it: `<prog> own-server install …`.
#[derive(Parser)]
struct Argv {
    #[command(subcommand)]
    command: Top,
}

#[derive(clap::Subcommand)]
enum Top {
    OwnServer(OwnServerArgs),
}

pub(crate) fn parse_install(
    argv: Vec<OsString>,
    lang: ProvisionLang,
) -> Result<OwnServerArgs, ProvisionError> {
    match Argv::try_parse_from(argv) {
        Ok(Argv {
            command: Top::OwnServer(args),
        }) => Ok(args),
        Err(_) => Err(ProvisionError::new(ErrorCode::Internal, "arguments", lang)),
    }
}

/// Everything one run needs besides the form.
pub(crate) struct Run {
    pub(crate) events: mpsc::Sender<Event>,
    pub(crate) wake: Wake,
    pub(crate) installer: Installer,
    pub(crate) exe_dir: Option<PathBuf>,
    pub(crate) elevated: bool,
}

/// `aegis-winctl own-server install` with this window as the console. A
/// panic becomes `internal`, as in the CLI; its message is never shown.
pub(crate) fn run_install(
    argv: Vec<OsString>,
    secrets: Secrets,
    run: Run,
    lang: ProvisionLang,
) -> Result<Value, ProvisionError> {
    let args = parse_install(argv, lang)?;
    let console: SharedConsole = Arc::new(Mutex::new(Box::new(GuiConsole::new(
        run.events, run.wake, secrets,
    ))));
    let mut env = Env {
        console,
        stdin: Box::new(io::empty()),
        installer: run.installer,
        exe_dir: run.exe_dir,
        elevated: run.elevated,
    };
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        own_server::execute(args, &mut env)
    }));
    // The console (and any secret it still holds) goes with the Env.
    drop(env);
    outcome.unwrap_or_else(|_| Err(ProvisionError::new(ErrorCode::Internal, "panic", lang)))
}

/// The real SSH installer of the CLI.
pub(crate) fn network_installer() -> Installer {
    Box::new(own_server::network_install)
}
