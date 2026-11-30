use super::*;

/// The read-only system tool the menu reads the extension's state from.
pub const SYSTEMEXTENSIONSCTL: &str = "/usr/bin/systemextensionsctl";

/// One host verb the menu app may run. There is deliberately no variant for
/// a verb that weakens the leak guard or removes an identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostVerb {
    List,
    /// Bare `--status`: the provider's session phase.
    ProviderStatus,
    Ping,
    CertStatus,
    IdleRenew,
    ProfileTerms,
    FilterStatus,
    EnableFilter,
    RequestActivation,
    Import {
        dir: PathBuf,
        remove_source: bool,
    },
    /// v45 `--enroll FILE --remove-source [--replace-identity]`: the menu
    /// passes its own private copy of the chosen file, which the host
    /// removes after a commit.
    Enroll {
        path: PathBuf,
        replace_identity: bool,
    },
    SaveProfile {
        relay: IpAddr,
        replace_existing: bool,
        lan_access: LanAccess,
    },
    /// `--rewrite-stale-profile`: the host admits it only for a profile an
    /// older build saved.
    RewriteStaleProfile {
        relay: IpAddr,
        lan_access: LanAccess,
    },
    Connect {
        owner_generation: String,
        relay: IpAddr,
    },
    Disconnect {
        owner_generation: String,
        relay: IpAddr,
    },
    EmergencyStop,
    /// B-06 macOS LAN gateway (G5): `--gateway-status` (read-only).
    GatewayStatus,
    /// `--gateway-enable BRIDGE CIDR[,CIDR...]`: an administrator prompt.
    GatewayEnable {
        interface: String,
        cidrs: String,
    },
    /// `--gateway-disable`: an administrator prompt while the gateway is on.
    GatewayDisable,
}

/// The XPC verbs' own bound is 10 s; profile and filter-status verbs 30 s;
/// activation, filter enable and the administrator prompt 120 s.
const XPC_BOUND: Duration = Duration::from_secs(20);
const PROFILE_BOUND: Duration = Duration::from_secs(45);
const LONG_BOUND: Duration = Duration::from_secs(140);
/// Activation callback (120 s), Mach-service readiness (30 s), and margin.
const ACTIVATION_BOUND: Duration = Duration::from_secs(165);
/// The prompt (120 s) then the one bounded import exchange (10 s).
const IMPORT_BOUND: Duration = Duration::from_secs(170);
/// v45: the precheck (3 x 10 s), the redeem (60 s), the prompt (120 s) and
/// the import (10 s).
const ENROLL_BOUND: Duration = Duration::from_secs(260);

impl HostVerb {
    /// The CLI arguments, exactly as an operator would type them.
    pub fn args(&self) -> Vec<String> {
        let owned = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        match self {
            HostVerb::List => owned(&["--list"]),
            HostVerb::ProviderStatus => owned(&["--status"]),
            HostVerb::Ping => owned(&["--ping"]),
            HostVerb::CertStatus => owned(&["--cert-status"]),
            HostVerb::IdleRenew => owned(&["--idle-renew"]),
            HostVerb::ProfileTerms => owned(&["--profile-terms"]),
            HostVerb::FilterStatus => owned(&["--filter-status"]),
            HostVerb::EnableFilter => owned(&["--enable-filter"]),
            HostVerb::RequestActivation => owned(&["--request-activation", PROVIDER_ID]),
            HostVerb::Import { dir, remove_source } => {
                let mut args = vec!["--import".to_owned(), dir.to_string_lossy().into_owned()];
                if *remove_source {
                    args.push("--remove-source".into());
                }
                args
            }
            HostVerb::Enroll {
                path,
                replace_identity,
            } => {
                let mut args = vec![
                    "--enroll".to_owned(),
                    path.to_string_lossy().into_owned(),
                    "--remove-source".to_owned(),
                ];
                if *replace_identity {
                    args.push("--replace-identity".into());
                }
                args
            }
            HostVerb::SaveProfile {
                relay,
                replace_existing,
                lan_access,
            } => {
                let mut args = vec![
                    "--save-profile".to_owned(),
                    PROVIDER_ID.to_owned(),
                    relay.to_string(),
                ];
                if *replace_existing {
                    args.push("--replace-existing".into());
                }
                args.extend(["--lan".into(), lan_access.code().into()]);
                args
            }
            HostVerb::RewriteStaleProfile { relay, lan_access } => vec![
                crate::stale_profile::REWRITE_STALE_FLAG.into(),
                PROVIDER_ID.into(),
                relay.to_string(),
                "--lan".into(),
                lan_access.code().into(),
            ],
            HostVerb::Connect {
                owner_generation,
                relay,
            } => vec![
                "--connect".into(),
                PROVIDER_ID.into(),
                owner_generation.clone(),
                relay.to_string(),
            ],
            HostVerb::Disconnect {
                owner_generation,
                relay,
            } => vec![
                "--disconnect".into(),
                PROVIDER_ID.into(),
                owner_generation.clone(),
                relay.to_string(),
            ],
            HostVerb::EmergencyStop => owned(&["--emergency-stop"]),
            HostVerb::GatewayStatus => owned(&["--gateway-status"]),
            HostVerb::GatewayEnable { interface, cidrs } => {
                vec!["--gateway-enable".into(), interface.clone(), cidrs.clone()]
            }
            HostVerb::GatewayDisable => owned(&["--gateway-disable"]),
        }
    }

    /// The outer bound: the verb's own bound plus a margin, after which the
    /// child is killed and the result is unknown.
    pub fn bound(&self) -> Duration {
        match self {
            HostVerb::ProviderStatus
            | HostVerb::Ping
            | HostVerb::CertStatus
            | HostVerb::IdleRenew
            | HostVerb::ProfileTerms => XPC_BOUND,
            HostVerb::List
            | HostVerb::FilterStatus
            | HostVerb::SaveProfile { .. }
            | HostVerb::RewriteStaleProfile { .. }
            | HostVerb::Connect { .. }
            | HostVerb::Disconnect { .. }
            | HostVerb::EmergencyStop => PROFILE_BOUND,
            HostVerb::GatewayStatus => XPC_BOUND,
            HostVerb::RequestActivation => ACTIVATION_BOUND,
            HostVerb::EnableFilter | HostVerb::GatewayEnable { .. } | HostVerb::GatewayDisable => {
                LONG_BOUND
            }
            HostVerb::Import { .. } => IMPORT_BOUND,
            HostVerb::Enroll { .. } => ENROLL_BOUND,
        }
    }

    /// A short name for the event log (never an operand).
    pub fn name(&self) -> &'static str {
        match self {
            HostVerb::List => "list",
            HostVerb::ProviderStatus => "status",
            HostVerb::Ping => "ping",
            HostVerb::CertStatus => "cert-status",
            HostVerb::IdleRenew => "idle-renew",
            HostVerb::ProfileTerms => "profile-terms",
            HostVerb::FilterStatus => "filter-status",
            HostVerb::EnableFilter => "enable-filter",
            HostVerb::RequestActivation => "request-activation",
            HostVerb::Import {
                remove_source: true,
                ..
            } => "import --remove-source",
            HostVerb::Import { .. } => "import",
            HostVerb::Enroll {
                replace_identity: true,
                ..
            } => "enroll --replace-identity",
            HostVerb::Enroll { .. } => "enroll",
            HostVerb::SaveProfile {
                replace_existing: true,
                ..
            } => "save-profile --replace-existing",
            HostVerb::SaveProfile { .. } => "save-profile",
            HostVerb::RewriteStaleProfile { .. } => "rewrite-stale-profile",
            HostVerb::Connect { .. } => "connect",
            HostVerb::Disconnect { .. } => "disconnect",
            HostVerb::EmergencyStop => "emergency-stop",
            HostVerb::GatewayStatus => "gateway-status",
            HostVerb::GatewayEnable { .. } => "gateway-enable",
            HostVerb::GatewayDisable => "gateway-disable",
        }
    }
}

/// What one child run returned.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Run {
    /// `None` when the child was killed (outer bound) or could not start.
    pub exit: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

impl Run {
    pub fn ok(&self) -> bool {
        self.exit == Some(0)
    }

    pub fn code(&self) -> Option<String> {
        stderr_code(&self.stderr)
    }

    /// One event-log line: the verb, its exit and its code.
    pub fn summary(&self, verb: &str) -> String {
        format!(
            "{verb} exit={} code={}{}",
            self.exit
                .map_or_else(|| "none".to_owned(), |exit| exit.to_string()),
            self.code().as_deref().unwrap_or("none"),
            if self.timed_out {
                " outer_bound_expired"
            } else {
                ""
            }
        )
    }

    pub(super) fn failed<T>(&self) -> Probe<T> {
        Probe::Failed {
            exit: self.exit,
            code: self.code(),
        }
    }

    /// The provider's decoded reply on the first stdout line.
    pub(super) fn reply(&self, verb: Verb) -> Option<Reply> {
        if !self.ok() {
            return None;
        }
        let line = self.stdout.lines().next()?;
        decode_reply(line.as_bytes(), verb).ok()
    }
}

/// Runs host verbs (this executable) and the read-only system tool.
pub trait Runner {
    fn host(&mut self, verb: &HostVerb, on_stderr: &mut dyn FnMut(&str)) -> Run;
    fn extension_list(&mut self) -> Run;
}

/// The real runner: the app's own host executable as a child process.
pub struct ProcessRunner {
    exe: PathBuf,
}

impl ProcessRunner {
    pub fn new(exe: PathBuf) -> Self {
        Self { exe }
    }
}

impl Runner for ProcessRunner {
    fn host(&mut self, verb: &HostVerb, on_stderr: &mut dyn FnMut(&str)) -> Run {
        run_bounded(&self.exe, &verb.args(), verb.bound(), on_stderr)
    }

    fn extension_list(&mut self) -> Run {
        run_bounded(
            Path::new(SYSTEMEXTENSIONSCTL),
            &["list".to_owned()],
            Duration::from_secs(15),
            &mut |_| {},
        )
    }
}

/// Each stream keeps at most this much; the rest is read and dropped so the
/// child never blocks on a full pipe.
const MAX_OUTPUT: usize = 256 * 1024;

fn read_capped(mut stream: impl Read) -> String {
    let mut kept = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let room = MAX_OUTPUT.saturating_sub(kept.len());
                kept.extend_from_slice(&buffer[..n.min(room)]);
            }
        }
    }
    String::from_utf8_lossy(&kept).into_owned()
}

/// Run `program args` with no stdin, give each stderr line to `on_stderr`
/// as it arrives, and kill the child (SIGKILL) after `bound`.
pub fn run_bounded(
    program: &Path,
    args: &[String],
    bound: Duration,
    on_stderr: &mut dyn FnMut(&str),
) -> Run {
    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(error) => {
            return Run {
                exit: None,
                stderr: format!("spawn_failed errno_{}", error.raw_os_error().unwrap_or(0)),
                ..Run::default()
            }
        }
    };
    let stdout = child
        .stdout
        .take()
        .map(|out| std::thread::spawn(move || read_capped(out)));
    let (lines, received) = mpsc::channel::<String>();
    let stderr = child.stderr.take().map(|err| {
        std::thread::spawn(move || {
            let mut kept = 0usize;
            let mut reader = std::io::BufReader::new(err);
            let mut line = String::new();
            loop {
                line.clear();
                match std::io::BufRead::read_line(&mut reader, &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        kept += n;
                        if kept <= MAX_OUTPUT {
                            let _ = lines.send(line.trim_end_matches('\n').to_owned());
                        }
                    }
                }
            }
        })
    });
    let deadline = Instant::now() + bound;
    let mut err_text = String::new();
    let mut take_line = |line: String, err_text: &mut String| {
        on_stderr(&line);
        err_text.push_str(&line);
        err_text.push('\n');
    };
    let (exit, timed_out) = loop {
        match child.try_wait() {
            Ok(Some(status)) => break (status.code(), false),
            Ok(None) => {}
            Err(_) => break (None, false),
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break (None, true);
        }
        match received.recv_timeout(Duration::from_millis(50)) {
            Ok(line) => take_line(line, &mut err_text),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                std::thread::sleep(Duration::from_millis(20))
            }
        }
    };
    if let Some(handle) = stderr {
        let _ = handle.join();
    }
    while let Ok(line) = received.try_recv() {
        take_line(line, &mut err_text);
    }
    let out_text = stdout
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    Run {
        exit,
        stdout: out_text,
        stderr: err_text,
        timed_out,
    }
}
