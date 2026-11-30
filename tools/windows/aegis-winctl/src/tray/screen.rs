//! The own-server window's steps, after `aegis_provision::screen` and the
//! macOS window: form → host-key confirmation → five stages → result. Then
//! the two Windows steps: connect this PC (elevated `own-server enroll`) and
//! install the AEGIS service (elevated `client install`). The window draws
//! `view()` and passes its buttons back; nothing here touches Win32.

use std::path::{Path, PathBuf};
use std::sync::mpsc;

use aegis_provision::{stage_title, ProvisionError, SecretString, Stage};
use serde_json::Value;

use super::command::Outcome;
use super::gui_console::{Event, Question, Reply};
use super::l10n::{self, tr, Lang};

/// The window's buttons; the first one in `View::buttons` is the default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Button {
    Install,
    Accept,
    Update,
    Reuse,
    Continue,
    Enroll,
    InstallService,
    Cancel,
    Close,
    Devices,
    Certificates,
    Revoke,
    NameDevice,
}

impl Button {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Install => tr("Install", "Установить"),
            Self::Devices => tr("Devices", "Устройства"),
            Self::Certificates => tr("Certificates", "Сертификаты"),
            Self::Revoke => tr("Revoke device…", "Отозвать устройство…"),
            Self::NameDevice => tr("Name device", "Назвать устройство"),
            Self::Accept => tr("This is my server", "Это мой сервер"),
            Self::Update => tr("Update", "Обновить"),
            Self::Reuse => tr("Use as is", "Использовать как есть"),
            Self::Continue => tr("Continue", "Продолжить"),
            Self::Enroll => tr("Connect this PC…", "Подключить этот ПК…"),
            Self::InstallService => tr("Install the service…", "Установить службу…"),
            Self::Cancel => tr("Cancel", "Отмена"),
            Self::Close => tr("Close", "Закрыть"),
        }
    }

    /// Control id in the window (WM_COMMAND).
    pub(crate) fn id(self) -> u16 {
        200 + self as u16
    }

    pub(crate) fn from_id(id: u16) -> Option<Self> {
        ALL_BUTTONS.into_iter().find(|button| button.id() == id)
    }
}

pub(crate) const ALL_BUTTONS: [Button; 13] = [
    Button::Devices,
    Button::Certificates,
    Button::Revoke,
    Button::NameDevice,
    Button::Install,
    Button::Accept,
    Button::Update,
    Button::Reuse,
    Button::Continue,
    Button::Enroll,
    Button::InstallService,
    Button::Cancel,
    Button::Close,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mark {
    Pending,
    Active,
    Done,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tone {
    Info,
    Success,
    Error,
}

/// The server this window installed, or the device an invitation joined.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Device {
    /// Where `own-server enroll` puts the profile and bundle: the
    /// machine-private `%ProgramData%\AEGIS-OwnServer\<device id>`.
    pub(crate) machine_dir: PathBuf,
    /// The result directory the install wrote (enroll's `--dir`).
    pub(crate) result_dir: PathBuf,
}

impl Device {
    pub(crate) fn profile(&self) -> PathBuf {
        self.machine_dir.join("config").join("aegis-online.toml")
    }

    pub(crate) fn bundle(&self) -> PathBuf {
        self.machine_dir.join("bundle")
    }
}

/// `%ProgramData%\AEGIS-OwnServer\<device id>`, the directory `own-server
/// enroll` adopts a result into (and writes directly when elevated).
pub(crate) fn machine_dir(program_data: &Path, device_id: &str) -> PathBuf {
    program_data.join("AEGIS-OwnServer").join(device_id)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Form,
    Working,
    HostKey {
        fingerprint: String,
    },
    Existing,
    Sudo,
    /// The server is installed; this PC is not enrolled yet.
    Installed(Device),
    /// Elevated `own-server enroll` is running.
    Enrolling(Device),
    /// This PC is enrolled; the service is not installed yet.
    Enrolled(Device),
    /// Elevated `client install` is running.
    InstallingService(Device),
    /// The service is installed and started.
    Finished,
}

/// What the window does after a button.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Command {
    StartOwner(&'static str),
    None,
    /// Check the form, take the secrets, start the worker.
    StartInstall,
    /// Read the password field and pass it as the sudo answer.
    ReadSudoPassword,
    /// Start elevated `own-server enroll --dir`.
    StartEnroll {
        dir: PathBuf,
    },
    /// Read the SHA-256 field and start elevated `client install`.
    StartServiceInstall,
    Close,
}

/// Everything the window shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct View {
    pub(crate) form_enabled: bool,
    pub(crate) password_enabled: bool,
    pub(crate) hash_visible: bool,
    pub(crate) fingerprint: Option<String>,
    pub(crate) stages: Vec<(String, Mark)>,
    pub(crate) status: String,
    pub(crate) tone: Tone,
    pub(crate) buttons: Vec<Button>,
}

pub(crate) struct Screen {
    pub(crate) phase: Phase,
    lang: Lang,
    stage: Option<Stage>,
    failed_stage: Option<Stage>,
    status: Option<(Tone, String)>,
    pending: Option<mpsc::Sender<Reply>>,
    /// The service exists already: installing a second one is refused.
    service_installed: bool,
    /// aegis-client.exe is next to the app (enrollment needs it).
    client_present: bool,
}

const STAGES: [Stage; 5] = [
    Stage::Connecting,
    Stage::Checking,
    Stage::Installing,
    Stage::Configuring,
    Stage::Enrolling,
];

impl Screen {
    pub(crate) fn new(lang: Lang, client_present: bool, service_installed: bool) -> Self {
        Self {
            phase: Phase::Form,
            lang,
            stage: None,
            failed_stage: None,
            status: None,
            pending: None,
            service_installed,
            client_present,
        }
    }

    /// A device an invitation just joined: straight to the service step.
    pub(crate) fn joined(lang: Lang, device: Device, service_installed: bool) -> Self {
        let mut screen = Self::new(lang, true, service_installed);
        screen.phase = Phase::Enrolled(device);
        screen.status = Some((
            Tone::Success,
            tr(
                "You joined AEGIS. This PC is enrolled.",
                "Вы присоединились к AEGIS. Этот ПК подключён.",
            )
            .into(),
        ));
        screen
    }

    pub(crate) fn set_service_installed(&mut self, installed: bool) {
        self.service_installed = installed;
    }

    fn info(&mut self, tone: Tone, text: impl Into<String>) {
        self.status = Some((tone, text.into()));
    }

    /// The form was checked: `Err` stays on the form with the macOS text.
    pub(crate) fn submit(&mut self, checked: Result<(), ProvisionError>) -> bool {
        if self.phase != Phase::Form {
            return false;
        }
        match checked {
            Err(error) => {
                self.info(Tone::Error, error.to_string());
                false
            }
            Ok(()) => {
                self.phase = Phase::Working;
                self.stage = None;
                self.failed_stage = None;
                self.status = None;
                true
            }
        }
    }

    /// One event from the worker.
    pub(crate) fn on_event(&mut self, event: Event) {
        match event {
            Event::Stage(stage) => {
                self.stage = Some(stage);
                if matches!(self.phase, Phase::Working) {
                    self.status = None;
                }
            }
            Event::Ask(question, reply) => {
                if !self.busy() {
                    // Nobody is waiting for this window: dropping `reply`
                    // answers "no".
                    return;
                }
                self.pending = Some(reply);
                self.phase = match question {
                    Question::HostKey { fingerprint } => Phase::HostKey { fingerprint },
                    Question::Existing => Phase::Existing,
                    Question::SudoPassword => Phase::Sudo,
                };
            }
        }
    }

    fn busy(&self) -> bool {
        matches!(
            self.phase,
            Phase::Working | Phase::HostKey { .. } | Phase::Existing | Phase::Sudo
        )
    }

    fn reply(&mut self, reply: Reply) {
        if let Some(sender) = self.pending.take() {
            let _ = sender.send(reply);
        }
        self.phase = Phase::Working;
    }

    /// A button. Answers go to the worker; the rest is a command.
    pub(crate) fn on_button(&mut self, button: Button) -> Command {
        let allowed = self.view().buttons.contains(&button);
        if !allowed {
            return Command::None;
        }
        match (&self.phase, button) {
            (Phase::Form, Button::Devices) => Command::StartOwner("devices"),
            (Phase::Form, Button::Certificates) => Command::StartOwner("status"),
            (Phase::Form, Button::Revoke) => Command::StartOwner("revoke-device"),
            (Phase::Form, Button::NameDevice) => Command::StartOwner("name-device"),
            (Phase::Form, Button::Install) => Command::StartInstall,
            (Phase::HostKey { .. }, Button::Accept) => {
                self.reply(Reply::Accept);
                Command::None
            }
            (Phase::Existing, Button::Update) => {
                self.reply(Reply::Update);
                Command::None
            }
            (Phase::Existing, Button::Reuse) => {
                self.reply(Reply::Reuse);
                Command::None
            }
            (Phase::Sudo, Button::Continue) => Command::ReadSudoPassword,
            (Phase::HostKey { .. } | Phase::Existing | Phase::Sudo, Button::Cancel) => {
                self.reply(Reply::Reject);
                Command::None
            }
            (Phase::Installed(device), Button::Enroll) => Command::StartEnroll {
                dir: device.result_dir.clone(),
            },
            (Phase::Enrolled(_), Button::InstallService) => Command::StartServiceInstall,
            (_, Button::Close | Button::Cancel) => Command::Close,
            _ => Command::None,
        }
    }

    /// The sudo password the window read; empty or unreadable cancels.
    pub(crate) fn sudo_password(&mut self, secret: Option<SecretString>) {
        if self.phase != Phase::Sudo {
            return;
        }
        match secret {
            Some(secret) => self.reply(Reply::Secret(secret)),
            None => self.reply(Reply::Reject),
        }
    }

    /// The worker finished `own_server::execute`.
    pub(crate) fn finished(&mut self, result: Result<Value, ProvisionError>, program_data: &Path) {
        self.pending = None;
        match result {
            Err(error) => {
                self.failed_stage = self.stage;
                self.phase = Phase::Form;
                self.info(Tone::Error, format!("{} ({})", error, error.code.as_str()));
            }
            Ok(body) => {
                let device_id = body
                    .get("device_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let result_dir = body
                    .get("dir")
                    .and_then(Value::as_str)
                    .map(PathBuf::from)
                    .unwrap_or_default();
                let enrolled = body.get("enrolled").and_then(Value::as_bool) == Some(true);
                let device = Device {
                    machine_dir: if enrolled {
                        result_dir.clone()
                    } else {
                        machine_dir(program_data, &device_id)
                    },
                    result_dir,
                };
                self.stage = Some(Stage::Enrolling);
                if enrolled {
                    self.phase = Phase::Enrolled(device);
                    self.info(
                        Tone::Success,
                        tr(
                            "The server is installed and this PC is enrolled.",
                            "Сервер установлен, этот ПК подключён к нему.",
                        ),
                    );
                } else if !self.client_present {
                    self.phase = Phase::Installed(device);
                    self.info(
                        Tone::Error,
                        tr(
                            "The server is installed. aegis-client.exe is not next to the app, so this PC is not enrolled; the invitation is saved.",
                            "Сервер установлен. Рядом с приложением нет aegis-client.exe, поэтому этот ПК не подключён; приглашение сохранено.",
                        ),
                    );
                } else {
                    self.phase = Phase::Installed(device);
                    self.info(
                        Tone::Success,
                        tr(
                            "The server is installed. Connecting this PC needs administrator rights: Windows will ask.",
                            "Сервер установлен. Чтобы подключить этот ПК, нужны права администратора: Windows спросит разрешение.",
                        ),
                    );
                }
            }
        }
    }

    pub(crate) fn owner_finished(&mut self, ok: bool) {
        self.pending = None;
        self.phase = Phase::Form;
        self.info(if ok { Tone::Success } else { Tone::Error }, tr(
            "Owner action finished. Re-enter SSH credentials for another action; see the result window.",
            "Действие владельца завершено. Результат — в отдельном окне; для следующего действия введите SSH-доступ снова."));
    }

    pub(crate) fn enroll_started(&mut self) {
        if let Phase::Installed(device) = &self.phase {
            self.phase = Phase::Enrolling(device.clone());
            self.info(Tone::Info, tr("Enrolling this PC…", "Подключаем этот ПК…"));
        }
    }

    pub(crate) fn enroll_finished(&mut self, outcome: Outcome) {
        let Phase::Enrolling(device) = &self.phase else {
            return;
        };
        let device = device.clone();
        if outcome == Outcome::Done {
            self.phase = Phase::Enrolled(device);
            self.info(
                Tone::Success,
                tr(
                    "This PC is enrolled with the server.",
                    "Этот ПК подключён к серверу.",
                ),
            );
        } else {
            self.phase = Phase::Installed(device);
            self.info(Tone::Error, outcome.text("own-server enroll"));
        }
    }

    /// The SHA-256 field was checked (`None`: not 64 hex digits).
    pub(crate) fn service_install_started(&mut self, hash_ok: bool) -> bool {
        let Phase::Enrolled(device) = &self.phase else {
            return false;
        };
        if !hash_ok {
            self.info(
                Tone::Error,
                tr(
                    "Paste the SHA-256 of the kit's manifest.json: 64 hex digits from the letter or the download page.",
                    "Вставьте SHA-256 файла manifest.json комплекта: 64 шестнадцатеричных знака из письма или со страницы загрузки.",
                ),
            );
            return false;
        }
        self.phase = Phase::InstallingService(device.clone());
        self.info(
            Tone::Info,
            tr(
                "Installing the AEGIS service…",
                "Устанавливаем службу AEGIS…",
            ),
        );
        true
    }

    pub(crate) fn service_install_finished(&mut self, outcome: Outcome) {
        let Phase::InstallingService(device) = &self.phase else {
            return;
        };
        let device = device.clone();
        if outcome == Outcome::Done {
            self.phase = Phase::Finished;
            self.service_installed = true;
            self.info(
                Tone::Success,
                tr(
                    "The AEGIS service is installed and started. The tray icon shows its state.",
                    "Служба AEGIS установлена и запущена. Её состояние показывает значок в трее.",
                ),
            );
        } else {
            self.phase = Phase::Enrolled(device);
            self.info(Tone::Error, outcome.text("client install"));
        }
    }

    /// Closing the window while the install waits for an answer answers
    /// "no"; while it runs, the window stays.
    pub(crate) fn closable(&self) -> bool {
        !matches!(
            self.phase,
            Phase::Working | Phase::Enrolling(_) | Phase::InstallingService(_)
        )
    }

    pub(crate) fn view(&self) -> View {
        let lang = l10n::provision(self.lang);
        let progress_shown = !matches!(self.phase, Phase::Form) || self.failed_stage.is_some();
        let stages = STAGES
            .iter()
            .enumerate()
            .map(|(index, stage)| {
                let line = format!("{}/5  {}", index + 1, stage_title(*stage, lang));
                let current = self.stage.map(|stage| stage as usize);
                let mark = if !progress_shown {
                    Mark::Pending
                } else if self.failed_stage == Some(*stage) {
                    Mark::Failed
                } else if matches!(
                    self.phase,
                    Phase::Enrolled(_) | Phase::InstallingService(_) | Phase::Finished
                ) {
                    Mark::Done
                } else if matches!(self.phase, Phase::Installed(_) | Phase::Enrolling(_)) {
                    if index < 4 {
                        Mark::Done
                    } else if matches!(self.phase, Phase::Enrolling(_)) {
                        Mark::Active
                    } else {
                        Mark::Pending
                    }
                } else {
                    match current {
                        Some(current) if index < current => Mark::Done,
                        Some(current) if index == current && self.busy() => Mark::Active,
                        None if index == 0 && self.busy() => Mark::Active,
                        _ => Mark::Pending,
                    }
                };
                (line, mark)
            })
            .collect();
        let (tone, status) = match &self.status {
            Some((tone, text)) => (*tone, text.clone()),
            None => (Tone::Info, self.phase_text()),
        };
        let buttons = match &self.phase {
            Phase::Form => vec![
                Button::Devices,
                Button::Certificates,
                Button::NameDevice,
                Button::Revoke,
                Button::Install,
                Button::Close,
            ],
            Phase::Working => vec![],
            Phase::HostKey { .. } => vec![Button::Accept, Button::Cancel],
            Phase::Existing => vec![Button::Update, Button::Reuse, Button::Cancel],
            Phase::Sudo => vec![Button::Continue, Button::Cancel],
            Phase::Installed(_) if self.client_present => vec![Button::Enroll, Button::Close],
            Phase::Installed(_) => vec![Button::Close],
            Phase::Enrolling(_) | Phase::InstallingService(_) => vec![],
            Phase::Enrolled(_) if !self.service_installed => {
                vec![Button::InstallService, Button::Close]
            }
            Phase::Enrolled(_) | Phase::Finished => vec![Button::Close],
        };
        View {
            form_enabled: self.phase == Phase::Form,
            password_enabled: matches!(self.phase, Phase::Form | Phase::Sudo),
            hash_visible: matches!(self.phase, Phase::Enrolled(_)) && !self.service_installed,
            fingerprint: match &self.phase {
                Phase::HostKey { fingerprint } => Some(fingerprint.clone()),
                _ => None,
            },
            stages,
            status,
            tone,
            buttons,
        }
    }

    fn phase_text(&self) -> String {
        match &self.phase {
            Phase::Form => tr(
                "AEGIS is installed on your own VPS over SSH, with a password or a key. Nothing is sent before you confirm the server key.",
                "AEGIS ставится на ваш VPS по SSH, по паролю или ключу. Ключ сервера нужно подтвердить до установки.",
            )
            .into(),
            Phase::Working => tr("Working…", "Идёт установка…").into(),
            Phase::HostKey { .. } => tr(
                "First connection to this server. Compare the key with the VPS console (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub). Continue only if it matches.",
                "Первое подключение к этому серверу. Сверьте ключ с консолью VPS (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub). Продолжайте, только если он совпал.",
            )
            .into(),
            Phase::Existing => tr(
                "AEGIS is already installed. Update the program and keep the authority, or use it as it is and only issue an invitation.",
                "На сервере уже стоит AEGIS. Обновить программу и оставить удостоверяющий центр или использовать как есть и только выпустить приглашение.",
            )
            .into(),
            Phase::Sudo => tr(
                "The key was accepted, but sudo on the server asks for a password. Enter this user's password: sudo gets the same password.",
                "Ключ принят, но sudo на сервере спрашивает пароль. Введите пароль этого пользователя: тот же пароль получит sudo.",
            )
            .into(),
            Phase::Enrolled(_) if self.service_installed => tr(
                "The AEGIS service is already installed on this PC. A new profile is applied with client upgrade from PowerShell for now.",
                "Служба AEGIS на этом ПК уже установлена. Новый профиль пока ставится командой client upgrade из PowerShell.",
            )
            .into(),
            Phase::Enrolled(_) => tr(
                "Last step: install the AEGIS service from this kit. Paste the SHA-256 of manifest.json.",
                "Последний шаг: установить службу AEGIS из этого комплекта. Вставьте SHA-256 файла manifest.json.",
            )
            .into(),
            Phase::Installed(_) | Phase::Enrolling(_) | Phase::InstallingService(_) | Phase::Finished => {
                String::new()
            }
        }
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        // A waiting worker gets "no" when the window goes away.
        self.pending = None;
    }
}
