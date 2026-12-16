//! The own-server window's steps, after `aegis_provision::screen` and the
//! macOS window: form → host-key confirmation → five stages → result. Then
//! the two Windows steps: connect this PC (elevated `own-server enroll`) and
//! install the AEGIS service (elevated `client install`). The window draws
//! `view()` and passes its buttons back; nothing here touches Win32.

use std::path::{Path, PathBuf};
use std::sync::mpsc;

use aegis_provision::{stage_title, ErrorCode, ProvisionError, SecretString, Stage};
use serde_json::Value;

use super::command::Outcome;
use super::failure;
use super::form;
use super::gui_console::{Event, Question, Reply};
use super::l10n::{self, tr, Lang};
use super::layout::Slot;
use super::status;
use crate::own_server::device_id_ok;

/// The window's buttons; `View::default_button` selects a safe default.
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
    Invite,
    SaveInvitation,
}

impl Button {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Invite => tr("Invite a device…", "Пригласить устройство…"),
            Self::SaveInvitation => tr("Save invitation", "Сохранить приглашение"),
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

    /// The buttons for the devices of a server that is already installed.
    pub(crate) fn for_devices(self) -> bool {
        matches!(
            self,
            Self::Invite | Self::Devices | Self::Certificates | Self::NameDevice | Self::Revoke
        )
    }

    pub(crate) fn from_id(id: u16) -> Option<Self> {
        ALL_BUTTONS.into_iter().find(|button| button.id() == id)
    }
}

/// In the order Tab visits them.
pub(crate) const ALL_BUTTONS: [Button; 15] = [
    Button::Install,
    Button::Accept,
    Button::Update,
    Button::Reuse,
    Button::Continue,
    Button::Enroll,
    Button::InstallService,
    Button::SaveInvitation,
    Button::Cancel,
    Button::Close,
    Button::Invite,
    Button::Devices,
    Button::Certificates,
    Button::NameDevice,
    Button::Revoke,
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
    InvitationReady(PathBuf),
}

/// What the window does after a button.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Command {
    StartOwner(&'static str),
    SaveInvitation(PathBuf),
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

impl View {
    /// What Enter presses. Never trust in a server key, never an update; the
    /// sudo password goes to a server whose key is already confirmed.
    pub(crate) fn default_button(&self) -> Option<Button> {
        if self.buttons.contains(&Button::Continue) {
            Some(Button::Continue)
        } else if self.buttons.contains(&Button::Cancel) {
            Some(Button::Cancel)
        } else if self.buttons.contains(&Button::Install) {
            Some(Button::Install)
        } else {
            self.buttons.first().copied()
        }
    }

    /// The field this step waits for.
    pub(crate) fn preferred_field(&self) -> Option<Slot> {
        if self.form_enabled {
            Some(Slot::Host)
        } else if self.password_enabled {
            Some(Slot::Password)
        } else if self.hash_visible {
            Some(Slot::Hash)
        } else {
            None
        }
    }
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
    /// Frivane runs or holds the network here: this PC cannot open SSH to the
    /// server it tunnels through.
    network_held: bool,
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
            network_held: false,
        }
    }

    /// A device an invitation just joined: straight to the service step.
    pub(crate) fn joined(lang: Lang, device: Device, service_installed: bool) -> Self {
        let mut screen = Self::new(lang, true, service_installed);
        screen.phase = Phase::Enrolled(device);
        // With a service already here the view's own text names the next step.
        screen.status = (!service_installed).then(|| {
            let text = tr(
                "You joined Frivane. The tunnel is not on yet: paste the SHA-256 of the kit's manifest.json and install the service.",
                "Вы присоединились к Frivane. Туннель ещё не включён: вставьте SHA-256 файла manifest.json комплекта и установите службу.",
            );
            (Tone::Success, text.into())
        });
        screen
    }

    pub(crate) fn set_service_installed(&mut self, installed: bool) {
        self.service_installed = installed;
    }

    /// Enrolled is not connected: without the service there is no tunnel. With
    /// a service already here the view's own text names the next step.
    fn next_step(&self) -> Option<(Tone, String)> {
        (!self.service_installed).then(|| {
            let text = tr(
                "This PC is enrolled. The tunnel is not on yet: paste the SHA-256 of the kit's manifest.json and install the service.",
                "Этот ПК зарегистрирован на сервере. Туннель ещё не включён: вставьте SHA-256 файла manifest.json комплекта и установите службу.",
            );
            (Tone::Success, text.into())
        })
    }

    pub(crate) fn set_network_held(&mut self, held: bool) {
        self.network_held = held;
    }

    fn core_failed(&mut self, error: &ProvisionError) {
        let text = failure::text(error);
        if self.network_held && error.code == ErrorCode::ConnectFailed {
            let advice = tr(
                "Frivane is on: this PC cannot reach its own server over SSH through it. Choose Disconnect in the menu and try again.",
                "Frivane включён: через него этот ПК не достучится по SSH до своего же сервера. Выберите «Отключить» в меню и повторите.",
            );
            self.info(Tone::Error, format!("{text} {advice}"));
        } else {
            self.info(Tone::Error, text);
        }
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
                self.info(Tone::Error, failure::sentence(&error));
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
            (Phase::Form, Button::Invite) => Command::StartOwner("invite"),
            (Phase::InvitationReady(dir), Button::SaveInvitation) => {
                Command::SaveInvitation(dir.clone())
            }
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
                self.core_failed(&error);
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
                if enrolled && !self.service_installed {
                    self.phase = Phase::Enrolled(device);
                    self.status = self.next_step();
                } else if enrolled {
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

    pub(crate) fn invitation_ready(&mut self, dir: PathBuf) {
        self.pending = None;
        self.phase = Phase::InvitationReady(dir);
        self.status = None;
    }

    /// The server answered; its text is in the window of its own.
    pub(crate) fn owner_finished(&mut self) {
        self.pending = None;
        self.phase = Phase::Form;
        self.info(
            Tone::Success,
            tr(
                "Done. The server's answer is in a separate window. Enter the password again for the next action.",
                "Готово. Ответ сервера — в отдельном окне. Для следующего действия введите пароль снова.",
            ),
        );
    }

    pub(crate) fn owner_failed(&mut self, error: &ProvisionError) {
        self.pending = None;
        self.phase = Phase::Form;
        self.core_failed(error);
    }

    /// The invitation is in the file the person chose.
    pub(crate) fn invitation_saved(&mut self) {
        self.phase = Phase::Form;
        self.info(
            Tone::Success,
            tr("The invitation is saved.", "Приглашение сохранено."),
        );
    }

    /// Renaming and revoking need a device, renaming a name the server
    /// accepts too: otherwise nothing is asked and nothing is sent.
    pub(crate) fn device_chosen(&mut self, action: &str, id: &str, name: &str) -> bool {
        let wrong = if !matches!(action, "revoke-device" | "name-device") {
            return true;
        } else if !device_id_ok(id) {
            tr(
                "Enter the exact device ID. Devices shows the list.",
                "Введите точный ID устройства. Список показывает кнопка «Устройства».",
            )
        } else if action == "name-device" && !form::new_name_ok(name) {
            tr(
                "Enter a device name without spaces and apostrophes, for example laptop-2.",
                "Введите имя устройства без пробелов и апострофов, например ноутбук-2.",
            )
        } else {
            return true;
        };
        self.info(Tone::Error, wrong);
        false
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
            self.status = self.next_step();
        } else {
            self.phase = Phase::Installed(device);
            self.info(Tone::Error, super::invite::enroll_failure(&outcome));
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
                "Installing the Frivane service…",
                "Устанавливаем службу Frivane…",
            ),
        );
        true
    }

    /// `service`: what the tray reads about the service after the command.
    /// `own_driver`: the installed version brought Frivane's own tunnel driver.
    pub(crate) fn service_install_finished(
        &mut self,
        outcome: Outcome,
        service: &status::View,
        own_driver: bool,
    ) {
        let Phase::InstallingService(device) = &self.phase else {
            return;
        };
        let device = device.clone();
        if outcome == Outcome::Done {
            self.phase = Phase::Finished;
            self.service_installed = true;
            let installed = tr(
                "The Frivane service is installed and started. The tray icon shows its state.",
                "Служба Frivane установлена и запущена. Её состояние показывает значок в трее.",
            );
            self.info(Tone::Success, with_reminder(installed, own_driver));
        } else if service.keeps_trying(outcome) {
            self.phase = Phase::Finished;
            self.service_installed = true;
            let installed = tr(
                "The Frivane service is installed.",
                "Служба Frivane установлена.",
            );
            let text = format!("{installed} {}", service.hint());
            self.info(Tone::Info, with_reminder(&text, own_driver));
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
                Button::Install,
                Button::Close,
                Button::Invite,
                Button::Devices,
                Button::Certificates,
                Button::NameDevice,
                Button::Revoke,
            ],
            Phase::InvitationReady(_) => vec![Button::SaveInvitation, Button::Close],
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
            Phase::InvitationReady(_) => tr(
                "The invitation is ready. Save it to a file and give the file only to the invited person.",
                "Приглашение готово. Сохраните его в файл и передайте файл только приглашённому человеку.",
            )
            .into(),
            Phase::Form => tr(
                "Frivane is installed on your own VPS over SSH, with a password or a key. Nothing is sent before you confirm the server key.",
                "Frivane ставится на ваш VPS по SSH, по паролю или ключу. Ключ сервера нужно подтвердить до установки.",
            )
            .into(),
            Phase::Working => tr("Working…", "Выполняется…").into(),
            Phase::HostKey { .. } => tr(
                "First connection to this server. Compare the key with the VPS console (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub). Continue only if it matches.",
                "Первое подключение к этому серверу. Сверьте ключ с консолью VPS (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub). Продолжайте, только если он совпал.",
            )
            .into(),
            Phase::Existing => tr(
                "Frivane is already installed. Update the program and keep the authority, or use it as it is and only issue an invitation.",
                "На сервере уже стоит Frivane. Обновить программу и оставить удостоверяющий центр или использовать как есть и только выпустить приглашение.",
            )
            .into(),
            Phase::Sudo => tr(
                "The key was accepted, but sudo on the server asks for a password. Enter this user's password: sudo gets the same password.",
                "Ключ принят, но sudo на сервере спрашивает пароль. Введите пароль этого пользователя: тот же пароль получит sudo.",
            )
            .into(),
            Phase::Enrolled(_) if self.service_installed => tr(
                "The Frivane service on this PC still uses its old profile. To apply the new one, choose Uninstall in the menu: the Install button then appears here.",
                "Служба Frivane на этом ПК работает со старым профилем. Чтобы поставить новый, выберите в меню «Удалить…»: здесь появится кнопка установки.",
            )
            .into(),
            Phase::Enrolled(_) => tr(
                "Last step: install the Frivane service from this kit. Paste the SHA-256 of manifest.json.",
                "Последний шаг: установить службу Frivane из этого комплекта. Вставьте SHA-256 файла manifest.json.",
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

/// The certificate reminder follows a successful install with the own driver.
fn with_reminder(text: &str, own_driver: bool) -> String {
    if own_driver {
        format!("{text} {}", super::maintenance::certificate_reminder())
    } else {
        text.to_owned()
    }
}
