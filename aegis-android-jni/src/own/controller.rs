use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use aegis_provision::{
    install_set_blocking, Choice, ExistingIntent, InstallRequest, OfferedPackages, ProductMode,
};

const SAMPLE_FINGERPRINT: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

struct Shared {
    screen: Screen,
    root: PathBuf,
    loaded: bool,
    generation: u64,
}

struct Slots {
    cancel: Mutex<Arc<AtomicBool>>,
    running: AtomicBool,
    generation: AtomicU64,
    host: Mutex<Option<mpsc::Sender<bool>>>,
    existing: Mutex<Option<mpsc::Sender<i32>>>,
}

pub struct Controller {
    shared: Arc<Mutex<Shared>>,
    slots: Arc<Slots>,
}

fn controller() -> &'static Controller {
    static CONTROLLER: OnceLock<Controller> = OnceLock::new();
    CONTROLLER.get_or_init(|| Controller {
        shared: Arc::new(Mutex::new(Shared {
            screen: Screen::new(Lang::Ru),
            root: PathBuf::new(),
            loaded: false,
            generation: 0,
        })),
        slots: Arc::new(Slots {
            cancel: Mutex::new(Arc::new(AtomicBool::new(false))),
            running: AtomicBool::new(false),
            generation: AtomicU64::new(0),
            host: Mutex::new(None),
            existing: Mutex::new(None),
        }),
    })
}

impl Controller {
    fn lock(&self) -> std::sync::MutexGuard<'_, Shared> {
        self.shared
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn ensure(&self, root: &Path, lang: Lang) {
        let mut shared = self.lock();
        shared.screen.set_lang(lang);
        if shared.loaded && shared.root == root {
            return;
        }
        shared.root = root.to_owned();
        shared.loaded = true;
        if let Some((installed, fingerprint, device_id)) = read_marker(root) {
            shared.screen.installed = installed;
            shared.screen.device_id = device_id;
            if let Some(saved) = normalize_fingerprint(&fingerprint) {
                shared.screen.saved_fingerprint = Some(saved);
            }
        }
    }

    pub fn view(&self, root: &Path, lang: Lang) -> String {
        self.ensure(root, lang);
        let shared = self.lock();
        shared.screen.view_json()
    }
}

pub fn view_json(root: &Path, lang: Lang) -> String {
    controller().view(root, lang)
}

pub fn submit(
    root: &Path,
    lang: Lang,
    intent: Intent,
    form: Form,
    package_x86: Vec<u8>,
    package_arm: Vec<u8>,
    verify_key: Vec<u8>,
) -> String {
    let ctl = controller();
    ctl.ensure(root, lang);
    if ctl.slots.running.load(Ordering::Acquire) {
        drop(form);
        return ctl.view(root, lang);
    }
    let mut shared = ctl.lock();
    shared.screen.prepare(intent);
    let parsed = match shared.screen.accept(form) {
        Ok(parsed) => parsed,
        Err(error) => {
            shared.screen.fail(error.code);
            return shared.screen.view_json();
        }
    };
    if intent != Intent::Remove {
        if let Err(error) = package_gate(&package_x86, &package_arm, &verify_key, lang) {
            drop(parsed);
            shared.screen.fail(error.code);
            return shared.screen.view_json();
        }
    }
    let generation = shared.generation.wrapping_add(1);
    shared.generation = generation;
    shared.screen.set_busy(true);
    let fingerprint = shared.screen.saved_fingerprint.clone();
    let view = shared.screen.view_json();
    drop(shared);

    let cancel = Arc::new(AtomicBool::new(false));
    *ctl.slots
        .cancel
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::clone(&cancel);
    ctl.slots.generation.store(generation, Ordering::Release);
    ctl.slots.running.store(true, Ordering::Release);

    let shared = Arc::clone(&ctl.shared);
    let slots = Arc::clone(&ctl.slots);
    let root = root.to_owned();
    let spawned = thread::Builder::new()
        .name("aegis-own".into())
        .spawn(move || {
            let _finish = ClearBusy {
                shared: Arc::clone(&shared),
                slots: Arc::clone(&slots),
            };
            let result = if intent == Intent::Remove {
                drive_remove(
                    Arc::clone(&shared),
                    Arc::clone(&slots),
                    &cancel,
                    parsed,
                    lang,
                    fingerprint,
                )
                .map(|()| None)
            } else {
                drive_install(
                    Arc::clone(&shared),
                    Arc::clone(&slots),
                    &cancel,
                    InstallInputs {
                        parsed,
                        package_x86,
                        package_arm,
                        verify_key,
                        lang,
                        intent,
                        fingerprint,
                        root: &root,
                    },
                )
                .map(Some)
            };
            if slots.generation.load(Ordering::Acquire) != generation {
                return;
            }
            let mut guard = shared
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.generation != generation {
                return;
            }
            match result {
                Ok(Some(done)) => {
                    guard.screen.succeed(&done.device_id, &done.fingerprint);
                    let fingerprint = guard.screen.saved_fingerprint.clone().unwrap_or_default();
                    let device_id = guard.screen.device_id.clone();
                    drop(guard);
                    write_marker(&root, true, &fingerprint, &device_id);
                }
                Ok(None) => {
                    if !guard.screen.confirm_remove() {
                        guard.screen.installed = false;
                        guard.screen.saved_fingerprint = None;
                        guard.screen.device_id.clear();
                        guard.screen.holds = false;
                        guard.screen.phase = Phase::Done;
                    }
                    drop(guard);
                    write_marker(&root, false, "", "");
                }
                Err(error) => {
                    if cancel.load(Ordering::Acquire) {
                        guard.screen.fail(ErrorCode::ExistingCancelled);
                    } else {
                        guard.screen.fail(error.code);
                    }
                }
            }
        });
    if spawned.is_err() {
        ctl.slots.running.store(false, Ordering::Release);
        let mut shared = ctl.lock();
        shared.screen.fail(ErrorCode::Internal);
        return shared.screen.view_json();
    }
    view
}

struct Done {
    device_id: String,
    fingerprint: String,
}

struct ClearBusy {
    shared: Arc<Mutex<Shared>>,
    slots: Arc<Slots>,
}

impl Drop for ClearBusy {
    fn drop(&mut self) {
        self.slots.running.store(false, Ordering::Release);
        if let Ok(mut shared) = self.shared.lock() {
            shared.screen.busy = false;
        }
    }
}

struct InstallInputs<'a> {
    parsed: Parsed,
    package_x86: Vec<u8>,
    package_arm: Vec<u8>,
    verify_key: Vec<u8>,
    lang: Lang,
    intent: Intent,
    fingerprint: Option<String>,
    root: &'a Path,
}

fn drive_install(
    shared: Arc<Mutex<Shared>>,
    slots: Arc<Slots>,
    cancel: &Arc<AtomicBool>,
    inputs: InstallInputs<'_>,
) -> Result<Done, ProvisionError> {
    let InstallInputs {
        mut parsed,
        package_x86,
        package_arm,
        verify_key,
        lang,
        intent,
        fingerprint,
        root,
    } = inputs;
    let mut key = [0u8; 32];
    if verify_key.len() == 32 {
        key.copy_from_slice(&verify_key);
    }
    let (relay, enroll) = service_ports(parsed.port);
    let progress_shared = Arc::clone(&shared);
    let progress_cancel = Arc::clone(cancel);
    let progress = Arc::new(move |stage: Stage, _title: &str| {
        if progress_cancel.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut guard) = progress_shared.lock() {
            guard.screen.set_stage(stage);
        }
    });
    let confirm = host_wait(Arc::clone(&shared), Arc::clone(&slots), Arc::clone(cancel));
    let choose = existing_wait(Arc::clone(&shared), Arc::clone(&slots), Arc::clone(cancel));
    let (existing, invite_only) = match intent {
        Intent::Update => (ExistingIntent::Update, false),
        Intent::Invite => (ExistingIntent::Reuse, true),
        Intent::Install | Intent::Remove => (ExistingIntent::Ask, false),
    };
    let mut request = InstallRequest {
        host: parsed.host.clone(),
        port: parsed.port,
        user: parsed.user.clone(),
        password: parsed.password.take(),
        identity_pem: parsed.key_pem.take(),
        passphrase: parsed.passphrase.take(),
        fingerprint,
        confirm_host_key: Some(confirm),
        packages: OfferedPackages::Set(vec![package_x86, package_arm]),
        verify_key: key,
        device_id: String::new(),
        product_mode: ProductMode::FullWideTun,
        relay_port: relay,
        enroll_port: enroll,
        advertise: None,
        lang,
        existing,
        choose_existing: Some(choose),
        on_progress: Some(progress),
        lab_fault: None,
        invite_only,
        adopt_legacy_package_state: false,
        device_name: None,
        carriers: None,
        cancel: Some(Arc::clone(cancel)),
    };
    let outcome = install_set_blocking(&mut request)?;
    if cancel.load(Ordering::Acquire) {
        return Err(ProvisionError::new(ErrorCode::ExistingCancelled, "", lang));
    }
    let fingerprint = outcome.fingerprint.clone();
    let device_id = outcome.device_id.clone();
    let profile = outcome.profile;
    let ca = outcome.ca_pem;
    let mut token = outcome.invitation;
    let packed = aegis_client::device_invite::InvitePackage::package_from_profile(
        &device_id,
        profile,
        ca,
        token.expose(),
    );
    token.wipe();
    let mut invitation = match packed {
        Ok(bytes) => bytes,
        Err(_) => return Err(ProvisionError::new(ErrorCode::EnrollFailed, "", lang)),
    };
    let status = import_on_device(&invitation, root);
    wipe(&mut invitation);
    let enrolled = serde_json::from_str::<Value>(&status)
        .ok()
        .and_then(|value| {
            value
                .get("code")
                .and_then(|item| item.as_str())
                .map(str::to_owned)
        })
        .unwrap_or_default();
    // An identity is already on this phone. A second redeem would spend a
    // one-time invitation, and the screen must say so without calling it a failure.
    if enrolled != "enrolled" && enrolled != "already_enrolled" {
        return Err(ProvisionError::new(ErrorCode::EnrollFailed, "", lang));
    }
    Ok(Done {
        device_id,
        fingerprint,
    })
}

#[cfg(target_os = "android")]
fn import_on_device(invitation: &[u8], root: &Path) -> String {
    aegis_client::android_session::import_invite(invitation, root)
}

#[cfg(not(target_os = "android"))]
fn import_on_device(_invitation: &[u8], _root: &Path) -> String {
    // Enrollment uses the Android keystore. A host build must not pretend it
    // enrolled, and the screen tests never call this path.
    String::from("{\"code\":\"enroll_failed\"}")
}

fn drive_remove(
    shared: Arc<Mutex<Shared>>,
    slots: Arc<Slots>,
    cancel: &Arc<AtomicBool>,
    mut parsed: Parsed,
    lang: Lang,
    fingerprint: Option<String>,
) -> Result<(), ProvisionError> {
    let confirm = host_wait(shared, slots, Arc::clone(cancel));
    let (relay, enroll) = service_ports(parsed.port);
    let mut request = InstallRequest {
        host: parsed.host.clone(),
        port: parsed.port,
        user: parsed.user.clone(),
        password: parsed.password.take(),
        identity_pem: parsed.key_pem.take(),
        passphrase: parsed.passphrase.take(),
        fingerprint,
        confirm_host_key: Some(confirm),
        packages: OfferedPackages::One(Vec::new()),
        verify_key: [0; 32],
        device_id: String::new(),
        product_mode: ProductMode::FullWideTun,
        relay_port: relay,
        enroll_port: enroll,
        advertise: None,
        lang,
        existing: ExistingIntent::Ask,
        choose_existing: None,
        on_progress: None,
        lab_fault: None,
        invite_only: false,
        adopt_legacy_package_state: false,
        device_name: None,
        carriers: None,
        cancel: Some(Arc::clone(cancel)),
    };
    aegis_provision::remove_blocking(&mut request)?;
    if cancel.load(Ordering::Acquire) {
        return Err(ProvisionError::new(ErrorCode::ExistingCancelled, "", lang));
    }
    Ok(())
}

fn service_ports(ssh: u16) -> (u16, u16) {
    let relay = if ssh == 443 { 444 } else { 443 };
    let mut enroll = if ssh == 9445 { 9446 } else { 9445 };
    if enroll == relay || enroll == ssh {
        enroll = enroll.saturating_add(1);
    }
    (relay, enroll)
}

fn host_wait(
    shared: Arc<Mutex<Shared>>,
    slots: Arc<Slots>,
    cancel: Arc<AtomicBool>,
) -> aegis_provision::ConfirmHostKey {
    Arc::new(move |fingerprint: &str| -> bool {
        if cancel.load(Ordering::Acquire) {
            return false;
        }
        let (tx, rx) = mpsc::channel();
        {
            *slots
                .host
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(tx);
        }
        {
            let mut guard = shared
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.screen.show_fingerprint(fingerprint);
        }
        let accepted = rx.recv_timeout(Duration::from_secs(600)).unwrap_or(false);
        if cancel.load(Ordering::Acquire) {
            return false;
        }
        if accepted {
            if let Ok(mut guard) = shared.lock() {
                guard.screen.accept_fingerprint(fingerprint);
            }
        }
        accepted && !cancel.load(Ordering::Acquire)
    })
}

fn existing_wait(
    shared: Arc<Mutex<Shared>>,
    slots: Arc<Slots>,
    cancel: Arc<AtomicBool>,
) -> aegis_provision::ChooseExisting {
    Arc::new(move |_kind| {
        if cancel.load(Ordering::Acquire) {
            return Choice::Cancel;
        }
        let (tx, rx) = mpsc::channel();
        {
            *slots
                .existing
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(tx);
        }
        {
            let mut guard = shared
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.screen.ask_existing(true);
        }
        let choice = rx.recv_timeout(Duration::from_secs(600)).unwrap_or(0);
        if let Ok(mut guard) = shared.lock() {
            guard.screen.ask_existing(false);
        }
        if cancel.load(Ordering::Acquire) {
            return Choice::Cancel;
        }
        match choice {
            1 => Choice::Update,
            2 => Choice::Reuse,
            _ => Choice::Cancel,
        }
    })
}

pub fn accept_host(accept: bool) -> String {
    let ctl = controller();
    let sender = ctl
        .slots
        .host
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(sender) = sender {
        let _ = sender.send(accept);
    } else if !accept {
        return cancel();
    }
    ctl.lock().screen.view_json()
}

pub fn choose_existing(choice: i32) -> String {
    let ctl = controller();
    let sender = ctl
        .slots
        .existing
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(sender) = sender {
        let _ = sender.send(choice);
    }
    ctl.lock().screen.view_json()
}

pub fn cancel() -> String {
    let ctl = controller();
    if let Ok(flag) = ctl.slots.cancel.lock() {
        flag.store(true, Ordering::Release);
    }
    if let Some(sender) = ctl
        .slots
        .host
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    {
        let _ = sender.send(false);
    }
    if let Some(sender) = ctl
        .slots
        .existing
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    {
        let _ = sender.send(0);
    }
    let mut shared = ctl.lock();
    shared.generation = shared.generation.wrapping_add(1);
    ctl.slots
        .generation
        .store(shared.generation, Ordering::Release);
    shared.screen.fail(ErrorCode::ExistingCancelled);
    shared.screen.view_json()
}

pub fn arm_remove(root: &Path, lang: Lang) -> String {
    let ctl = controller();
    ctl.ensure(root, lang);
    let mut shared = ctl.lock();
    shared.screen.arm_remove();
    shared.screen.view_json()
}

pub fn disarm_remove() -> String {
    let mut shared = controller().lock();
    shared.screen.disarm_remove();
    shared.screen.view_json()
}

pub fn prepare(root: &Path, lang: Lang, intent: Intent) -> String {
    let ctl = controller();
    ctl.ensure(root, lang);
    let mut shared = ctl.lock();
    if intent == Intent::Remove && !shared.screen.remove_armed && !shared.screen.installed {
        shared.screen.fail(ErrorCode::ConfirmationRequired);
        return shared.screen.view_json();
    }
    if intent == Intent::Remove && shared.screen.installed && !shared.screen.remove_armed {
        shared.screen.fail(ErrorCode::ConfirmationRequired);
        return shared.screen.view_json();
    }
    shared.screen.prepare(intent);
    shared.screen.view_json()
}

pub fn preview(root: &Path, lang: Lang, mode: &str) -> String {
    let ctl = controller();
    ctl.ensure(root, lang);
    let mut shared = ctl.lock();
    shared.screen.busy = false;
    shared.screen.ask_existing = false;
    shared.screen.remove_armed = false;
    match mode {
        "confirm" => shared.screen.show_fingerprint(SAMPLE_FINGERPRINT),
        "connecting" => shared.screen.set_stage(Stage::Connecting),
        "checking" => shared.screen.set_stage(Stage::Checking),
        "installing" => shared.screen.set_stage(Stage::Installing),
        "configuring" => shared.screen.set_stage(Stage::Configuring),
        "enrolling" => shared.screen.set_stage(Stage::Enrolling),
        "error" => shared.screen.fail(ErrorCode::ConnectFailed),
        "settings" => {
            shared.screen.succeed("own-preview", SAMPLE_FINGERPRINT);
            shared.screen.phase = Phase::Form;
        }
        "remove" => {
            shared.screen.succeed("own-preview", SAMPLE_FINGERPRINT);
            shared.screen.phase = Phase::Form;
            shared.screen.arm_remove();
        }
        "existing" => {
            shared.screen.set_stage(Stage::Checking);
            shared.screen.ask_existing(true);
        }
        _ => shared.screen.prepare(Intent::Install),
    }
    shared.screen.view_json()
}
