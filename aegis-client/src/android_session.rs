//! Android tun session. Enrollment, renewal and the packet engine stay in the
//! client; this module only owns the tun fd, the protect hook's lifetime, and
//! the status the shell displays.

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use aegis_core::RelaySettings;
use anyhow::Result;
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::android_import::identity_present;
use crate::device_bundle_profile::online::OnlineProfile;
use crate::device_enrollment::{self, RenewArgs};
use crate::device_identity::{self, PrepareArgs};
use crate::device_invite::InvitePackage;
use crate::packet_engine::run_ready_with_services;
use crate::packet_engine::services::{EngineEvent, EventSink, RelayServices, RelayWork};
use crate::packet_engine_io::PacketIo;
use crate::relay_runtime_types::{ConnectTarget, UdpPacket};
use zeroize::{Zeroize, Zeroizing};

#[link(name = "log")]
unsafe extern "C" {
    fn __android_log_write(priority: i32, tag: *const i8, text: *const i8) -> i32;
}

pub(crate) fn diagnostic(message: &str) {
    let clean = crate::android_screen::redact(message);
    record(&clean);
    #[cfg(target_os = "android")]
    android_log(&clean);
    #[cfg(not(target_os = "android"))]
    let _ = clean;
}

fn android_log(message: &str) {
    let tag = c"aegis-android";
    let mut text = Vec::with_capacity(message.len() + 1);
    text.extend(message.bytes().filter(|byte| (0x20..0x7f).contains(byte)));
    text.push(0);
    unsafe {
        __android_log_write(4, tag.as_ptr().cast(), text.as_ptr().cast());
    }
}

struct State {
    code: &'static str,
    enrolled: bool,
    lan: bool,
    running: bool,
    /// The server refused this device, and `code` says how. Every `finish`
    /// clears it; `set_refused` sets it.
    refused: bool,
    renew: &'static str,
    transport: &'static str,
    actual: &'static str,
    language: &'static str,
    autostart: bool,
}

struct Running {
    user_stop: Arc<AtomicBool>,
    thread: JoinHandle<()>,
    renew_thread: JoinHandle<()>,
}

static GENERATION: AtomicU64 = AtomicU64::new(0);
/// The signed route program cannot put QUIC first, and inner TLS rejects a
/// MASQUE family in the priority list. This flag is the session's explicit
/// QUIC choice: every enrolled dial uses that channel and no other.
static ENROLLED_QUIC: AtomicBool = AtomicBool::new(false);

pub(crate) fn enrolled_quic_selected() -> bool {
    ENROLLED_QUIC.load(Ordering::Acquire)
}
static STATUS: Mutex<State> = Mutex::new(State {
    code: "need_invite",
    enrolled: false,
    lan: true,
    running: false,
    refused: false,
    renew: "idle",
    transport: "auto",
    actual: "",
    language: "system",
    autostart: false,
});
static SESSION: Mutex<Option<Running>> = Mutex::new(None);
static ENGINE_STOP: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);
static RELAY: Mutex<String> = Mutex::new(String::new());
static LOG: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());
static DOWN_BYTES: AtomicU64 = AtomicU64::new(0);
static UP_BYTES: AtomicU64 = AtomicU64::new(0);
const RTT_ABSENT: u64 = u64::MAX;
static RTT_MS: AtomicU64 = AtomicU64::new(RTT_ABSENT);
/// A network change asked a waiting session to try again now.
static RETRY_NOW: AtomicBool = AtomicBool::new(false);
static RENEW_GATE: Mutex<()> = Mutex::new(());
static RATE: Mutex<Rate> = Mutex::new(Rate {
    at: None,
    down: 0,
    up: 0,
    down_bps: 0,
    up_bps: 0,
});
static UP_SINCE: Mutex<Option<Instant>> = Mutex::new(None);

struct Rate {
    at: Option<Instant>,
    down: u64,
    up: u64,
    down_bps: u64,
    up_bps: u64,
}

fn lock<'a, T>(mutex: &'a Mutex<T>) -> std::sync::MutexGuard<'a, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

/// Whether a session thread exists and has not returned. Taken before
/// `STATUS`: `start` holds `SESSION` while it renders.
fn session_alive() -> bool {
    lock(&SESSION)
        .as_ref()
        .is_some_and(|running| !running.thread.is_finished())
}

pub fn status(root: &Path) -> String {
    certificate::refresh_status(root);
    ensure_idle_renew(root);
    let alive = session_alive();
    let mut state = lock(&STATUS);
    state.transport = read_transport(root);
    state.language = read_language(root);
    state.autostart = read_autostart(root);
    if state.running && !alive {
        // The flag outlived the session (a thread that panicked or returned
        // without its last write). The screen and the service must not show
        // a tunnel that no longer exists.
        state.running = false;
        if !state.refused {
            state.code = "disconnected";
        }
        state.actual = "";
        RTT_MS.store(RTT_ABSENT, Ordering::Relaxed);
    }
    if !state.running {
        state.enrolled = identity_present(root);
        state.lan = read_lan(root);
        state.code = crate::android_import::idle_code(state.code, state.enrolled);
        if state.enrolled || root.join("identity").exists() {
            state.code = certificate::idle_code(state.code);
        }
        if !state.enrolled {
            lock(&RELAY).clear();
        }
    }
    if state.enrolled && lock(&RELAY).is_empty() {
        *lock(&RELAY) = relay_label(root);
    }
    if state.code == "connected" {
        let mut since = lock(&UP_SINCE);
        if since.is_none() {
            *since = Some(Instant::now());
        }
    } else {
        *lock(&UP_SINCE) = None;
    }
    render(&state)
}

pub fn tunnel_spec(lan_access: bool) -> String {
    crate::android_routes::tunnel_spec(lan_access)
}

pub fn lan_access(root: &Path) -> bool {
    read_lan(root)
}

/// Writes the preference. Returns whether a live tun must be built again.
pub fn set_lan(root: &Path, allow: bool) -> bool {
    let _ = write_lan(root, allow);
    let mut state = lock(&STATUS);
    state.lan = allow;
    state.running
}

pub fn import_invite(bytes: &[u8], root: &Path) -> String {
    import_prepared(bytes, root, false)
}

pub fn import_link(bytes: &[u8], root: &Path) -> String {
    import_prepared(bytes, root, true)
}

pub fn import_qr(pixels: &[u8], width: usize, height: usize, root: &Path) -> String {
    let Some(text) = crate::android_qr::decode_luma(pixels, width, height) else {
        return finish(
            "qr_unreadable",
            identity_present(root),
            read_lan(root),
            false,
        );
    };
    import_link(text.as_bytes(), root)
}

fn import_prepared(bytes: &[u8], root: &Path, link_only: bool) -> String {
    let enroll = |admitted: &[u8]| import_blocking(admitted, root);
    crate::android_import::run(bytes, root, link_only, enroll, |c| publish_import(c, root))
}

/// Reads an invitation link that another app opened. The user confirms it on
/// the screen; only then does the shell call `import_link` with it.
pub fn preview_link(bytes: &[u8], root: &Path) -> String {
    crate::android_import::preview(bytes, root, |shown| match shown {
        Ok(shown) => shown.json(),
        Err(code) => publish_import(code, root),
    })
}

/// The JNI layer could not read an import's bytes: kept like a refused link.
pub fn import_refused(root: &Path) -> String {
    crate::android_import::refuse(root, "invite_not_canonical", |c| publish_import(c, root))
}

/// Inside the import gate, under `SESSION` held through `finish` (as `start`
/// holds it): an attempt that waited must not overwrite a tunnel started
/// meanwhile. A live session implies an enrollment on disk, so the attempt
/// itself already stopped at `already_enrolled` without reading the bytes.
fn publish_import(code: &'static str, root: &Path) -> String {
    let session = lock(&SESSION);
    if session.is_some() {
        // The session owns the status. An import that came in beside it (a
        // link opened while connected) must not turn a held tunnel into a
        // connected one on the screen.
        return render(&lock(&STATUS));
    }
    if code == "enrolled" {
        certificate::invalidate();
        *lock(&RELAY) = relay_label(root);
    }
    finish(code, identity_present(root), read_lan(root), false)
}

pub fn start(fd: i32, root: &Path, lan_access: bool) -> String {
    if fd < 0 {
        return finish("bad_fd", identity_present(root), lan_access, false);
    }
    let mut session = lock(&SESSION);
    if session
        .as_ref()
        .is_some_and(|running| !running.thread.is_finished())
    {
        unsafe { libc::close(fd) };
        return finish("already_running", true, lan_access, true);
    }
    if let Some(running) = session.take() {
        // The renewal thread only leaves on this flag. A session that ended
        // without it (a lost interface) must not hold this join forever.
        running.user_stop.store(true, Ordering::Release);
        let _ = running.thread.join();
        let _ = running.renew_thread.join();
    }
    let _ = write_lan(root, lan_access);
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    if let Err(certificate::Denied::Server(reason)) = certificate::check(root) {
        drop(owned);
        finish(reason.code(), identity_present(root), lan_access, false);
        set_refused(reason.code());
        return render(&lock(&STATUS));
    }
    let file = File::from(owned);
    if let Err(_error) = set_nonblocking(&file) {
        diagnostic("tun_fd");
        return finish("tun_fd", identity_present(root), lan_access, false);
    }
    let user_stop = Arc::new(AtomicBool::new(false));
    let root_buf = root.to_path_buf();
    let tun = Tun {
        file,
        lost: false,
        authorization: None,
    };
    DOWN_BYTES.store(0, Ordering::Relaxed);
    UP_BYTES.store(0, Ordering::Relaxed);
    *lock(&RATE) = Rate {
        at: None,
        down: 0,
        up: 0,
        down_bps: 0,
        up_bps: 0,
    };
    let generation = GENERATION.fetch_add(1, Ordering::AcqRel) + 1;
    let session_root = root_buf.clone();
    let session_stop = user_stop.clone();
    // A panic here would cross the JNI boundary and abort the process, which
    // takes the VPN down with it. A refused spawn is a failed start instead.
    let _ = finish("connecting", true, lan_access, true);
    let thread = match thread::Builder::new()
        .name("aegis-android".into())
        .spawn(move || run_session(tun, session_root, session_stop, generation))
    {
        Ok(thread) => thread,
        Err(_error) => {
            diagnostic("session_spawn");
            return finish("tunnel_failed", identity_present(root), lan_access, false);
        }
    };
    let renew_root = root_buf;
    let renew_stop = user_stop.clone();
    let renew_thread = match thread::Builder::new()
        .name("aegis-android-renew".into())
        .spawn(move || renew_watch(renew_root, renew_stop))
    {
        Ok(thread) => thread,
        Err(_error) => {
            diagnostic("renew_spawn");
            user_stop.store(true, Ordering::Release);
            if let Some(engine) = lock(&ENGINE_STOP).clone() {
                engine.store(true, Ordering::Release);
            }
            let _ = thread.join();
            return finish("tunnel_failed", identity_present(root), lan_access, false);
        }
    };
    *session = Some(Running {
        user_stop,
        thread,
        renew_thread,
    });
    drop(session);
    render(&lock(&STATUS))
}

/// The device's own network changed. Relay connections made over the old
/// one are dead even if no error has arrived yet; start a new engine on the
/// same interface. Returns whether a live session was asked to reconnect.
pub fn reconnect() -> bool {
    if !session_alive() {
        return false;
    }
    // Ends a running backoff; the flag below ends a running attempt.
    RETRY_NOW.store(true, Ordering::Release);
    match lock(&ENGINE_STOP).clone() {
        Some(engine) => {
            diagnostic("network_changed");
            engine.store(true, Ordering::Release);
            true
        }
        None => false,
    }
}

pub fn stop() -> String {
    let mut session = lock(&SESSION);
    if let Some(running) = session.take() {
        running.user_stop.store(true, Ordering::Release);
        if let Some(engine) = lock(&ENGINE_STOP).clone() {
            engine.store(true, Ordering::Release);
        }
        let _ = running.thread.join();
        let _ = running.renew_thread.join();
    }
    drop(session);
    crate::android_protect::clear();
    *lock(&ENGINE_STOP) = None;
    let state = lock(&STATUS);
    let enrolled = state.enrolled;
    let refusal = state.refused.then_some(state.code);
    let lan = state.lan;
    drop(state);
    let idle = if enrolled {
        "disconnected"
    } else {
        "need_invite"
    };
    finish(refusal.unwrap_or(idle), enrolled, lan, false);
    if let Some(code) = refusal {
        // The shell reads the reason after the stop and tells the user.
        set_refused(code);
    }
    render(&lock(&STATUS))
}

fn import_blocking(bytes: &[u8], root: &Path) -> Result<(), &'static str> {
    set_code("enroll_read");
    let package = InvitePackage::parse(bytes)?;
    set_code("enroll_prepare");
    if !root.is_absolute() {
        return Err("enroll_local_storage");
    }
    let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o700));
    let bundle = root.join("bundle");
    let identity = root.join("identity");
    fs::create_dir_all(&bundle).map_err(|_| "enroll_local_storage")?;
    let _ = fs::set_permissions(&bundle, fs::Permissions::from_mode(0o700));
    for index in 0..4 {
        let path = bundle.join(InvitePackage::member_name(index));
        write_bytes(&path, &package.public_files()[index]).map_err(|_| "enroll_local_storage")?;
    }
    let mut token = Zeroizing::new(package.invitation_token().to_owned());
    let prepare_args = PrepareArgs {
        device_id: package.device_id().to_string(),
        identity_dir: identity.clone(),
        device_ca: bundle.join("device-ca.pem"),
    };
    if let Err(error) = device_identity::prepare_keystore(&prepare_args) {
        diagnostic("enroll_prepare_failed");
        token.zeroize();
        return Err(enroll_class(&error));
    }
    if crate::device_bundle::pin_profile(&bundle, &identity).is_err() {
        diagnostic("enroll_pin_failed");
        token.zeroize();
        return Err("enroll_local_storage");
    }
    set_code("enroll_redeem");
    let redeemed = device_enrollment::redeem_token(&identity, &bundle, token.as_str());
    let outcome = match block_on(redeemed) {
        Ok(()) => Ok(()),
        Err(error) => {
            diagnostic("enroll_redeem_failed");
            Err(enroll_class(&error))
        }
    };
    token.zeroize();
    outcome
}

mod authorization;
mod certificate;
pub use certificate::prepare_tunnel;
mod relay;
use relay::AndroidRelay;
mod runtime;
use runtime::*;

fn read_lan(root: &Path) -> bool {
    match fs::read(root.join("lan")) {
        Ok(bytes) => !bytes.starts_with(b"block"),
        Err(_) => true,
    }
}

fn write_lan(root: &Path, allow: bool) -> io::Result<()> {
    let path = root.join("lan");
    let _ = fs::remove_file(&path);
    let bytes: &[u8] = if allow { b"allow\n" } else { b"block\n" };
    write_bytes(&path, bytes)
}

fn write_bytes(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if path.is_file() {
        if fs::read(path).ok().as_deref() == Some(bytes) {
            return Ok(());
        }
        fs::remove_file(path)?;
    }
    aegis_core::secret_file::write_private_new(path, bytes)
}

fn stamp(path: &Path) -> Option<[u8; 32]> {
    let bytes = fs::read(path).ok()?;
    Some(Sha256::digest(&bytes).into())
}

fn set_code(code: &'static str) {
    lock(&STATUS).code = code;
}

fn set_refused(code: &'static str) {
    let mut state = lock(&STATUS);
    state.code = code;
    state.refused = true;
}

fn set_renew(renew: &'static str) {
    lock(&STATUS).renew = renew;
}

fn set_running(running: bool) {
    lock(&STATUS).running = running;
}

fn finish(code: &'static str, enrolled: bool, lan: bool, running: bool) -> String {
    let mut state = lock(&STATUS);
    state.code = code;
    state.enrolled = enrolled;
    state.lan = lan;
    state.running = running;
    state.refused = false;
    if !running {
        state.actual = "";
        *lock(&UP_SINCE) = None;
        RTT_MS.store(RTT_ABSENT, Ordering::Relaxed);
    }
    render(&state)
}

fn render(state: &State) -> String {
    let (down_bps, up_bps) = sample_rates();
    let up_ms = lock(&UP_SINCE)
        .map(|start| start.elapsed().as_millis() as u64)
        .unwrap_or(0);
    let relay = lock(&RELAY).clone();
    let rtt_raw = RTT_MS.load(Ordering::Relaxed);
    let rtt_ms = if state.running && rtt_raw != RTT_ABSENT {
        Some(rtt_raw)
    } else {
        None
    };
    crate::android_screen::render(&crate::android_screen::Snapshot {
        code: state.code,
        enrolled: state.enrolled,
        lan: state.lan,
        running: state.running,
        refused: state.refused || certificate::server_refusal().is_some(),
        renew: certificate::renew_label(state.renew),
        relay: &relay,
        transport: state.transport,
        actual: state.actual,
        language: state.language,
        autostart: state.autostart,
        up_ms,
        down_bps,
        up_bps,
        rtt_ms,
    })
}

fn probe_loop(settings: RelaySettings, stop: Arc<AtomicBool>, generation: u64) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            diagnostic(&format!("rtt {error}"));
            return;
        }
    };
    runtime.block_on(crate::relay::watch_outer_ping(
        &settings,
        &stop,
        |elapsed| note_sample(elapsed, generation),
        |kind| diagnostic(&format!("rtt {kind}")),
    ));
}

fn note_sample(elapsed: Duration, generation: u64) {
    if GENERATION.load(Ordering::Acquire) != generation {
        return;
    }
    let ms = u64::try_from(elapsed.as_millis())
        .unwrap_or(RTT_ABSENT - 1)
        .min(RTT_ABSENT - 1);
    let state = lock(&STATUS);
    if !state.running || GENERATION.load(Ordering::Acquire) != generation {
        return;
    }
    RTT_MS.store(ms, Ordering::Relaxed);
}

/// Called only after the relay's authenticated ACK. Nothing else may make the
/// status say "connected".
fn confirm_connected() {
    let mut state = lock(&STATUS);
    if state.running {
        state.code = "connected";
    }
}

pub fn set_transport(root: &Path, pref: &str) -> bool {
    let pref = crate::android_screen::transport_pref(pref);
    let _ = write_pref(root, "transport", pref);
    let mut state = lock(&STATUS);
    state.transport = pref;
    state.running
}

pub fn set_autostart(root: &Path, enabled: bool) -> String {
    let _ = write_pref(root, "autostart", if enabled { "on" } else { "off" });
    lock(&STATUS).autostart = enabled;
    status(root)
}

pub fn set_language(root: &Path, language: &str) -> String {
    let language = crate::android_screen::language_pref(language);
    let _ = write_pref(root, "language", language);
    lock(&STATUS).language = language;
    status(root)
}

pub fn delete_device(root: &Path) -> String {
    crate::android_import::remove_device(
        root,
        || {
            let _ = stop();
        },
        |key_deleted| {
            certificate::invalidate();
            if !key_deleted {
                diagnostic("keystore_delete_failed");
            }
            lock(&RELAY).clear();
            *lock(&UP_SINCE) = None;
            diagnostic("device_removed");
            finish("need_invite", false, read_lan(root), false)
        },
    )
}

pub fn diagnostics(root: &Path) -> String {
    let current = crate::android_screen::redact(&status(root));
    let mut lines = vec![current];
    lines.extend(lock(&LOG).iter().cloned());
    lines.join("\n")
}

fn ensure_idle_renew(root: &Path) {
    static START: Once = Once::new();
    let path = root.to_path_buf();
    START.call_once(|| {
        let _ = thread::Builder::new()
            .name("aegis-android-renew-idle".into())
            .spawn(move || loop {
                thread::sleep(Duration::from_secs(30));
                if !renewal_can_help(lock(&STATUS).code) {
                    continue;
                }
                if !identity_present(&path) {
                    continue;
                }
                let renew = renew_if_due(&path);
                set_renew(renew);
                if renew == "updated" {
                    if let Some(engine) = lock(&ENGINE_STOP).clone() {
                        engine.store(true, Ordering::Release);
                    }
                }
            });
    });
}

/// A refused, expired or unanswered certificate is not renewed in the
/// background: the first two need a new invitation, and the session renews by
/// itself once the relay answers again.
fn renewal_can_help(code: &str) -> bool {
    code != crate::android_connection_guard::UNCONFIRMED
        && crate::device_certificate_status::DeviceRefusal::from_code(code).is_none()
}

fn apply_transport(
    settings: &aegis_core::RelaySettings,
    pref: &str,
) -> Result<&'static str, &'static str> {
    let keystore = settings.inner_tls.as_ref().is_some_and(|tls| {
        tls.cert
            .parent()
            .is_some_and(aegis_client::device_key_ops::marker_in)
    });
    let actual = crate::android_screen::session_transport(
        pref,
        keystore,
        aegis_client::device_key_ops::installed(),
    );
    let actual = match actual {
        Ok(actual) => actual,
        Err(error) => {
            ENROLLED_QUIC.store(false, Ordering::Release);
            return Err(error);
        }
    };
    // Priorities stay on the inner-TLS contract (gRPC stream, and datagram
    // only when the profile enabled UDP). The channel flag selects QUIC.
    ENROLLED_QUIC.store(actual == "quic", Ordering::Release);
    Ok(actual)
}

fn relay_label(root: &Path) -> String {
    let Ok(bytes) = fs::read(root.join("bundle").join("bundle.json")) else {
        return String::new();
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return String::new();
    };
    let name = value
        .get("outer_server_name")
        .and_then(|item| item.as_str())
        .unwrap_or("");
    crate::android_screen::public_name(name)
}

fn read_transport(root: &Path) -> &'static str {
    crate::android_screen::transport_pref(&read_text(root, "transport"))
}

fn read_language(root: &Path) -> &'static str {
    crate::android_screen::language_pref(&read_text(root, "language"))
}

fn read_autostart(root: &Path) -> bool {
    crate::android_screen::autostart_pref(&read_text(root, "autostart"))
}

fn read_text(root: &Path, name: &str) -> String {
    fs::read_to_string(root.join(name)).unwrap_or_default()
}

fn write_pref(root: &Path, name: &str, value: &str) -> io::Result<()> {
    let mut text = value.to_string();
    text.push('\n');
    write_bytes(&root.join(name), text.as_bytes())
}

fn sample_rates() -> (u64, u64) {
    let mut rate = lock(&RATE);
    let down = DOWN_BYTES.load(Ordering::Relaxed);
    let up = UP_BYTES.load(Ordering::Relaxed);
    let now = Instant::now();
    if let Some(at) = rate.at {
        let elapsed = now.duration_since(at).as_secs_f64();
        if elapsed >= 1.0 {
            rate.down_bps = ((down.saturating_sub(rate.down)) as f64 / elapsed) as u64;
            rate.up_bps = ((up.saturating_sub(rate.up)) as f64 / elapsed) as u64;
            rate.down = down;
            rate.up = up;
            rate.at = Some(now);
        }
    } else {
        rate.down = down;
        rate.up = up;
        rate.at = Some(now);
    }
    (rate.down_bps, rate.up_bps)
}

fn record(line: &str) {
    let mut log = lock(&LOG);
    if log.len() == 80 {
        log.pop_front();
    }
    let mut text = line.replace('\n', " ");
    if text.len() > 180 {
        text.truncate(180);
    }
    log.push_back(text);
}
