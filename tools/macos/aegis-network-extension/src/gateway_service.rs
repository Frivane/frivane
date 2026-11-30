//! B-06 macOS LAN gateway, step G4: the root helper process
//! (`aegis-gateway-helper`, launchd label `dev.aegis.macos.Gateway`).
//!
//! One thread owns the [`Helper`]; everything else talks to it through a
//! channel:
//!
//! - the Mach service listener (host requests: `status`, `enable`,
//!   `disable`; the latter two carry an administrator's authorization form,
//!   verified here before the request reaches the helper);
//! - a routing socket monitor (interface arrivals and departures, address
//!   and route changes), which wakes the loop at once, so a departing utun
//!   is re-rendered CLOSED within milliseconds (design §5.2 item 4);
//! - the 200 ms tick (lease heartbeat and tamper monitor).
//!
//! The process starts CLOSED-first from its journal (`Helper::start`).
//! Nothing here keeps state of its own.
use crate::gateway_helper::{Helper, HelperState};
use crate::gateway_sys::NativeSystem;
use crate::gateway_wire::{encode_helper_refusal, HelperVerb, HEARTBEAT_PERIOD_MS};
use crate::provider_xpc::{start_helper_listener, HelperRequest};
use std::{
    sync::{
        mpsc::{self, RecvTimeoutError, Sender},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

/// A host waits at most this long for the helper's answer.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// Routing events wake the loop at most this often.
const WAKE_SPACING: Duration = Duration::from_millis(50);

enum Event {
    Request(HelperRequest, Sender<Vec<u8>>),
    Wake,
}

/// `EX_CONFIG`: not started as root.
pub const EXIT_NOT_ROOT: i32 = 78;

fn log_state(helper: &Helper<NativeSystem>, last: &mut (HelperState, &'static str)) {
    let now = (helper.state(), helper.reason());
    if now != *last {
        crate::apple::log_fields("gateway_helper", &[now.0.token(), now.1]);
        *last = now;
    }
}

/// The routing socket monitor: one wake per interface, address or route
/// message (`RTM_IFINFO`, `RTM_NEWADDR`, `RTM_DELADDR`, `RTM_ADD`,
/// `RTM_DELETE`, `RTM_CHANGE`). XNU has no `RTM_IFANNOUNCE`; a utun that
/// goes away withdraws its addresses and routes, which wake the loop, and
/// the tick then finds it absent.
fn route_monitor(wake: Sender<Event>) {
    let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
    if fd < 0 {
        crate::apple::log_code("gateway_route_monitor", "socket_failed");
        return;
    }
    let mut buffer = [0u8; 4096];
    loop {
        let read = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
        if read < 4 {
            if read < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        let kind = i32::from(buffer[3]);
        let relevant = [
            libc::RTM_IFINFO,
            libc::RTM_NEWADDR,
            libc::RTM_DELADDR,
            libc::RTM_ADD,
            libc::RTM_DELETE,
            libc::RTM_CHANGE,
        ]
        .contains(&kind);
        if relevant && wake.send(Event::Wake).is_err() {
            break;
        }
    }
    unsafe { libc::close(fd) };
}

/// Run the helper until launchd stops it. Returns only on a fatal start
/// error.
pub fn run_helper() -> i32 {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("aegis-gateway-helper: must run as root (launchd daemon)");
        return EXIT_NOT_ROOT;
    }
    let (sender, events) = mpsc::channel::<Event>();
    let requests = Mutex::new(sender.clone());
    let listener = start_helper_listener(Arc::new(move |request: HelperRequest, _euid| {
        if request.verb.requires_approval() {
            if let Err(code) = crate::identity_import::authorization::admit_gateway_form(
                request.approval.as_deref(),
            ) {
                crate::apple::log_code("gateway_helper_refused", code);
                return encode_helper_refusal(code);
            }
        }
        let (reply, answer) = mpsc::channel();
        let sent = requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .send(Event::Request(request, reply));
        if sent.is_err() {
            return encode_helper_refusal("helper_stopping");
        }
        answer
            .recv_timeout(REQUEST_TIMEOUT)
            .unwrap_or_else(|_| encode_helper_refusal("helper_busy"))
    }));
    if let Err(code) = listener {
        crate::apple::log_code("gateway_helper_listener", code);
        return 1;
    }
    let wake = sender.clone();
    std::thread::Builder::new()
        .name("aegis-gateway-routes".into())
        .spawn(move || route_monitor(wake))
        .ok();
    drop(sender);

    let mut helper = Helper::new(NativeSystem::new());
    helper.start();
    let mut last = (HelperState::Off, "");
    log_state(&helper, &mut last);
    let period = Duration::from_millis(HEARTBEAT_PERIOD_MS);
    let mut next = Instant::now() + period;
    let mut last_wake = Instant::now();
    loop {
        let timeout = next.saturating_duration_since(Instant::now());
        match events.recv_timeout(timeout) {
            Ok(Event::Request(request, reply)) => {
                let result = match request.verb {
                    HelperVerb::Status => Ok(()),
                    HelperVerb::Enable => helper.enable(
                        request.scope.as_deref().unwrap_or_default(),
                        request.capability.as_deref(),
                    ),
                    HelperVerb::Disable => helper.disable(),
                };
                let bytes = match result {
                    Ok(()) => helper
                        .status()
                        .encode()
                        .unwrap_or_else(encode_helper_refusal),
                    Err(code) => encode_helper_refusal(code),
                };
                let _ = reply.send(bytes);
            }
            Ok(Event::Wake) => {
                if last_wake.elapsed() >= WAKE_SPACING {
                    last_wake = Instant::now();
                    helper.tick();
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                helper.tick();
                next = Instant::now() + period;
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
        log_state(&helper, &mut last);
    }
    0
}
