//! The privileged capture owner (`aegis-client capture-helper serve`).
//!
//! Startup: refuse unless root with `Group=<worker>`, resolve the non-root
//! worker account, admit the systemd runtime directory, create the TUN, apply
//! the route plan (rolling back exactly what applied on failure), publish a
//! random generation, bind the group-only socket and notify systemd.
//!
//! Each connection is judged by kernel peer credentials, a pidfd and the
//! exact worker service cgroup before one exact frame is read. A grant goes
//! to at most one live worker process. On SIGTERM/SIGINT/SIGHUP, or any exit
//! path, the applied routes and the device are removed.

use crate::cli::{parse, HelperCommand, ServeArgs};
use crate::fdpass;
use crate::linux::{self, PidFd};
use crate::peer::peer_credentials;
use crate::policy::{self, GrantLedger, NodeMeta, WorkerIdentity};
use crate::route_plan::{self, Applied, NoPinJournal, PinJournal};
use crate::wire::{Grant, IfName, Message, Refusal, Reply, MAX_MESSAGE_LEN};
use crate::{
    ANCHOR, GENERATION_FILE, GRANT_SOCKET, IP_CANDIDATES, RUNTIME_DIR, TOOL_PATH, WORKER_UNIT,
};
use std::ffi::{CString, OsString};
use std::fs;
use std::io::{self, Write};
use std::mem::{size_of, zeroed};
use std::net::SocketAddrV4;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static STOP: AtomicBool = AtomicBool::new(false);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(1);
const POLL_MILLIS: libc::c_int = 500;

/// Bounded conntrack original-destination lookup supplied by the client
/// binary (the same proc/ctnetlink resolver the legacy root worker used).
pub type OriginLookup = fn(SocketAddrV4) -> Option<SocketAddrV4>;

/// Opens the owner's WAN pin journal (F43), supplied by the client binary.
pub type PinJournalFactory = fn() -> Box<dyn PinJournal>;

#[derive(Clone, Copy, Default)]
pub struct Hooks {
    pub origin_v4: Option<OriginLookup>,
    pub pin_journal: Option<PinJournalFactory>,
}

pub fn run_cli(args: Vec<OsString>, hooks: Hooks) -> ExitCode {
    let HelperCommand::Serve(args) = match parse(&args) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("aegis-capture-helper: {error}");
            return ExitCode::from(2);
        }
    };
    match serve(&args, hooks) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("aegis-capture-helper: {error}");
            ExitCode::FAILURE
        }
    }
}

extern "C" fn request_stop(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() -> Result<(), String> {
    for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        // SAFETY: sigaction is plain data; the handler only stores an atomic.
        unsafe {
            let mut action: libc::sigaction = zeroed();
            action.sa_sigaction = request_stop as extern "C" fn(libc::c_int) as libc::sighandler_t;
            libc::sigemptyset(&raw mut action.sa_mask);
            // No SA_RESTART: poll() returns EINTR and the loop observes STOP.
            action.sa_flags = 0;
            if libc::sigaction(signal, &raw const action, std::ptr::null_mut()) != 0 {
                return Err(format!("signal handler: {}", io::Error::last_os_error()));
            }
        }
    }
    Ok(())
}

fn ip_binary() -> Result<&'static str, String> {
    IP_CANDIDATES
        .into_iter()
        .find(|path| Path::new(path).is_file())
        .ok_or_else(|| "BLOCKED_BY_ROUTE_SETUP: iproute2 `ip` is unavailable".to_owned())
}

fn run_ip(ip: &str, argv: &[String]) -> bool {
    Command::new(ip)
        .args(argv)
        .env_clear()
        .env("PATH", TOOL_PATH)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn default_gateway(ip: &str) -> Option<(String, String)> {
    let output = Command::new(ip)
        .args(["-6", "route", "show", "default"])
        .env_clear()
        .env("PATH", TOOL_PATH)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() || output.stdout.len() > 64 * 1024 {
        return None;
    }
    route_plan::parse_default_gw_dev(&String::from_utf8_lossy(&output.stdout))
}

fn resolve_worker(name: &str) -> Result<WorkerIdentity, String> {
    let account = CString::new(name).map_err(|_| "worker account name refused".to_owned())?;
    let mut buffer = vec![0 as libc::c_char; 16 * 1024];
    // SAFETY: passwd is plain data filled by getpwnam_r from `buffer`.
    let mut entry: libc::passwd = unsafe { zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every pointer is valid for the call and `buffer` outlives `entry` use.
    let status = unsafe {
        libc::getpwnam_r(
            account.as_ptr(),
            &raw mut entry,
            buffer.as_mut_ptr(),
            buffer.len(),
            &raw mut result,
        )
    };
    if status != 0 || result.is_null() {
        return Err(format!("worker account '{name}' is unavailable"));
    }
    let worker = WorkerIdentity {
        uid: entry.pw_uid,
        gid: entry.pw_gid,
    };
    policy::admit_worker_identity(&worker)
        .map_err(|_| format!("worker account '{name}' must be a non-root account and group"))?;
    Ok(worker)
}

/// Routes and device removed on every exit path, including unwinding.
struct Capture {
    ip: &'static str,
    applied: Applied,
    journal: Box<dyn PinJournal>,
}

impl Drop for Capture {
    fn drop(&mut self) {
        let ip = self.ip;
        route_plan::stop(&self.applied, self.journal.as_mut(), |argv| {
            run_ip(ip, argv)
        });
        eprintln!(
            "aegis-capture-helper: capture removed ({} applied routes, device {})",
            self.applied.undo.len(),
            self.applied.ifname.as_str()
        );
    }
}

fn publish_generation(generation: u64) -> Result<(), String> {
    let temporary = format!("{GENERATION_FILE}.tmp");
    let _ = fs::remove_file(&temporary);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)
        .map_err(|error| format!("generation publication: {error}"))?;
    file.set_permissions(fs::Permissions::from_mode(0o640))
        .and_then(|()| file.write_all(policy::render_generation(generation).as_bytes()))
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("generation publication: {error}"))?;
    drop(file);
    fs::rename(&temporary, GENERATION_FILE)
        .map_err(|error| format!("generation publication: {error}"))
}

fn bind_listener(worker: &WorkerIdentity) -> Result<OwnedFd, String> {
    match fs::symlink_metadata(GRANT_SOCKET) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Ok(metadata) if NodeMeta::from_metadata(&metadata).kind == policy::NodeKind::Socket => {
            fs::remove_file(GRANT_SOCKET)
                .map_err(|error| format!("stale grant socket: {error}"))?;
        }
        _ => return Err("grant socket path is occupied by a non-socket".to_owned()),
    }
    // SAFETY: socket() returns a new descriptor or -1.
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(format!("grant socket: {}", io::Error::last_os_error()));
    }
    // SAFETY: raw is a fresh descriptor.
    let listener = unsafe { OwnedFd::from_raw_fd(raw) };
    let (address, length) = unix_address(GRANT_SOCKET.as_bytes(), false)?;
    // SAFETY: address is a valid sockaddr_un of `length` bytes.
    let bound = unsafe {
        let previous = libc::umask(0o117);
        let bound = libc::bind(listener.as_raw_fd(), (&raw const address).cast(), length);
        libc::umask(previous);
        bound
    };
    if bound != 0 {
        return Err(format!("grant socket bind: {}", io::Error::last_os_error()));
    }
    fs::set_permissions(GRANT_SOCKET, fs::Permissions::from_mode(0o660))
        .map_err(|error| format!("grant socket mode: {error}"))?;
    let leaf = fs::symlink_metadata(GRANT_SOCKET).map_err(|error| error.to_string())?;
    policy::admit_grant_socket(&NodeMeta::from_metadata(&leaf), worker.gid)
        .map_err(|error| error.to_string())?;
    // SAFETY: listener is a bound socket.
    if unsafe { libc::listen(listener.as_raw_fd(), 8) } != 0 {
        return Err(format!(
            "grant socket listen: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(listener)
}

fn unix_address(
    path: &[u8],
    abstract_name: bool,
) -> Result<(libc::sockaddr_un, libc::socklen_t), String> {
    // SAFETY: sockaddr_un is plain data.
    let mut address: libc::sockaddr_un = unsafe { zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if path.is_empty() || path.len() >= address.sun_path.len() {
        return Err("UNIX socket path exceeds the kernel limit".to_owned());
    }
    for (target, source) in address.sun_path.iter_mut().zip(path) {
        *target = *source as libc::c_char;
    }
    if abstract_name {
        address.sun_path[0] = 0;
    }
    let tail = usize::from(!abstract_name);
    let length = size_of::<libc::sa_family_t>() + path.len() + tail;
    Ok((address, length as libc::socklen_t))
}

/// `sd_notify(READY=1)` without libsystemd; absent NOTIFY_SOCKET is a no-op.
fn notify_ready() {
    let Some(target) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let target = target.as_encoded_bytes().to_vec();
    let abstract_name = target.first() == Some(&b'@');
    if !(abstract_name || target.first() == Some(&b'/')) {
        return;
    }
    let Ok((address, length)) = unix_address(&target, abstract_name) else {
        return;
    };
    // SAFETY: a new datagram socket; closed by OwnedFd.
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return;
    }
    // SAFETY: raw is a fresh descriptor.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let message = b"READY=1\nSTATUS=AEGIS capture owned\n";
    // SAFETY: the buffer and address are valid for the call.
    unsafe {
        libc::sendto(
            socket.as_raw_fd(),
            message.as_ptr().cast(),
            message.len(),
            libc::MSG_NOSIGNAL,
            (&raw const address).cast(),
            length,
        );
    }
}

fn set_timeouts(socket: BorrowedFd<'_>) -> io::Result<()> {
    let timeout = libc::timeval {
        tv_sec: CONNECTION_TIMEOUT.as_secs() as libc::time_t,
        tv_usec: 0,
    };
    for option in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        // SAFETY: timeout is a valid timeval for the given length.
        if unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&raw const timeout).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn refuse(connection: BorrowedFd<'_>, refusal: Refusal) {
    let _ = fdpass::send(connection, &refusal.encode(), None);
}

struct Owner<'a> {
    worker: WorkerIdentity,
    generation: u64,
    ifname: &'a IfName,
    grant: Vec<u8>,
    tun: BorrowedFd<'a>,
    ledger: GrantLedger<PidFd>,
    hooks: Hooks,
}

impl Owner<'_> {
    fn handle(&mut self, connection: BorrowedFd<'_>) -> Result<&'static str, String> {
        set_timeouts(connection).map_err(|error| error.to_string())?;
        let peer = peer_credentials(connection).map_err(|error| error.to_string())?;
        if policy::admit_worker_peer(&peer, &self.worker).is_err() {
            refuse(connection, Refusal::Identity);
            return Err(format!(
                "peer uid {} gid {} is not the worker",
                peer.uid, peer.gid
            ));
        }
        let Ok(process) = PidFd::open(peer.pid) else {
            refuse(connection, Refusal::Identity);
            return Err("peer process handle unavailable".to_owned());
        };
        let cgroup = linux::read_proc_cgroup(peer.pid).unwrap_or_default();
        if policy::admit_worker_cgroup(&cgroup, WORKER_UNIT).is_err() || !process.alive() {
            refuse(connection, Refusal::Identity);
            return Err(format!("peer is not in {WORKER_UNIT}"));
        }
        let received =
            fdpass::receive(connection, MAX_MESSAGE_LEN + 1).map_err(|error| error.to_string())?;
        let message = match policy::decide_message(
            &received.payload,
            received.truncated,
            received.descriptors.len(),
            self.generation,
            self.ifname,
        ) {
            Ok(message) => message,
            Err(refusal) => {
                refuse(connection, refusal);
                return Err(format!("request refused: {refusal:?}"));
            }
        };
        drop(received);
        match message {
            Message::Request(_) => {
                if let Err(refusal) = self.ledger.admit(process) {
                    refuse(connection, refusal);
                    return Err("a live worker already holds the capture descriptor".to_owned());
                }
                fdpass::send(connection, &self.grant, Some(self.tun))
                    .map_err(|error| error.to_string())?;
                Ok("capture descriptor granted")
            }
            Message::Origin(query) => {
                let Some(lookup) = self.hooks.origin_v4 else {
                    refuse(connection, Refusal::Unavailable);
                    return Err("no original-destination lookup in this binary".to_owned());
                };
                let found = lookup(query.peer);
                fdpass::send(connection, &Reply::encode_origin(found), None)
                    .map_err(|error| error.to_string())?;
                Ok("original destination answered")
            }
        }
    }
}

fn serve(args: &ServeArgs, hooks: Hooks) -> Result<(), String> {
    // SAFETY: plain identity queries.
    if unsafe { libc::geteuid() } != 0 {
        return Err(
            "capture owner requires root (User=root, CapabilityBoundingSet=CAP_NET_ADMIN)"
                .to_owned(),
        );
    }
    // F43: delete a dead owner's recorded WAN pins first, before anything
    // that can fail, so a restart loop still removes them. Only this root
    // owner reaps; the worker never does.
    let mut journal: Box<dyn PinJournal> = match hooks.pin_journal {
        Some(open) => open(),
        None => Box::new(NoPinJournal),
    };
    journal.reap();
    let worker = resolve_worker(&args.worker_user)?;
    // SAFETY: plain identity query.
    if unsafe { libc::getegid() } != worker.gid {
        return Err("capture owner must run with Group= the worker account's group".to_owned());
    }
    let directory = fs::symlink_metadata(RUNTIME_DIR)
        .map_err(|error| format!("runtime directory {RUNTIME_DIR}: {error}"))?;
    policy::admit_runtime_dir(&NodeMeta::from_metadata(&directory), worker.gid)
        .map_err(|error| error.to_string())?;
    install_signal_handlers()?;
    let ip = ip_binary()?;
    let gateway = default_gateway(ip);
    let plan = route_plan::plan_with_mtu(
        &args.ifname,
        ANCHOR,
        gateway
            .as_ref()
            .map(|(via, dev)| (via.as_str(), dev.as_str())),
        &args.excludes,
        aegis_vm_detect::detect().tunnel_mtu,
    )
    .map_err(|error| error.to_string())?;
    let tun = linux::create_tun(&args.ifname)
        .map_err(|error| format!("BLOCKED_BY_TUN_PRIVILEGE: {error}"))?;
    let applied = route_plan::start(&plan, journal.as_mut(), |argv| run_ip(ip, argv))?;
    let capture = Capture {
        ip,
        applied,
        journal,
    };
    let ifindex = linux::interface_index(&args.ifname)
        .map_err(|error| format!("interface index: {error}"))?;
    let generation = linux::random_generation().map_err(|error| format!("generation: {error}"))?;
    let grant = Grant {
        generation,
        ifname: args.ifname.clone(),
        ifindex,
        pinned: plan.pinned.clone(),
    }
    .encode()
    .map_err(|error| error.to_string())?;
    publish_generation(generation)?;
    let listener = bind_listener(&worker)?;
    notify_ready();
    eprintln!(
        "aegis-capture-helper: capture owned on {} (pinned relay excludes: {}, gateway: {})",
        args.ifname.as_str(),
        plan.pinned.len(),
        gateway.is_some()
    );
    let mut owner = Owner {
        worker,
        generation,
        ifname: &args.ifname,
        grant,
        tun: tun.as_fd(),
        ledger: GrantLedger::new(),
        hooks,
    };
    while !STOP.load(Ordering::SeqCst) {
        let mut entry = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        if unsafe { libc::poll(&raw mut entry, 1, POLL_MILLIS) } <= 0 {
            continue;
        }
        // SAFETY: accept4 returns a new descriptor or -1.
        let raw = unsafe {
            libc::accept4(
                listener.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if raw < 0 {
            continue;
        }
        // SAFETY: raw is a fresh connected descriptor.
        let connection = unsafe { OwnedFd::from_raw_fd(raw) };
        match owner.handle(connection.as_fd()) {
            Ok(outcome) => eprintln!("aegis-capture-helper: {outcome}"),
            Err(error) => eprintln!("aegis-capture-helper: refused: {error}"),
        }
    }
    drop(listener);
    let _ = fs::remove_file(GRANT_SOCKET);
    let _ = fs::remove_file(GENERATION_FILE);
    drop(owner);
    drop(capture);
    drop(tun);
    Ok(())
}
