//! One event that the engine's side of every relay bridge sets when the
//! relay leaves data, room or an end for the packet engine, and that a UDP
//! reply sets when it is queued for the engine.
//!
//! The Windows packet engine waits on the aegis-tun receive event between
//! passes. Without this a bridge that the relay filled did not end that
//! wait, and Windows stretches the engine's 1 ms wait to a timer tick
//! (15.6 ms) or longer while a pass moves at most one 32 KiB socket buffer
//! per flow: a download through the tunnel stopped near 2 MB/s.
use std::{net::TcpStream, os::windows::io::AsRawSocket, sync::OnceLock};
use windows_sys::Win32::{
    Foundation::{FALSE, HANDLE},
    Networking::WinSock::{WSAEventSelect, FD_CLOSE, FD_READ, FD_WRITE, SOCKET_ERROR},
    System::Threading::{CreateEventW, SetEvent},
};

/// Process-wide auto-reset event, created once and never closed. Kept as
/// an integer: a raw handle is neither `Send` nor `Sync`.
static EVENT: OnceLock<usize> = OnceLock::new();

/// The event, or `None` when Windows refused to create one; the engine
/// then waits as before.
pub fn event() -> Option<HANDLE> {
    let handle = *EVENT.get_or_init(|| {
        // SAFETY: no security attributes, auto-reset, not signalled, no name.
        unsafe { CreateEventW(std::ptr::null(), FALSE, FALSE, std::ptr::null()) as usize }
    });
    (handle != 0).then_some(handle as HANDLE)
}

/// Make `bridge` set the event when it becomes readable, writable again
/// or closed. The socket stays non-blocking; closing it ends the link.
/// A refusal leaves the bridge as it was: it is then served on the
/// engine's timer, as every bridge was before.
pub fn watch(bridge: &TcpStream) {
    let Some(event) = event() else {
        return;
    };
    // SAFETY: a live socket and a live event handle of this process.
    let result = unsafe {
        WSAEventSelect(
            bridge.as_raw_socket() as usize,
            event as isize,
            (FD_READ | FD_WRITE | FD_CLOSE) as i32,
        )
    };
    if result == SOCKET_ERROR {
        tracing::debug!(
            error = %std::io::Error::last_os_error(),
            event_code = "windows_bridge_wake_refused",
            "serving a relay bridge on the engine timer"
        );
    }
}

/// A UDP reply (DNS, QUIC, voice) was queued for the engine: end its wait.
/// Without this each reply waited for the engine's next timer tick.
pub fn signal() {
    if let Some(event) = event() {
        // SAFETY: a live event handle of this process.
        unsafe { SetEvent(event) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use windows_sys::Win32::{Foundation::WAIT_OBJECT_0, System::Threading::WaitForSingleObject};

    // One test: every case shares the process-wide auto-reset event.
    #[test]
    fn a_relay_byte_in_a_watched_bridge_and_a_queued_udp_reply_set_the_event() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut relay = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (bridge, _) = listener.accept().unwrap();
        bridge.set_nonblocking(true).unwrap();
        watch(&bridge);
        let event = event().unwrap();
        // Writable at once: drain that first signal.
        unsafe { WaitForSingleObject(event, 1000) };
        relay.write_all(b"x").unwrap();
        assert_eq!(unsafe { WaitForSingleObject(event, 2000) }, WAIT_OBJECT_0);
        signal();
        assert_eq!(unsafe { WaitForSingleObject(event, 0) }, WAIT_OBJECT_0);

        // A full bridge does not keep the event set: the engine, which keeps
        // the event in its wait while a flow waits for room (bridge_full),
        // retries the refused write once per wake and does not spin. Room
        // made by the relay then ends the wait.
        let mut sink = vec![0u8; 1 << 16];
        let chunk = vec![0x5a; 1 << 16];
        let mut wrote = 0usize;
        let mut writer = &bridge;
        loop {
            match writer.write(&chunk) {
                Ok(n) => wrote += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("bridge write: {e}"),
            }
            assert!(wrote < 1 << 30, "the bridge never filled");
        }
        while unsafe { WaitForSingleObject(event, 0) } == WAIT_OBJECT_0 {}
        let started = std::time::Instant::now();
        // A wake after which the refused write still finds no room is idle.
        let mut idle_wakes = 0u32;
        while started.elapsed() < std::time::Duration::from_secs(1) {
            let woke = unsafe { WaitForSingleObject(event, 50) } == WAIT_OBJECT_0;
            match writer.write(&chunk) {
                Ok(n) => wrote += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    idle_wakes += u32::from(woke);
                }
                Err(e) => panic!("bridge write: {e}"),
            }
        }
        assert!(
            idle_wakes <= 2,
            "a full bridge woke the engine idly {idle_wakes} times in one second"
        );
        relay.set_nonblocking(true).unwrap();
        let mut drained = 0usize;
        while drained < wrote {
            match relay.read(&mut sink) {
                Ok(0) => break,
                Ok(n) => drained += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("relay read: {e}"),
            }
        }
        assert!(drained > 0, "the relay made no room");
        assert_eq!(
            unsafe { WaitForSingleObject(event, 2000) },
            WAIT_OBJECT_0,
            "room made by the relay ends the wait"
        );
    }
}
