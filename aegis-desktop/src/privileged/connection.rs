use crate::{
    connection::{Check, Refusal, Report, ResultRow, Status},
    Result,
};

#[cfg(target_os = "linux")]
fn request<T: serde::de::DeserializeOwned>(command: u8) -> Result<T> {
    use std::{
        io::{Read, Write},
        os::{
            fd::AsRawFd,
            linux::net::SocketAddrExt,
            unix::net::{SocketAddr, UnixStream},
        },
        time::Duration,
    };
    let addr = SocketAddr::from_abstract_name(b"frivane.connection.v1")?;
    let mut stream = UnixStream::connect_addr(&addr)?;
    let mut peer = libc::ucred {
        uid: 0,
        gid: 0,
        pid: 0,
    };
    let mut len = std::mem::size_of_val(&peer) as libc::socklen_t;
    // SAFETY: stream is live and both output buffers have the requested size.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut peer as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 || peer.pid <= 0 {
        return Err("connection peer unavailable".into());
    }
    let pid = super::process::run_bounded(
        "/usr/bin/systemctl",
        &["show", "aegis-client.service", "-p", "MainPID", "--value"],
        2,
    )?;
    if pid.trim().parse::<i32>()? != peer.pid {
        return Err("connection peer mismatch".into());
    }
    stream.set_read_timeout(Some(Duration::from_secs(if command == b'D' {
        30
    } else {
        2
    })))?;
    stream.set_write_timeout(Some(Duration::from_secs(1)))?;
    stream.write_all(&[command])?;
    Ok(serde_json::from_reader(stream.take(32768))?)
}

#[cfg(not(target_os = "linux"))]
fn request<T>(_: u8) -> Result<T> {
    Err("service unavailable".into())
}

pub(super) fn status() -> Result<Status> {
    let snapshot: Status = request(b'S')?;
    if !snapshot.valid_feed() {
        return Err("invalid connection feed".into());
    }
    Ok(snapshot)
}
pub(super) fn diagnose() -> Report {
    request(b'D').unwrap_or_else(|_| Report {
        diagnostics_v1: vec![ResultRow {
            check: Check::Service,
            transport: None,
            refusal_site: Some(Refusal::ServiceUnavailable),
        }],
        server_ipv6: None,
    })
}

pub(super) fn watch() -> Result<()> {
    use std::io::Write;
    // Bound each authorization and exit as soon as the UI drops its pipe.
    for _ in 0..300 {
        let snapshot = status()?;
        if writeln!(
            std::io::stdout().lock(),
            "{}",
            serde_json::to_string(&snapshot)?
        )
        .is_err()
        {
            break;
        }
        if !snapshot.feed_enabled {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    Ok(())
}
