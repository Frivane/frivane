//! Network readiness for the disposable emulator, before an invitation is used.
use std::{io, net::TcpStream, time::Duration};

pub(super) fn wait() -> io::Result<()> {
    let authority = "10.0.2.2:24445".parse().expect("fixed fixture authority");
    let mut last = None;
    for attempt in 1..=30 {
        match TcpStream::connect_timeout(&authority, Duration::from_secs(2)) {
            Ok(stream) => {
                drop(stream);
                println!("ANDROID_NETWORK_READY attempt={attempt}");
                return Ok(());
            }
            Err(error) => {
                println!(
                    "ANDROID_NETWORK_WAIT kind={:?} errno={:?}",
                    error.kind(),
                    error.raw_os_error()
                );
                last = Some(error);
            }
        }
        if attempt != 30 {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    Err(last.expect("at least one bounded network attempt"))
}
