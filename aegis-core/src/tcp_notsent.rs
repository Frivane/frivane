//! A carrier connection carries every flow of a device. When one flow
//! downloads in bulk, the kernel send buffer of the carrier socket fills
//! with its data (128–160 KiB on the Windows stand), and the response
//! headers of every new flow wait behind it: 1–1.5 s instead of 10–40 ms.
//! `TCP_NOTSENT_LOWAT` keeps at most this much data unsent in the socket;
//! the rest stays in the HTTP/2 layer, which interleaves new streams' frames
//! with the bulk ones. Data already sent and awaiting its ACK is not
//! limited, so the throughput of the path is kept.
use std::io;

/// Most unsent bytes a carrier socket keeps in the kernel.
pub const CARRIER_NOTSENT_LOWAT: u32 = 16 * 1024;

#[cfg(any(target_os = "linux", target_os = "android"))]
const OPTION: Option<libc::c_int> = Some(libc::TCP_NOTSENT_LOWAT);
/// `<netinet/tcp.h>`: `#define TCP_NOTSENT_LOWAT 0x201`.
#[cfg(any(target_os = "macos", target_os = "ios"))]
const OPTION: Option<libc::c_int> = Some(0x201);
#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    ))
))]
const OPTION: Option<libc::c_int> = None;

/// Limit the unsent data of a carrier socket to [`CARRIER_NOTSENT_LOWAT`].
/// Systems without the option (Windows among them) keep their default.
#[cfg(unix)]
pub fn limit_carrier_unsent<S: std::os::fd::AsRawFd>(socket: &S) -> io::Result<()> {
    let Some(option) = OPTION else {
        return Ok(());
    };
    let value = CARRIER_NOTSENT_LOWAT as libc::c_int;
    // SAFETY: a live socket and a c_int option value of the documented size.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            option,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Windows has no `TCP_NOTSENT_LOWAT`.
#[cfg(windows)]
pub fn limit_carrier_unsent<S>(_socket: &S) -> io::Result<()> {
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    #[tokio::test]
    async fn a_carrier_socket_keeps_at_most_the_limit_unsent() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = tokio::spawn(async move { listener.accept().await.unwrap() });
        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        super::limit_carrier_unsent(&stream).unwrap();
        if let Some(option) = super::OPTION {
            use std::os::fd::AsRawFd;
            let mut value: libc::c_int = 0;
            let mut size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: a live socket and a c_int buffer of the given size.
            let result = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    option,
                    (&mut value as *mut libc::c_int).cast(),
                    &mut size,
                )
            };
            assert_eq!(result, 0);
            assert_eq!(value as u32, super::CARRIER_NOTSENT_LOWAT);
        }
        accepted.await.unwrap();
    }
}
