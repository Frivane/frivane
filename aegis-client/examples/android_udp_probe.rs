//! Disposable emulator probe, built for Android and run under the adb shell UID.
//! The app's VpnService must carry these sockets through the local test relay.
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4, UdpSocket},
    time::Duration,
};

#[path = "android_udp_probe/network_ready.rs"]
mod network_ready;

fn query(name: &str, kind: u16) -> io::Result<Vec<u8>> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(Duration::from_secs(10)))?;
    socket.connect("198.19.255.2:53")?;
    let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&kind.to_be_bytes());
    query.extend_from_slice(&[0, 1]);
    socket.send(&query)?;
    let mut bytes = vec![0; 2048];
    let n = socket.recv(&mut bytes)?;
    bytes.truncate(n);
    if bytes.len() < 12 || bytes[..2] != [0x12, 0x34] || bytes[3] & 15 != 0 {
        return Err(io::Error::other("DNS response refused"));
    }
    Ok(bytes)
}

#[cfg(target_os = "android")]
fn allow_ipv4_fragments(socket: &UdpSocket) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn setsockopt(
            fd: i32,
            level: i32,
            name: i32,
            value: *const std::ffi::c_void,
            len: u32,
        ) -> i32;
    }
    // The disposable probe sends 1300-byte UDP through a 1280-byte TUN.
    // IP_MTU_DISCOVER=IP_PMTUDISC_DONT affects only this probe's socket.
    let mode = 0i32;
    // SAFETY: mode is a live i32, and its exact size is supplied to setsockopt.
    let result = unsafe { setsockopt(socket.as_raw_fd(), 0, 10, (&mode as *const i32).cast(), 4) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn main() -> io::Result<()> {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--enrollment-ready")) {
        return network_ready::wait();
    }
    let dns = query("dns.t91.test", 16)?;
    if dns.len() < 1232 || !dns.ends_with(b"voice-datagram") {
        return Err(io::Error::other("upstream DNS response missing"));
    }
    println!("DNS_TXT_PASS bytes={}", dns.len());
    let answer = query("localhost", 1)?;
    let bytes: [u8; 4] = answer[answer.len() - 4..].try_into().unwrap();
    let ip = Ipv4Addr::from(bytes);
    if ip.octets()[..2] != [198, 18] {
        return Err(io::Error::other("fake-IP mapping missing"));
    }
    let target = SocketAddrV4::new(ip, 28082);
    let first = UdpSocket::bind("0.0.0.0:0")?;
    let second = UdpSocket::bind("0.0.0.0:0")?;
    for socket in [&first, &second] {
        #[cfg(target_os = "android")]
        allow_ipv4_fragments(socket)?;
        socket.set_read_timeout(Some(Duration::from_secs(10)))?;
        socket.connect(target)?;
    }
    for (seq, size) in (0u8..20)
        .map(|seq| (seq, 160))
        .chain([(20, 1300), (21, 160)])
    {
        for (socket, tag) in [(&first, 1), (&second, 2)] {
            let mut payload = vec![tag; size];
            payload[1] = seq;
            socket.send(&payload)?;
            let mut reply = [0; 2048];
            let n = socket.recv(&mut reply)?;
            if reply[..n] != payload {
                return Err(io::Error::other("crossed UDP association or invalid echo"));
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    println!("UDP_ECHO_PASS associations=2 packets=44 large_bytes=1300 voice_after_large=160");
    Ok(())
}
