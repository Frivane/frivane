//! Disposable QEMU user-network QA. No client configuration, device identity,
//! firewall mutation, public endpoint, or production credential is used.
use std::{io, net::SocketAddr};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{timeout, Duration},
};

const PAYLOAD: &[u8] = &[0x5a; 131072];

async fn serve(address: SocketAddr) -> io::Result<()> {
    if !address.ip().is_loopback() {
        return Err(io::Error::other("QA server requires host loopback"));
    }
    let listener = TcpListener::bind(address).await?;
    println!("NAT_PROBE_LISTENING");
    let (mut stream, _) = listener.accept().await?;
    let mut bytes = vec![0; PAYLOAD.len()];
    stream.read_exact(&mut bytes).await?;
    if bytes != PAYLOAD {
        return Err(io::Error::other("QA payload differs"));
    }
    stream.write_all(PAYLOAD).await?;
    stream.shutdown().await?;
    println!("NAT_PROBE_HOST_PASS");
    Ok(())
}

async fn guest(address: SocketAddr) -> io::Result<()> {
    let vm = aegis_vm_detect::detect();
    println!("{}", serde_json::to_string(&vm)?);
    if vm.hypervisor.as_deref() != Some("QEMU/KVM") || vm.tunnel_mtu != 1280 {
        return Err(io::Error::other("QEMU guest facts absent"));
    }
    if !vm.facts.adapters.iter().any(|adapter| {
        adapter.default_route
            && adapter
                .gateway
                .is_some_and(|gateway| gateway.octets() == [10, 0, 2, 2])
            && adapter.ipv4.iter().any(|ip| ip.octets()[..3] == [10, 0, 2])
    }) {
        return Err(io::Error::other("QEMU user NAT DHCP/route absent"));
    }
    let mut stream = aegis_client::vm_runtime::tcp::connect_for(&vm, address).await?;
    check_mss(&stream)?;
    stream.write_all(PAYLOAD).await?;
    let mut bytes = vec![0; PAYLOAD.len()];
    stream.read_exact(&mut bytes).await?;
    if bytes != PAYLOAD {
        return Err(io::Error::other("NAT response differs"));
    }
    println!("NAT_PROBE_GUEST_PASS bytes_each_direction={}", bytes.len());
    Ok(())
}

#[cfg(target_os = "linux")]
fn check_mss(stream: &TcpStream) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let mut mss: libc::c_int = 0;
    let mut len = std::mem::size_of_val(&mss) as libc::socklen_t;
    // SAFETY: live descriptor and initialized integer output with exact size.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_MAXSEG,
            (&mut mss as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if !(1..=aegis_client::vm_runtime::tcp::GUEST_MSS).contains(&mss) {
        return Err(io::Error::other("guest TCP MSS cap absent"));
    }
    println!("NAT_PROBE_MSS={mss}");
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn check_mss(_: &TcpStream) -> io::Result<()> {
    Err(io::Error::other("Linux QA only"))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    let address: SocketAddr = args
        .get(2)
        .ok_or("expected serve|guest and address")?
        .parse()?;
    timeout(Duration::from_secs(90), async {
        match args.get(1).map(String::as_str) {
            Some("serve") => serve(address).await,
            Some("guest") => guest(address).await,
            _ => Err(io::Error::other("expected serve|guest and address")),
        }
    })
    .await??;
    Ok(())
}
