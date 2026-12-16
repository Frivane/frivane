#[cfg(windows)]
#[allow(dead_code)]
#[path = "../../../../../../aegis-core/src/windows_tunnel/aegis_tun.rs"]
mod aegis_tun;
#[cfg(any(windows, test))]
#[allow(dead_code)]
#[path = "../../../../../../aegis-core/src/aegis_tun_ring.rs"]
mod aegis_tun_ring;
mod packet;
#[cfg(windows)]
mod service;

#[cfg(windows)]
fn main() -> std::io::Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("service") => service::dispatch(),
        Some("console") => service::console(),
        _ => Err(std::io::Error::other("Используйте service или console")),
    }
}
#[cfg(not(windows))]
fn main() {
    // Host builds run the packet tests; there is no portable adapter backend.
    let _ = packet::reply(&[]);
    eprintln!("Для колец нужен тестовый гость Windows");
    std::process::exit(2);
}
