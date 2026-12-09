// B-06 macOS LAN gateway: the root helper (`dev.aegis.macos.Gateway`), a
// launchd daemon the host registers with SMAppService. Its logic is in the
// library (`gateway_helper`, `gateway_service`, `gateway_sys`). Two
// read-only prototype commands (`--render`, `--verify-readback`,
// `gateway_proto`) print or check anchor text without root.
#[cfg(target_os = "macos")]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if let Some(command) = aegis_network_extension::gateway_proto::parse(&args) {
        std::process::exit(match command {
            Ok(command) => aegis_network_extension::gateway_proto::run(command),
            Err(code) => {
                eprintln!("{code}");
                2
            }
        });
    }
    if !args.is_empty() {
        eprintln!(
            "usage: aegis-gateway-helper (launchd) | --render ... | --verify-readback DIR ..."
        );
        std::process::exit(2);
    }
    std::process::exit(aegis_network_extension::gateway_service::run_helper());
}
#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("the Frivane gateway helper requires macOS");
    std::process::exit(2);
}
