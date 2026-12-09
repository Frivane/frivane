//! Explicit fleet file operations of the signed host. No data goes on argv.
use aegis_network_extension::{
    identity_import::authorization::IdentityChange, own_fleet::exchange, provider_xpc,
};
use std::{io::Read, os::unix::fs::OpenOptionsExt, path::Path};

pub(crate) fn read(path: &Path) -> Result<Vec<u8>, &'static str> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "fleet_file_refused")?;
    let meta = file.metadata().map_err(|_| "fleet_file_refused")?;
    if !meta.is_file() || meta.len() > exchange::MAX_REQUEST as u64 {
        return Err("fleet_file_refused");
    }
    let mut bytes = Vec::new();
    file.take(exchange::MAX_REQUEST as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "fleet_file_refused")?;
    if bytes.len() > exchange::MAX_REQUEST {
        return Err("fleet_file_refused");
    }
    Ok(bytes)
}

fn payload(args: &[String]) -> Result<Vec<u8>, &'static str> {
    let input = |index| {
        args.get(index)
            .ok_or("fleet_usage")
            .and_then(|path| read(Path::new(path)))
    };
    match args.get(1).map(String::as_str) {
        Some("--fleet-request") if args.len() == 3 => input(2),
        Some("--fleet-update" | "--fleet-envelope") if args.len() == 3 => exchange::request(
            if args[1] == "--fleet-envelope" {
                "envelope"
            } else {
                "update"
            },
            None,
            &input(2)?,
        )
        .map_err(|_| "fleet_request_refused"),
        Some("--fleet-install") if args.len() == 4 => {
            let binding =
                serde_json::from_slice(&input(2)?).map_err(|_| "fleet_binding_refused")?;
            exchange::request("install", Some(binding), &input(3)?)
                .map_err(|_| "fleet_request_refused")
        }
        _ => Err("fleet_usage"),
    }
}

pub(super) fn try_run(args: &[String]) {
    if !matches!(
        args.get(1).map(String::as_str),
        Some("--fleet-request" | "--fleet-update" | "--fleet-envelope" | "--fleet-install")
    ) {
        return;
    }
    aegis_network_extension::menu_l10n::set(aegis_network_extension::menu_l10n::system());
    let result = (|| {
        let bytes = payload(args)?;
        let approval = super::authorize_or_exit(None, &IdentityChange::Fleet);
        super::start_xpc_watchdog(None);
        exchange::host(&bytes, |payload| {
            provider_xpc::query_provider_fleet(payload, approval)
        })
    })();
    super::claim_result();
    match result {
        Ok(()) => {
            println!("fleet_result=committed");
            std::process::exit(0);
        }
        Err(code) => {
            eprintln!("{code}");
            std::process::exit(65);
        }
    }
}
