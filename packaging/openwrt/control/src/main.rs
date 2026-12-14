//! Локальная настройка и защита операций apk. Секреты не принимаются в argv.
use std::ffi::OsStr;
use std::process::Command;
use std::time::Duration;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
mod commands;
mod config;
mod egress;
mod enroll;
#[path = "../../../../aegis-desktop/src/invitation.rs"]
mod invitation;
mod job;
mod manager;
mod package;
mod protection;
mod rpc;
mod runtime;
#[path = "../../../../aegis-desktop/src/secure.rs"]
mod secure;
#[cfg(test)]
mod tests;

const CLIENT: &str = "/usr/sbin/aegis-client";
const GATEWAY: &str = "/usr/sbin/aegis-openwrt-gateway";
const ROOT: &str = "/etc/aegis";
const SELF: &str = "/usr/sbin/aegis-openwrt-control";

fn quiet(program: &str, args: &[&str]) -> Result<()> {
    let mut command = Command::new(program);
    command.args(args);
    commands::execute(command, Duration::from_secs(60), 1_048_576)?;
    Ok(())
}

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if matches!(args.as_slice(), [arg] if arg == "--version") {
        println!("aegis-openwrt-control {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    // SAFETY: чтение текущего идентификатора пользователя без побочных эффектов.
    if unsafe { libc::geteuid() } != 0 {
        return Err(
            "This command requires root on the router.\nЭта команда требует root на роутере."
                .into(),
        );
    }
    match args.as_slice() {
        [arg] if arg == "invite" => enroll::run(false),
        [arg] if arg == "resume" => enroll::run(true),
        [arg] if arg == "enable" => protection::enable(),
        [arg, flag] if arg == "disable" && flag == "--allow-direct" => protection::disable(),
        [arg] if arg == "disable" => Err(concat!(
            "Turning off lets home devices reach the internet directly, bypassing the tunnel. ",
            "Confirm: aegis-openwrt-control disable --allow-direct.\n",
            "Выключение открывает домашним устройствам прямой выход мимо туннеля. ",
            "Подтвердите: aegis-openwrt-control disable --allow-direct."
        )
        .into()),
        [arg, method] if arg == "rpc" && method == "list" => rpc::list(),
        [arg, call, method] if arg == "rpc" && call == "call" => rpc::call(method),
        [arg, name] if arg == "job" => job::run(name),
        [arg] if arg == "opkg-guard" => package::guard(OsStr::new("prerm")),
        [arg] if arg == "fw4-recover" => protection::recover(),
        [arg] if arg == "runtime-prepare" => runtime::prepare(),
        [arg, phase] if arg == "apk-guard" => package::guard(phase),
        [arg, path] if arg == "upgrade" => package::upgrade(path, false),
        [arg, flag, path] if arg == "upgrade" && flag == "--allow-untrusted" => {
            package::upgrade(path, true)
        }
        _ => Err("Commands: invite, resume, enable, disable --allow-direct, upgrade /path/to/package. The invitation is entered through stdin only.\nКоманды: invite, resume, enable, disable --allow-direct, upgrade /путь/к/пакету. Приглашение вводится только через stdin.".into()),
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(78);
    }
}
