mod connect;
mod connection;
mod diagnostics;
mod dialog;
mod disconnect;
mod helper;
mod join;
mod language;
mod local;
mod setup;
mod status;
mod uninstall;
mod welcome;

use aegis_desktop::{action::Action, model::Status, Result};
use std::path::Path;

pub fn error(text: &str) {
    let _ = dialog::show("--error", text);
}

pub fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--help"] || args == ["-h"] || args == ["--no-gui", "--help"] {
        println!("Frivane Linux desktop\n\nUsage: aegis-desktop [--join | --resume]\n       aegis-desktop --no-gui <ACTION>\n\nActions: join [FILE], resume, status, connect, disconnect, reboot, diagnostics FILE, uninstall\n\nWithout options, opens the desktop menu. join without FILE reads its path from stdin.\n--help, -h  Show this help without opening the GUI or contacting the helper.\n--version, -V  Print the version without opening the GUI or contacting the helper.");
        return Ok(());
    }
    if args == ["--version"] || args == ["-V"] || args == ["--no-gui", "--version"] {
        println!("{}", aegis_desktop::version_line());
        return Ok(());
    }
    let _lock = local::lock()?;
    if args.first().is_some_and(|a| a == "--no-gui") {
        return no_gui(&args[1..]);
    }
    if !args.is_empty() && args != ["--resume"] && args != ["--join"] {
        return Err("unknown desktop option".into());
    }
    if args == ["--join"] {
        join::run()?;
    }
    if args == ["--resume"] {
        if let Err(e) = setup::continue_setup(true) {
            error(&e.to_string());
        }
    }
    loop {
        let state: Status = serde_json::from_str(&helper::call(Action::Status, None, false)?)?;
        if state.invitation_consumed {
            local::consumed()?;
        }
        let Some(action) = dialog::menu(&status::text(&state))? else {
            return Ok(());
        };
        if let Err(e) = gui_action(&action) {
            error(&e.to_string());
        }
        if action == "uninstall" && !std::path::Path::new(aegis_desktop::HELPER).exists() {
            return Ok(());
        }
    }
}

fn gui_action(action: &str) -> Result<()> {
    match action {
        "join" => join::run()?,
        "resume" => {
            setup::continue_setup(true)?;
        }
        "details" => connection::details()?,
        "watch" => connection::watch()?,
        "diagnostics" => diagnostics::run()?,
        "uninstall" => uninstall::run()?,
        "disconnect" => disconnect::run()?,
        "connect" => connect::run()?,
        _ => return Err("unknown menu action".into()),
    }
    Ok(())
}

fn no_gui(args: &[String]) -> Result<()> {
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["join"] => {
            use std::io::Write;
            eprint!("Invitation file (path): ");
            std::io::stderr().flush()?;
            let mut path = String::new();
            if std::io::stdin().read_line(&mut path)? == 0 { return Err("invitation file path required on stdin".into()); }
            println!("{}", serde_json::to_string(&setup::join(Path::new(path.trim()), false)?)?);
        }
        ["join", path] => println!("{}", serde_json::to_string(&setup::join(Path::new(path), false)?)?),
        ["resume"] => println!("{}", serde_json::to_string(&setup::continue_setup(false)?)?),
        ["diagnostics", path] => {
            local::save_diagnostics(Path::new(path), &helper::call(Action::Diagnostics, None, false)?)?;
        }
        [name] => {
            let action = Action::parse(name).filter(|a| matches!(a, Action::Status | Action::Connect | Action::Disconnect | Action::Reboot | Action::Uninstall))
                .ok_or("unknown no-gui action")?;
            let output = helper::call(action, None, false)?;
            let status: Status = serde_json::from_str(&output)?;
            if status.invitation_consumed { local::consumed()?; }
            if action == Action::Uninstall { local::removed()?; }
            print!("{output}");
        }
        _ => return Err("Usage: aegis-desktop --no-gui join FILE | resume | status | connect | disconnect | reboot | diagnostics FILE | uninstall".into()),
    }
    Ok(())
}
