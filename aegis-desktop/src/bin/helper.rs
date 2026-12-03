fn main() {
    std::hint::black_box(aegis_desktop::provenance());
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn run() -> aegis_desktop::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 1 {
        return Err("exactly one fixed action required".into());
    }
    let action = aegis_desktop::action::Action::parse(&args[0]).ok_or("unknown desktop action")?;
    #[cfg(target_os = "linux")]
    return aegis_desktop::privileged::run(action);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = action;
        Err("Ubuntu Desktop 24.04 required".into())
    }
}
