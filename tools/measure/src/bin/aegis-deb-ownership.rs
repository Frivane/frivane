#[path = "../deb_ownership/cli.rs"]
mod cli;

#[path = "../deb_ownership/mod.rs"]
mod deb_ownership;

fn main() {
    let path = match cli::parse() {
        Ok(Some(path)) => path,
        Ok(None) => return,
        Err(error) => {
            eprintln!(
                "{}\nverify-deb-archive-ownership: error: {error}",
                cli::USAGE
            );
            std::process::exit(2);
        }
    };
    if let Err(error) = memory_limit().and_then(|()| deb_ownership::verify(&path)) {
        eprintln!("DEB ownership REFUSED: {error}");
        std::process::exit(1);
    }
    println!("PASS: DEB control and data archives are root:root");
}

#[cfg(target_os = "linux")]
fn memory_limit() -> Result<(), String> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // Только текущий процесс; прежний Python CLI ограничивал RLIMIT_AS так же.
    if unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut limit) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    limit.rlim_cur = limit.rlim_cur.min(512 * 1024 * 1024);
    limit.rlim_max = limit.rlim_max.min(512 * 1024 * 1024);
    if unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn memory_limit() -> Result<(), String> {
    Ok(())
}
