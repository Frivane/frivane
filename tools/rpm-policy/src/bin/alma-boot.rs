#[cfg(target_os = "linux")]
fn run() -> aegis_rpm_policy::Result<()> {
    use aegis_rpm_policy::{boot::native, Error};
    use std::{collections::BTreeMap, path::Path};
    let args: Vec<_> = std::env::args().skip(1).collect();
    let action = args.first().ok_or(Error::Format)?;
    if action == "marker" && args.len() == 1 {
        return native::early_marker();
    }
    let mut options = BTreeMap::new();
    let mut opt_in = false;
    let mut boot = false;
    let mut stop = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--opt-in" if !opt_in => {
                opt_in = true;
                i += 1;
            }
            "--boot" if !boot => {
                boot = true;
                i += 1;
            }
            "--crash-after" if stop.is_none() => {
                stop = Some(
                    args.get(i + 1)
                        .ok_or(Error::Format)?
                        .parse()
                        .map_err(|_| Error::Format)?,
                );
                i += 2;
            }
            "--packages" | "--keyring" | "--image" => {
                let k = args[i].clone();
                let v = args.get(i + 1).ok_or(Error::Format)?.clone();
                if options.insert(k, v).is_some() {
                    return Err(Error::Format);
                }
                i += 2;
            }
            _ => return Err(Error::Format),
        }
    }
    let get = |key: &str| options.get(key).map(Path::new).ok_or(Error::Format);
    let packages = get("--packages")?;
    let keyring = get("--keyring")?;
    if boot && action != "verify"
        || stop.is_some() && action == "verify"
        || opt_in && !matches!(action.as_str(), "prepare" | "apply")
    {
        return Err(Error::Format);
    }
    if options.contains_key("--image") && !matches!(action.as_str(), "inspect" | "apply") {
        return Err(Error::Format);
    }
    let value = match action.as_str() {
        "inspect" => native::inspect(packages, keyring, get("--image")?)?,
        "prepare" if opt_in => native::prepare(packages, keyring, stop)?,
        "apply" if opt_in => native::apply(packages, keyring, get("--image")?, stop)?,
        "verify" => native::verify(packages, keyring, boot)?,
        "rollback" => native::rollback(packages, keyring, stop)?,
        "uninstall" => native::uninstall(packages, keyring, stop)?,
        _ => return Err(Error::Format),
    };
    println!("{value}");
    Ok(())
}

fn main() {
    #[cfg(target_os = "linux")]
    if let Err(e) = run() {
        eprintln!("aegis_alma_boot_refused reason={e}");
        std::process::exit(78);
    }
    #[cfg(not(target_os = "linux"))]
    std::process::exit(78);
}
