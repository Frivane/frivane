use std::ffi::OsString;
use std::path::PathBuf;

pub(super) const USAGE: &str = "usage: verify-deb-archive-ownership [-h] deb";

pub(super) fn parse() -> Result<Option<PathBuf>, String> {
    let mut positional = false;
    let mut path = None;
    let mut extra = vec![];
    for arg in std::env::args_os().skip(1) {
        if !positional && arg == "--" {
            positional = true;
            continue;
        }
        let text = arg.to_string_lossy();
        if !positional
            && (text.starts_with("-h")
                || ["--h", "--he", "--hel", "--help"].contains(&text.as_ref()))
        {
            help();
            return Ok(None);
        }
        if !positional {
            if let Some(value) = text.strip_prefix("--help=") {
                return Err(format!(
                    "argument -h/--help: ignored explicit argument '{value}'"
                ));
            }
        }
        if !positional && text.starts_with('-') && text != "-" {
            extra.push(arg);
        } else if path.is_none() {
            path = Some(PathBuf::from(arg));
        } else {
            extra.push(arg);
        }
    }
    let path = path.ok_or("the following arguments are required: deb")?;
    if !extra.is_empty() {
        return Err(format!("unrecognized arguments: {}", arguments(&extra)));
    }
    Ok(Some(path))
}

fn arguments(args: &[OsString]) -> String {
    args.iter()
        .map(|arg| arg.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ")
}

fn help() {
    println!(
        "{USAGE}\n\nRefuse a DEB whose data or control archive has any non-root owner.\n\npositional arguments:\n  deb\n\noptions:\n  -h, --help  show this help message and exit"
    );
}
