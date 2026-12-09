use std::path::PathBuf;

pub(super) const USAGE: &str =
    "usage: verify-split-deb-package-set.py [-h] --arch {amd64,arm64,armhf}
                                       [--version VERSION]
                                       [--release-manifest RELEASE_MANIFEST]
                                       [--source-sha SOURCE_SHA]
                                       [--server-deb SERVER_DEB]
                                       [--client-deb CLIENT_DEB]
                                       directory";

const OPTIONS: [&str; 7] = [
    "--help",
    "--arch",
    "--version",
    "--release-manifest",
    "--source-sha",
    "--server-deb",
    "--client-deb",
];

pub(super) struct Options {
    pub directory: PathBuf,
    pub arch: String,
    pub version: Option<String>,
    pub release_manifest: Option<PathBuf>,
    pub source_sha: Option<String>,
    pub server_deb: Option<PathBuf>,
    pub client_deb: Option<PathBuf>,
}

fn path(value: &str) -> PathBuf {
    let normalized: PathBuf = std::path::Path::new(value)
        .components()
        .filter(|part| *part != std::path::Component::CurDir)
        .collect();
    if normalized.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        normalized
    }
}

fn option_like(value: &str) -> bool {
    // Ubuntu 24.04's former argparse accepts integers and decimal fractions,
    // but treats an exponent or a trailing decimal point as an option.
    let negative_number = value.strip_prefix('-').is_some_and(|number| {
        let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
        if let Some((integer, fraction)) = number.split_once('.') {
            digits(integer) && !fraction.is_empty() && digits(fraction)
        } else {
            !number.is_empty() && digits(number)
        }
    });
    value.starts_with('-') && value != "-" && !negative_number
}

pub(super) fn parse() -> Result<Option<Options>, String> {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let mut values: [Option<String>; 7] = Default::default();
    let mut directory = None;
    let mut extra = vec![];
    let mut positional = false;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        index += 1;
        if !positional && arg == "--" {
            positional = true;
        } else if !positional && option_like(arg) {
            match option(&args, &mut index)? {
                Argument::Help => {
                    help();
                    return Ok(None);
                }
                Argument::Unknown => extra.push(arg.clone()),
                Argument::Value(selected, value) => values[selected] = Some(value),
            }
        } else if directory.is_none() {
            directory = Some(path(arg));
        } else {
            extra.push(arg.clone());
        }
    }
    let mut missing = vec![];
    if directory.is_none() {
        missing.push("directory");
    }
    if values[1].is_none() {
        missing.push("--arch");
    }
    if !missing.is_empty() {
        return Err(format!(
            "the following arguments are required: {}",
            missing.join(", ")
        ));
    }
    if !extra.is_empty() {
        return Err(format!("unrecognized arguments: {}", extra.join(" ")));
    }
    Ok(Some(Options {
        directory: directory.unwrap(),
        arch: values[1].take().unwrap(),
        version: values[2].take(),
        release_manifest: values[3].as_deref().map(path),
        source_sha: values[4].take(),
        server_deb: values[5].as_deref().map(path),
        client_deb: values[6].as_deref().map(path),
    }))
}

enum Argument {
    Help,
    Unknown,
    Value(usize, String),
}

fn option(args: &[String], index: &mut usize) -> Result<Argument, String> {
    let arg = &args[*index - 1];
    let (name, explicit) = arg
        .split_once('=')
        .map_or((arg.as_str(), None), |(a, b)| (a, Some(b)));
    let matches: Vec<_> = OPTIONS
        .iter()
        .enumerate()
        .filter(|(_, option)| {
            **option == name || name.starts_with("--") && option.starts_with(name)
        })
        .map(|(index, _)| index)
        .collect();
    if matches.len() > 1 {
        let choices: Vec<_> = matches.iter().map(|&i| OPTIONS[i]).collect();
        return Err(format!(
            "ambiguous option: {arg} could match {}",
            choices.join(", ")
        ));
    }
    let selected = if name.starts_with("-h") {
        Some(0)
    } else {
        matches.first().copied()
    };
    let Some(selected) = selected else {
        return Ok(Argument::Unknown);
    };
    if selected == 0 {
        if let Some(value) = explicit {
            return Err(format!(
                "argument -h/--help: ignored explicit argument '{value}'"
            ));
        }
        return Ok(Argument::Help);
    }
    let value = if let Some(value) = explicit {
        value.to_owned()
    } else if *index < args.len() && !option_like(&args[*index]) {
        *index += 1;
        args[*index - 1].clone()
    } else {
        return Err(format!(
            "argument {}: expected one argument",
            OPTIONS[selected]
        ));
    };
    if selected == 1 && !["amd64", "arm64", "armhf"].contains(&value.as_str()) {
        return Err(format!(
            "argument --arch: invalid choice: '{}' (choose from 'amd64', 'arm64', 'armhf')",
            value
        ));
    }
    Ok(Argument::Value(selected, value))
}

fn help() {
    println!("{USAGE}\n\nVerify a completed split DEB set before copying, installing or publishing it.\n\npositional arguments:\n  directory\n\noptions:\n  -h, --help            show this help message and exit\n  --arch {{amd64,arm64,armhf}}\n  --version VERSION\n  --release-manifest RELEASE_MANIFEST\n  --source-sha SOURCE_SHA\n  --server-deb SERVER_DEB\n  --client-deb CLIENT_DEB");
}
