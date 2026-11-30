//! Fixed policy argv. The module name and priority are not parameters.
use super::Action;
use crate::carrier::PackageId;
use crate::{Error, Result};

#[derive(Debug)]
pub struct PolicyRequest {
    pub action: Action,
    pub count: u32,
    pub package: PackageId,
}

pub fn parse(args: &[String]) -> Result<PolicyRequest> {
    if args.len() != 15 || args[0] != "policy" {
        return Err(Error::Format);
    }
    let flags = [
        "--action",
        "--count",
        "--name",
        "--epoch",
        "--version",
        "--release",
        "--arch",
    ];
    for (index, flag) in flags.iter().enumerate() {
        if args[1 + index * 2] != *flag {
            return Err(Error::Format);
        }
    }
    let action = match args[2].as_str() {
        "install" => Action::Install,
        "remove" => Action::Remove,
        _ => return Err(Error::Format),
    };
    Ok(PolicyRequest {
        action,
        count: count(&args[4])?,
        package: PackageId::new(&args[6], number(&args[8])?, &args[10], &args[12], &args[14])?,
    })
}

pub fn firewalld_remains_argv(args: &[String]) -> Result<()> {
    if args.len() == 2 && args[0] == "host" && args[1] == "firewalld-remains" {
        Ok(())
    } else {
        Err(Error::Format)
    }
}

fn count(text: &str) -> Result<u32> {
    match text {
        "0" => Ok(0),
        "1" => Ok(1),
        "2" => Ok(2),
        "3" => Ok(3),
        _ => Err(Error::Format),
    }
}

fn number(text: &str) -> Result<u32> {
    if text.len() > 10
        || text.starts_with('+')
        || (text.starts_with('0') && text.len() != 1)
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::Format);
    }
    text.parse().map_err(|_| Error::Format)
}
