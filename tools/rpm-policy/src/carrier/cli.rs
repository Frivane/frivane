//! Fixed scriptlet argv. There is no alternate store path and no crash switch.
use super::{PackageId, Step, HELPER};
use crate::{Error, Result};

#[derive(Debug)]
pub struct Invocation {
    pub step: Step,
    pub count: u32,
    pub package: PackageId,
    pub prior_deny: Option<u64>,
    pub helper: String,
}

pub fn parse(args: &[String]) -> Result<Invocation> {
    if args.len() != 19 || args[0] != "txn" {
        return Err(Error::Format);
    }
    let flags = [
        "--step",
        "--count",
        "--name",
        "--epoch",
        "--version",
        "--release",
        "--arch",
        "--helper",
        "--prior-deny",
    ];
    for (index, flag) in flags.iter().enumerate() {
        if args[1 + index * 2] != *flag {
            return Err(Error::Format);
        }
    }
    let count = match args[4].as_str() {
        "0" => 0,
        "1" => 1,
        "2" => 2,
        "3" => 3,
        _ => return Err(Error::Format),
    };
    if args[16] != HELPER {
        return Err(Error::Format);
    }
    Ok(Invocation {
        step: Step::parse(&args[2])?,
        count,
        package: PackageId::new(&args[6], number(&args[8])?, &args[10], &args[12], &args[14])?,
        prior_deny: deny(&args[18])?,
        helper: HELPER.into(),
    })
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

fn deny(text: &str) -> Result<Option<u64>> {
    if text == "none" {
        return Ok(None);
    }
    if text.len() > 20
        || text.starts_with('0')
        || text.starts_with('+')
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::Format);
    }
    let value: u64 = text.parse().map_err(|_| Error::Format)?;
    if value == 0 {
        return Err(Error::Format);
    }
    Ok(Some(value))
}
