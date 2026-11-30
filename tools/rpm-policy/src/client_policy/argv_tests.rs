use super::{firewalld_remains_argv, parse};
use crate::Error;

fn args(action: &str, count: &str) -> Vec<String> {
    [
        "policy",
        "--action",
        action,
        "--count",
        count,
        "--name",
        "aegis-client",
        "--epoch",
        "0",
        "--version",
        "0.3.50",
        "--release",
        "1.el9",
        "--arch",
        "x86_64",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

#[test]
fn policy_argv_is_fixed() {
    let parsed = parse(&args("install", "1")).unwrap();
    assert_eq!(parsed.count, 1);
    assert_eq!(parsed.package.version, "0.3.50");
    let mut extra = args("remove", "0");
    extra.push("more".into());
    assert_eq!(parse(&extra).unwrap_err(), Error::Format);
    let mut foreign = args("install", "1");
    foreign[6] = "aegis-server".into();
    assert!(parse(&foreign).is_err());
    assert!(parse(&args("side", "1")).is_err());
    assert!(parse(&args("install", "4")).is_err());
    assert!(parse(&args("install", "01")).is_err());
}

#[test]
fn firewalld_argv_has_no_stop_switch() {
    let good = ["host".into(), "firewalld-remains".into()];
    assert!(firewalld_remains_argv(&good).is_ok());
    let stop = ["host".into(), "firewalld-stop".into()];
    assert_eq!(firewalld_remains_argv(&stop).unwrap_err(), Error::Format);
    assert!(firewalld_remains_argv(&good[..1]).is_err());
}
