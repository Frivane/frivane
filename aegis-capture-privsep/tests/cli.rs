//! The privileged helper accepts one closed argument grammar.

use aegis_capture_privsep::cli::{parse, HelperCommand, ServeArgs};
use std::ffi::OsString;
use std::net::Ipv6Addr;

fn words(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

#[test]
fn serve_defaults_to_the_fixed_interface() {
    let HelperCommand::Serve(ServeArgs {
        worker_user,
        ifname,
        excludes,
    }) = parse(&words(&["serve", "--worker-user", "aegis-client"])).unwrap();
    assert_eq!(worker_user, "aegis-client");
    assert_eq!(ifname.as_str(), "aegis-tun0");
    assert!(excludes.is_empty());
}

#[test]
fn serve_accepts_interface_and_bounded_literal_excludes() {
    let HelperCommand::Serve(args) = parse(&words(&[
        "serve",
        "--ifname",
        "aegis-tun1",
        "--worker-user",
        "aegis-svc",
        "--exclude-v6",
        "2001:db8::1",
        "--exclude-v6",
        "2001:db8::2",
    ]))
    .unwrap();
    assert_eq!(args.ifname.as_str(), "aegis-tun1");
    assert_eq!(args.worker_user, "aegis-svc");
    assert_eq!(
        args.excludes,
        vec![
            "2001:db8::1".parse::<Ipv6Addr>().unwrap(),
            "2001:db8::2".parse().unwrap()
        ]
    );
}

#[test]
fn every_other_shape_is_refused() {
    let mut too_many = vec!["serve", "--worker-user", "aegis-client"];
    let addresses: Vec<String> = (1..=9).map(|index| format!("2001:db8::{index}")).collect();
    for address in &addresses {
        too_many.push("--exclude-v6");
        too_many.push(address);
    }
    let cases: Vec<Vec<&str>> = vec![
        vec![],
        vec!["serve"],
        vec!["teardown"],
        vec!["serve", "--worker-user", "root"],
        vec!["serve", "--worker-user", "Bad User"],
        vec!["serve", "--worker-user", "-x"],
        vec!["serve", "--worker-user", ""],
        vec!["serve", "--worker-user", "a", "--worker-user", "b"],
        vec![
            "serve",
            "--worker-user",
            "a",
            "--ifname",
            "x",
            "--ifname",
            "y",
        ],
        vec!["serve", "--worker-user", "a", "--ifname", "bad name"],
        vec!["serve", "--worker-user", "a", "--exclude-v6", "::1"],
        vec!["serve", "--worker-user", "a", "--exclude-v6", "192.0.2.1"],
        vec!["serve", "--worker-user", "a", "--exclude-v6"],
        vec!["serve", "--worker-user", "a", "--unknown", "x"],
        vec!["serve", "--worker-user", "a", "extra"],
        too_many,
    ];
    for case in cases {
        assert!(parse(&words(&case)).is_err(), "{case:?}");
    }
}
