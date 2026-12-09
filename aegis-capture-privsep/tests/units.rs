//! The executor NO-GO (a): the capture owner must pin exactly the literal IPv6 relay
//! and MASQUE endpoints the worker requires, rendered from the configuration
//! by the same function on both sides.

use aegis_capture_privsep::cli::{parse, HelperCommand};
use aegis_capture_privsep::units::{
    literal_ipv6_excludes, render_owner_unit, render_worker_dropin, UnitInputs,
};
use std::ffi::OsString;
use std::net::Ipv6Addr;

fn ip(text: &str) -> Ipv6Addr {
    text.parse().unwrap()
}

fn inputs(excludes: &[Ipv6Addr]) -> UnitInputs<'_> {
    UnitInputs {
        client_bin: "/usr/local/bin/aegis-client",
        worker_user: "aegis",
        state_dir: "/var/lib/aegis-client",
        events_dir: "/var/log/aegis-client",
        excludes,
    }
}

fn exec_start(unit: &str) -> Vec<OsString> {
    let lines: Vec<&str> = unit
        .lines()
        .filter_map(|line| line.strip_prefix("ExecStart="))
        .collect();
    assert_eq!(lines.len(), 1, "{unit}");
    let words: Vec<&str> = lines[0].split(' ').collect();
    assert_eq!(
        &words[..2],
        ["/usr/local/bin/aegis-client", "capture-helper"]
    );
    words[2..].iter().map(OsString::from).collect()
}

#[test]
fn literal_ipv6_endpoints_are_the_only_excludes() {
    let endpoints = [
        "[2001:db8::10]:443",
        "relay.example.test:443",
        "192.0.2.1:443",
        "[::1]:443",
        "[::ffff:192.0.2.1]:443",
        " [2001:db8::11]:8443 ",
        "[2001:db8::10]:8443",
        "",
        "2001:db8::12",
    ];
    assert_eq!(
        literal_ipv6_excludes(endpoints),
        vec![ip("2001:db8::10"), ip("2001:db8::11")]
    );
    assert!(literal_ipv6_excludes(["relay.example.test:443", "192.0.2.1:443"]).is_empty());
}

#[test]
fn owner_exec_start_carries_every_required_exclude_and_parses_back() {
    let excludes = [ip("2001:db8::10"), ip("2001:db8::20")];
    let unit = render_owner_unit(&inputs(&excludes)).unwrap();
    assert!(unit.contains(
        "\nExecStart=/usr/local/bin/aegis-client capture-helper serve --worker-user aegis \
         --ifname aegis-tun0 --exclude-v6 2001:db8::10 --exclude-v6 2001:db8::20\n"
    ));
    assert!(unit.contains("\nGroup=aegis\n"));
    assert!(!unit.contains("__AEGIS_"));
    let HelperCommand::Serve(args) = parse(&exec_start(&unit)).unwrap();
    assert_eq!(args.excludes, excludes);
    assert_eq!(args.worker_user, "aegis");
}

#[test]
fn owner_without_literal_endpoints_has_no_exclude_flag() {
    let unit = render_owner_unit(&inputs(&[])).unwrap();
    assert!(unit.contains(
        "\nExecStart=/usr/local/bin/aegis-client capture-helper serve --worker-user aegis \
         --ifname aegis-tun0\n"
    ));
    let HelperCommand::Serve(args) = parse(&exec_start(&unit)).unwrap();
    assert!(args.excludes.is_empty());
}

// F43 + F20: the owner's WAN pin ledgers must survive its crash and
// restart, unlike RuntimeDirectory=, and stay root-private.
#[test]
fn owner_unit_keeps_a_private_pin_ledger_directory() {
    let unit = render_owner_unit(&inputs(&[])).unwrap();
    assert!(unit.contains("\nStateDirectory=aegis-client-capture\nStateDirectoryMode=0700\n"));
    assert_eq!(
        aegis_capture_privsep::PIN_LEDGER_DIR,
        "/var/lib/aegis-client-capture"
    );
}

#[test]
fn worker_dropin_names_account_and_exact_writable_paths() {
    let dropin = render_worker_dropin(&inputs(&[])).unwrap();
    assert!(dropin.contains("\nUser=aegis\nGroup=aegis\n"));
    assert!(dropin.contains("\nReadWritePaths=/var/lib/aegis-client /var/log/aegis-client\n"));
    assert!(dropin
        .contains("\nEnvironment=AEGIS_CAPTURE_GRANT_SOCKET=/run/aegis-client-capture/tun.sock\n"));
    assert!(!dropin.contains("__AEGIS_"));
}

#[test]
fn unsafe_inputs_are_refused_before_rendering() {
    let many: Vec<Ipv6Addr> = (1..=9u16)
        .map(|index| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, index))
        .collect();
    let loopback = [ip("::1")];
    let duplicate = [ip("2001:db8::1"), ip("2001:db8::1")];
    let cases = [
        UnitInputs {
            worker_user: "root",
            ..inputs(&[])
        },
        UnitInputs {
            worker_user: "Bad User",
            ..inputs(&[])
        },
        UnitInputs {
            client_bin: "aegis-client",
            ..inputs(&[])
        },
        UnitInputs {
            client_bin: "/usr/local/bin/aegis client",
            ..inputs(&[])
        },
        UnitInputs {
            state_dir: "/var/lib/../etc",
            ..inputs(&[])
        },
        UnitInputs {
            events_dir: "/var/log/aegis\nExecStartPre=/bin/sh",
            ..inputs(&[])
        },
        inputs(&many),
        inputs(&loopback),
        inputs(&duplicate),
    ];
    for case in &cases {
        assert!(render_owner_unit(case).is_err(), "{:?}", case.client_bin);
        assert!(render_worker_dropin(case).is_err(), "{:?}", case.client_bin);
    }
}

#[test]
fn embedded_templates_are_the_shipped_packaging_files() {
    assert_eq!(
        aegis_capture_privsep::units::OWNER_TEMPLATE,
        include_str!("../../packaging/systemd/aegis-client-capture.service")
    );
    assert_eq!(
        aegis_capture_privsep::units::WORKER_TEMPLATE,
        include_str!("../../packaging/systemd/aegis-client-privsep-worker.conf")
    );
}
