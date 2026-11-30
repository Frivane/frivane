use super::*;
use std::collections::BTreeSet;

#[test]
fn real_systemctl_missing_unit_uses_the_documented_quiet_transport() {
    let unit = "aegis-removal-transport-absent.service";
    let mut observer = Systemd::new();
    show_group(&mut observer, &[unit], true).unwrap();
}

/// Bytes from `systemctl show` of two absent units on Ubuntu 24.04: properties
/// are not in `-p` order, and a blank line separates the units.
#[test]
fn recorded_systemctl_show_of_two_units_is_quiet() {
    const RAW: &str = "\
MainPID=0\n\
ControlPID=0\n\
NFileDescriptorStore=0\n\
ControlGroup=\n\
Id=aegis-removal-transport-absent-a.service\n\
LoadState=not-found\n\
ActiveState=inactive\n\
SubState=dead\n\
\n\
MainPID=0\n\
ControlPID=0\n\
NFileDescriptorStore=0\n\
ControlGroup=\n\
Id=aegis-removal-transport-absent-b.service\n\
LoadState=not-found\n\
ActiveState=inactive\n\
SubState=dead\n";
    struct Fixed;
    impl Observer for Fixed {
        fn run(&mut self, arguments: &[&str]) -> std::io::Result<String> {
            assert_eq!(show_units(arguments).len(), 2);
            Ok(RAW.to_string())
        }
    }
    show_group(
        &mut Fixed,
        &[
            "aegis-removal-transport-absent-a.service",
            "aegis-removal-transport-absent-b.service",
        ],
        true,
    )
    .unwrap();
}

#[test]
fn real_systemctl_two_missing_units_share_one_show() {
    let mut observer = Systemd::new();
    show_group(
        &mut observer,
        &[
            "aegis-removal-transport-absent-a.service",
            "aegis-removal-transport-absent-b.service",
        ],
        true,
    )
    .unwrap();
}

#[test]
fn expired_observation_refuses_before_spawning_systemctl() {
    let mut observer = Systemd {
        until: Instant::now(),
    };
    assert!(observer.run(&["show", "unused.service"]).is_err());
}

struct Roster {
    shows: Vec<Vec<String>>,
    roster: String,
    truncate: bool,
}

impl Observer for Roster {
    fn run(&mut self, arguments: &[&str]) -> std::io::Result<String> {
        if arguments[0] == "list-units" {
            return Ok(self.roster.clone());
        }
        if arguments[0] != "show" {
            return Ok(String::new());
        }
        self.shows
            .push(arguments.iter().copied().map(str::to_string).collect());
        if self.truncate {
            let first = show_units(arguments)[0];
            return quiet_show(&["show", "--no-pager", first], None);
        }
        quiet_show(arguments, None)
    }
}

fn assert_two_property_sets(shows: &[Vec<String>], expected: &BTreeSet<String>) {
    assert_eq!(shows.len(), 2);
    let mut seen = BTreeSet::new();
    for call in shows {
        let args: Vec<&str> = call.iter().map(String::as_str).collect();
        let units = show_units(&args);
        assert!(!units.is_empty());
        let timers = units.iter().all(|unit| unit.ends_with(".timer"));
        let services = units.iter().all(|unit| !unit.ends_with(".timer"));
        assert!(timers ^ services);
        let has_pid = args
            .windows(2)
            .any(|pair| pair[0] == "-p" && pair[1] == "MainPID");
        assert_eq!(has_pid, services);
        for unit in units {
            assert!(seen.insert(unit.to_string()), "{unit}");
        }
    }
    assert_eq!(&seen, expected);
}

#[test]
fn static_roster_is_two_shows_not_one_per_unit() {
    let mut observer = Roster {
        shows: Vec::new(),
        roster: String::new(),
        truncate: false,
    };
    observe(&mut observer).unwrap();
    assert_two_property_sets(
        &observer.shows,
        &AUTO_UNITS.iter().copied().map(str::to_string).collect(),
    );
}

#[test]
fn an_instance_shares_the_service_show() {
    let unit = format!("{}{}.service", PREFIXES[0], "ab".repeat(32));
    let mut observer = Roster {
        shows: Vec::new(),
        roster: format!("{unit} loaded inactive dead description\n"),
        truncate: false,
    };
    observe(&mut observer).unwrap();
    let mut expected: BTreeSet<String> = AUTO_UNITS.iter().copied().map(str::to_string).collect();
    expected.insert(unit);
    assert_two_property_sets(&observer.shows, &expected);
}

#[test]
fn a_short_show_refuses_the_whole_admission() {
    let mut observer = Roster {
        shows: Vec::new(),
        roster: String::new(),
        truncate: true,
    };
    assert!(observe(&mut observer).is_err());
}

#[test]
fn a_live_unit_in_the_batched_show_refuses() {
    struct Live<'a>(&'a str);
    impl Observer for Live<'_> {
        fn run(&mut self, arguments: &[&str]) -> std::io::Result<String> {
            if arguments[0] == "show" {
                quiet_show(arguments, Some(self.0))
            } else {
                Ok(String::new())
            }
        }
    }
    for unit in AUTO_UNITS {
        assert!(observe(&mut Live(unit)).is_err(), "{unit}");
    }
}
