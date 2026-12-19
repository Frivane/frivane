//! What the installer recorded about IPv6 through the relay.
//!
//! A full-wide-tun device install writes `relay_ipv6` into `wide-profile.json`:
//! `carried` when IPv6 crossed the tunnel, `blocked-no-server-v6` when the
//! server offered no IPv6. In the second case the guard and capture are the
//! same as always: IPv6 stays captured and blocked, it never leaves natively.
//! Other installs record nothing and status shows nothing.

use super::{read_install_metadata, state_dirs};
use aegis_client::connection::wire::ServerIpv6;

pub(super) const CARRIED: &str = "carried";
pub(super) const BLOCKED: &str = "blocked-no-server-v6";

/// The recorded state from one `wide-profile.json` text, if valid.
pub(super) fn from_record(text: &str) -> Option<&'static str> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    match value.get("relay_ipv6")?.as_str()? {
        CARRIED => Some(CARRIED),
        BLOCKED => Some(BLOCKED),
        _ => None,
    }
}

/// The state recorded by the installer in the first state directory with a record.
pub(super) fn recorded() -> Option<&'static str> {
    state_dirs().into_iter().find_map(|dir| {
        read_install_metadata(&dir.join("wide-profile.json"))
            .ok()
            .and_then(|text| from_record(&text))
    })
}

/// The record as a connection report carries it: only the blocked state
/// changes the text view, every other state leaves the field out.
pub(crate) fn server_ipv6() -> Option<ServerIpv6> {
    for_report(recorded())
}

fn for_report(state: Option<&str>) -> Option<ServerIpv6> {
    (state == Some(BLOCKED)).then_some(ServerIpv6::Absent)
}

/// One status line for a recorded state.
pub(super) fn describe(state: &str) -> &'static str {
    if state == BLOCKED {
        "blocked: the server has no IPv6; IPv6 stays inside the tunnel and never leaves natively, IPv4 works"
    } else {
        "carried through the server"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_the_two_recorded_states() {
        let base = r#"{"product_mode":"full-wide-tun","ipv6_policy":"tun_carried""#;
        assert_eq!(
            from_record(&format!(r#"{base},"relay_ipv6":"blocked-no-server-v6"}}"#)),
            Some(BLOCKED)
        );
        assert_eq!(
            from_record(&format!(r#"{base},"relay_ipv6":"carried"}}"#)),
            Some(CARRIED)
        );
        assert_eq!(from_record(&format!("{base}}}")), None);
        assert_eq!(
            from_record(&format!(r#"{base},"relay_ipv6":"native"}}"#)),
            None
        );
        assert_eq!(from_record(&format!(r#"{base},"relay_ipv6":true}}"#)), None);
        assert_eq!(from_record("not json"), None);
    }

    #[test]
    fn blocked_state_says_ipv6_never_leaves_natively() {
        assert!(describe(BLOCKED).contains("never leaves natively"));
        assert!(describe(BLOCKED).contains("no IPv6"));
        assert_eq!(describe(CARRIED), "carried through the server");
    }

    #[test]
    fn only_the_blocked_record_reaches_the_report() {
        let base = r#"{"product_mode":"full-wide-tun""#;
        let state = |tail: &str| for_report(from_record(&format!("{base}{tail}}}")));
        assert_eq!(
            state(r#","relay_ipv6":"blocked-no-server-v6""#),
            Some(ServerIpv6::Absent)
        );
        for tail in [
            "",
            r#","relay_ipv6":"carried""#,
            r#","relay_ipv6":"native""#,
        ] {
            assert_eq!(state(tail), None, "{tail}");
        }
        assert_eq!(for_report(None), None);
    }
}
