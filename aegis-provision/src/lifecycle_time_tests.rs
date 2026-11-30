use super::*;
use aegis_own_server_policy::certificate_time::{observe, Kind, DAY};

#[test]
fn ownserver_rotation_v2_owner_accepts_shared_policy_and_rejects_contradictions() {
    let start = 100;
    let end = start + 90 * DAY;
    for now in [
        start - 1,
        start,
        start + 60 * DAY,
        end - 18 * DAY,
        end - 9 * DAY,
        end,
    ] {
        let timing = observe(start, end, Kind::ServerLeaf, now).unwrap();
        let mut reply = serde_json::json!({"schema":"aegis.own-server.status.v2",
            "certificate_time_policy":"aegis.own-server.certificate-time.v2",
            "action":"status","observed_at_unix_secs":now,
            "certificate_action_required":timing.state.as_str() != "valid",
            "installed_acceptance":false,
            "certificates":[{"role":"relay","kind":"server_leaf",
                "not_before_unix_secs":start,"not_after_unix_secs":end,
                "seconds_left":timing.seconds_left,"state":timing.state.as_str(),
                "action_required":timing.state.as_str() != "valid","message":"public notice"}]});
        let check = |r: &serde_json::Value| {
            parse_reply(&serde_json::to_vec(r).unwrap(), &OwnerAction::Status)
        };
        assert!(check(&reply).is_ok(), "v2 boundary {now}");
        reply["certificate_time_policy"] = "unknown".into();
        assert!(check(&reply).is_err());
        reply["certificate_time_policy"] = "aegis.own-server.certificate-time.v2".into();
        reply["certificates"][0]["seconds_left"] = (timing.seconds_left + 1).into();
        assert!(check(&reply).is_err());
    }
}

#[test]
fn ownserver_rotation_v2_owner_refuses_unversioned_or_inconsistent_policy() {
    let base = serde_json::json!({"schema":SCHEMA,"action":"status",
        "observed_at_unix_secs":100,"certificate_action_required":true,
        "installed_acceptance":false,"certificates":[{"role":"ca",
            "not_before_unix_secs":1,"not_after_unix_secs":200,
            "seconds_left":100,"state":"critical","action_required":true,"message":"public"}]});
    let check =
        |r: &serde_json::Value| parse_reply(&serde_json::to_vec(r).unwrap(), &OwnerAction::Status);
    assert!(check(&base).is_ok());
    let mut mixed = base.clone();
    mixed["certificates"][0]["kind"] = "ca".into();
    assert!(check(&mixed).is_err());
    let mut v2 = base;
    v2["schema"] = "aegis.own-server.status.v2".into();
    assert!(check(&v2).is_err());
}
