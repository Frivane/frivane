//! The HTTP/2 plan's preface equals the captured Apple preface, and no
//! captured HEADERS frame carries the PRIORITY flag. Header order is decoded
//! with HPACK by scripts/qa/safari-fixtures/check.py.
mod common;

use aegis_browser_profile::{FamilyRules, RequestKind};
use aegis_family_safari::h2::{PATCH_H2_PSEUDO_ORDER, PATCH_H2_SETTINGS_WIRE_ORDER};
use aegis_family_safari::SafariRules;
use common::{profile, records};

/// (type, flags) of every frame after the connection preface magic.
fn frames(stream: &[u8]) -> Vec<(u8, u8)> {
    let mut at = 24;
    let mut out = Vec::new();
    while at + 9 <= stream.len() {
        let len = (usize::from(stream[at]) << 16)
            | (usize::from(stream[at + 1]) << 8)
            | usize::from(stream[at + 2]);
        out.push((stream[at + 3], stream[at + 4]));
        at += 9 + len;
    }
    assert_eq!(at, stream.len(), "frames fill the stream");
    out
}

#[test]
fn preface_matches_every_captured_connection() {
    let preface = SafariRules::h2_plan(&profile(), RequestKind::Navigation).connection_preface();
    for text in [common::WEBKIT_H2, common::URLSESSION_H2] {
        let streams = records(text);
        assert!(streams.len() >= 6);
        for stream in streams {
            assert_eq!(stream[..preface.len()], preface[..]);
        }
    }
}

#[test]
fn headers_frames_carry_no_priority_flag() {
    for text in [common::WEBKIT_H2, common::URLSESSION_H2] {
        for stream in records(text) {
            let headers: Vec<u8> = frames(&stream)
                .into_iter()
                .filter(|(kind, _)| *kind == 1)
                .map(|(_, flags)| flags)
                .collect();
            assert_eq!(headers.len(), 2, "navigation and fetch");
            assert!(headers.iter().all(|flags| flags & 0x20 == 0));
        }
    }
}

#[test]
fn plan_names_the_h2_fork_work() {
    let p = profile();
    for kind in [RequestKind::Navigation, RequestKind::FetchPost] {
        let plan = SafariRules::h2_plan(&p, kind);
        assert_eq!(
            plan.required_stack_patches,
            [PATCH_H2_SETTINGS_WIRE_ORDER, PATCH_H2_PSEUDO_ORDER]
        );
        assert_eq!(plan.settings, [(2, 0), (4, 4_194_304), (3, 100), (9, 1)]);
        assert_eq!(plan.connection_window_increment, 10_485_760);
        assert!(plan.priority.is_none());
        assert!(plan.header_order.iter().any(|n| n == "priority"));
    }
    let connect = SafariRules::h2_plan(&p, RequestKind::Connect);
    assert!(connect.header_order.is_empty() && connect.priority.is_none());
}
