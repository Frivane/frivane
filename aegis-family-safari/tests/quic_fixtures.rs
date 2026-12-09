//! The QUIC plan reproduces the URLSession QUIC ClientHellos: extension
//! order, suites, signature list and the transport parameter bytes.
mod common;

use aegis_browser_profile::{FamilyRules, QuicPlan, Transport};
use aegis_family_safari::quic::{
    encode_params, ordered_params, OBSERVED_ROTATION_STARTS, PATCH_QUIC_TP_ROTATE_TAIL,
};
use aegis_family_safari::tls::{stack_extension_order, PATCH_AWS_LC_WIRE_CONTROLS};
use aegis_family_safari::SafariRules;
use common::{is_grease, parse_message, profile, records, slots, u16_list};

fn plan() -> QuicPlan {
    SafariRules::quic_plan(&profile())
}

#[test]
fn quic_hellos_match_the_tls_part_of_the_plan() {
    let plan = plan();
    let expected = slots(&stack_extension_order(&plan.hello, Transport::Quic, true));
    let hellos = records(common::QUIC_HELLOS);
    assert_eq!(hellos.len(), 5);
    for msg in hellos {
        let hello = parse_message(&msg);
        assert_eq!(hello.order(), expected);
        assert_eq!(hello.session_id_len, 0);
        assert!(is_grease(hello.ciphers[0]));
        assert_eq!(hello.ciphers[1..], [0x1302, 0x1303, 0x1301]);
        assert_eq!(
            Some(&u16_list(hello.ext(0x000d).unwrap())),
            plan.hello.signature_algorithms_wire.as_ref()
        );
        assert_eq!(hello.ext(0x0010).unwrap(), b"\x00\x03\x02h3");
        assert_eq!(hello.ext(0x001b).unwrap(), &[2, 0, 1]);
    }
}

/// Each captured parameter list is one allowed rotation, byte for byte, and
/// every allowed rotation was observed.
#[test]
fn transport_parameters_are_an_observed_rotation() {
    let plan = plan();
    let mut used = Vec::new();
    for msg in records(common::QUIC_HELLOS) {
        let hello = parse_message(&msg);
        let body = hello.ext(0x0039).expect("transport parameters");
        let pick = (0..OBSERVED_ROTATION_STARTS.len())
            .find(|pick| encode_params(&plan.transport, *pick) == body)
            .expect("captured list is an allowed rotation");
        used.push(OBSERVED_ROTATION_STARTS[pick]);
    }
    used.sort_unstable();
    used.dedup();
    assert_eq!(used, OBSERVED_ROTATION_STARTS);
}

#[test]
fn private_parameter_is_last_and_defaults_are_absent() {
    let plan = plan();
    for pick in 0..OBSERVED_ROTATION_STARTS.len() {
        let params = ordered_params(&plan.transport, pick);
        assert_eq!(params.last(), Some(&(0xff08_0808, vec![0x07])));
        for absent in [0x01, 0x03, 0x08, 0x0b, 0x11, 0x20] {
            assert!(params.iter().all(|(id, _)| *id != absent), "0x{absent:x}");
        }
    }
}

#[test]
fn initial_layout_matches_the_datagrams() {
    let plan = plan();
    let grams = records(common::QUIC_DATAGRAMS);
    assert_eq!(grams.len(), 10);
    for gram in grams {
        assert_eq!(gram.len(), usize::from(plan.initial.datagram_size));
        // Long header, Initial, version 1, DCID length 8, empty SCID.
        assert_eq!(gram[0] & 0xf0, 0xc0);
        assert_eq!(gram[1..5], [0, 0, 0, 1]);
        assert_eq!(gram[5], 8);
        assert_eq!(gram[6 + 8], plan.initial.scid_len);
    }
    assert_eq!(
        plan.required_stack_patches,
        [PATCH_AWS_LC_WIRE_CONTROLS, PATCH_QUIC_TP_ROTATE_TAIL]
    );
}
